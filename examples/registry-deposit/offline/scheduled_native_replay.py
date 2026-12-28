#!/usr/bin/env python3
"""Replay one scheduled registry-and-builder fixture with private caller inputs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

import rlp

from consensus_prefix import (
    CHAIN_ID, ReplayedExecution, as_hex, bytes_field, check_registration, configure, full_block,
    heze, initialize, izar, prepare_block, slot_context, withheld_block, write_json,
)
from consensus_transition import finalized_keys, prepare_izar, signed_izar_step, write_step


RUNTIME_SHA256 = "3a36056bf223e70b3c974a54095f1c80e86ade8e48c71c210be1872ac7ac04bf"
DEPOSIT = bytes(18) + bytes.fromhex("8394")


class BuilderExecution(ReplayedExecution):
    """Decode the exact width-14 Izar fields and retain normal EL binding."""

    def __init__(self, witness):
        super().__init__({**witness, "Requests": []}, izar)
        fields = {
            b"\x09": ("deposits", izar.DepositRequests),
            b"\x0a": ("top_ups", izar.TopUpRequests),
            b"\x0b": ("pq_builder_deposits", izar.PQBuilderDepositRequests),
        }
        batches = witness["Requests"]
        for encoded in batches:
            batch = bytes.fromhex(encoded[2:])
            name, typ = fields[batch[:1]]
            setattr(self.requests, name, typ.decode_bytes(batch[1:]))
        if [as_hex(batch) for batch in izar.get_execution_requests_list(self.requests)] != batches:
            raise ValueError("candidate execution request round-trip differs")


def check_funding(witness, execution, state, parent, carried):
    receipts = rlp.decode(bytes_field(witness, "Receipts"))
    if [bool(int.from_bytes(row[0])) for row in receipts] != [True, True, False, False, False, True, False]:
        raise ValueError("first-open receipts differ from the reviewed fixture shape")
    logs = [log for log in receipts[-2][3] if log[0] == DEPOSIT]
    builders = execution.requests.pq_builder_deposits
    if len(builders) != 1 or receipts[-1][3] or logs != [[DEPOSIT, [], b"\x02" + builders[0].encode_bytes()]]:
        raise ValueError("builder log, wrong-role receipt or typed record differs")

    wrong = carried.message.copy()
    wrong.body.parent_execution_requests.pq_builder_deposits = izar.PQBuilderDepositRequests()
    try:
        izar.process_parent_execution_payload(parent.copy(), wrong)
    except AssertionError:
        pass
    else:
        raise ValueError("full parent accepted omitted builder carriage")

    topups = execution.requests.top_ups
    if len(topups) != 2 or [int(row.amount) for row in topups] != [1, 1]:
        raise ValueError("first-open top-up amounts differ")
    credited = [(row.pubkey[8:], int(row.amount)) for row in state.pending_deposits if row.is_credential_top_up]
    if credited != [(topups[0].pubkey, 1)]:
        raise ValueError("known-only validator top-up outcome differs")
    record = builders[0]
    matches = [builder for builder in state.builders if builder.pubkey == record.pubkey]
    if len(matches) != 1 or matches[0].execution_address != record.controller or matches[0].balance != record.amount:
        raise ValueError("carried builder result differs")
    return as_hex(record.encode_bytes())


def check_dependencies(args):
    pins = json.loads(Path(__file__).with_name("scheduled-replay-dependencies.json").read_bytes())
    paths = {
        "el_lock": args.el_source / "uv.lock",
        "el_pyproject": args.el_source / "pyproject.toml",
        "el_adapter": args.el_source / "src/ethereum_spec_tools/registry_replay.py",
        "cl_heze_minimal": Path(heze.__file__),
        "cl_izar_minimal": Path(izar.__file__),
        "cl_config": args.config,
    }
    for name, path in paths.items():
        if sha256(path.read_bytes()).hexdigest() != pins["sha256"][name]:
            raise ValueError(f"dependency fingerprint differs: {name}")
    command = (
        "from pathlib import Path; import sys; "
        "from ethereum_spec_tools import registry_replay; "
        "assert __debug__; "
        "assert Path(registry_replay.__file__).resolve() == Path(sys.argv[1]).resolve()"
    )
    subprocess.run([str(args.el_python), "-IB", "-c", command, str(paths["el_adapter"])],
                   cwd=args.el_source, check=True)


def replay(args):
    check_dependencies(args)
    configure(args.config)
    supplied = json.loads(args.input.read_bytes())
    expected = json.loads(args.expected_witness.read_bytes())
    phases = ("enqueue", "coverage", "cutoff", "first-open")
    if set(supplied) != {"chain_id", "genesis", "allocation", "coverage_start", "cutoff", "blocks"}:
        raise ValueError("expected the native dispatcher input schema without fixture override fields")
    if supplied["chain_id"] != CHAIN_ID:
        raise ValueError("input uses a different fixture chain ID")
    if supplied["coverage_start"] != 2 or supplied["cutoff"] != 3:
        raise ValueError("expected coverage at EL block 2 and cutoff at EL block 3")
    bodies = supplied["blocks"]
    if len(bodies) != len(phases) or len(expected) != len(phases) or bodies[1]["transactions"]:
        raise ValueError("expected the four-block scheduled fixture with an empty coverage body")

    args.output.mkdir(mode=0o700)
    request = {**supplied, "blocks": []}
    genesis = bytes.fromhex(request["genesis"].removeprefix("0x"))
    state = initialize(genesis)
    steps = []
    verified = []

    def execute(context):
        index = len(verified)
        name = phases[index]
        donor = bodies[index]
        derived = {
            "timestamp": context["Timestamp"], "slot": context["Slot"],
            "parent_beacon_block_root": context["ParentBeaconRoot"], "prev_randao": context["PrevRandao"],
            "fee_recipient": donor["fee_recipient"], "gas_limit": donor["gas_limit"],
            "transactions": donor["transactions"],
        }
        if derived != donor:
            raise ValueError(f"{name}: supplied context disagrees with signed ancestry")
        request["blocks"].append(derived)
        input_path = args.output / f"{name}-input.json"
        output_path = args.output / f"{name}-witness.json"
        write_json(input_path, request)
        subprocess.run(
            [str(args.el_python), "-IB", "-m", "ethereum_spec_tools.registry_replay",
             str(input_path), str(output_path)],
            cwd=args.el_source, check=True,
        )
        rows = json.loads(output_path.read_bytes())
        if rows[:-1] != verified or len(rows) != index + 1 or rows[-1] != expected[index]:
            raise ValueError(f"{name}: verified dispatcher output differs")
        verified.append(rows[-1])
        return rows[-1]

    ready, block = prepare_block(state, 1)
    enqueue = ReplayedExecution(execute(slot_context(heze, ready, block)))
    if heze.get_execution_requests_list(enqueue.requests):
        raise ValueError("enqueue forwarded requests before coverage")
    steps.append((heze, *full_block(state, enqueue)))
    ready, block = prepare_block(state, 2)
    covered = ReplayedExecution(execute(slot_context(heze, ready, block)))
    steps.append((heze, *full_block(state, covered, 2)))
    steps.append((heze, withheld_block(state, 4, covered.requests), None))
    check_registration(state)

    slot = int(izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH))
    for tick in range(5, slot):
        steps.append((heze, withheld_block(state, tick, None, attestations=True), None))
    heze.process_slots(state, heze.Slot(slot))
    keys = finalized_keys(state)
    if state.latest_block_hash != covered.payload.block_hash:
        raise ValueError("finalized Heze timeline lost the actual Bogota execution parent")
    finalized = int(state.finalized_checkpoint.epoch)
    state = izar.upgrade_to_izar(state)
    ready, block = prepare_izar(state, slot)
    cutoff = execute(slot_context(izar, ready, block))
    code = next(row[-1] for row in rlp.decode(bytes_field(cutoff, "AccessList")) if row[0] == DEPOSIT)
    if cutoff["Requests"] or sha256(code[0][1]).hexdigest() != RUNTIME_SHA256:
        raise ValueError("cutoff requests or deposited runtime differ")
    cut = ReplayedExecution(cutoff, izar)
    steps.append((izar, *signed_izar_step(state, slot, izar.ExecutionRequests(), cut)))

    ready, block = prepare_izar(state, slot + 1)
    funding = execute(slot_context(izar, ready, block))
    funded = BuilderExecution(funding)
    steps.append((izar, *signed_izar_step(state, slot + 1, cut.requests, funded)))
    parent = state.copy()
    carried, _ = signed_izar_step(state, slot + 2, funded.requests)
    steps.append((izar, carried, None))
    record = check_funding(funding, funded, state, parent, carried)

    cl = args.output / "consensus"
    cl.mkdir(mode=0o700)
    (cl / "genesis.ssz").write_bytes(initialize(genesis).encode_bytes())
    write_json(cl / "manifest.json", {
        "preceding_bogota_hash": as_hex(covered.payload.block_hash),
        "heze_finalized_epoch": finalized,
        "finalized_validator_count": len(keys),
        "builder_record": record,
        "changed_full_parent_omission_rejected": True,
        "steps": [write_step(cl, *step) for step in steps],
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("input", "expected-witness", "config", "el-source", "el-python", "output"):
        parser.add_argument("--" + name, type=lambda value: Path(value).absolute(), required=True)
    if not __debug__:
        parser.error("the reference transitions require Python assertions")
    replay(parser.parse_args())


if __name__ == "__main__":
    main()
