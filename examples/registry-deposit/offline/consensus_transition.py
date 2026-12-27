#!/usr/bin/env python3
"""Produce and verify one finalized Heze-to-Izar timeline in the reference spec."""

import argparse
import json
import os
import shutil
import subprocess
from functools import cache
from pathlib import Path

from consensus_prefix import (
    REGISTERED_VALIDATORS,
    VALIDATORS,
    ReplayedExecution,
    as_hex,
    configure,
    deposit_cap_inputs,
    deposit_scenario,
    execute_prefix,
    full_block,
    heze,
    initialize,
    izar,
    load_anchor,
    prepare_block,
    slot_context,
    verified_timeline,
    withheld_block,
    write_json,
)
from eth_consensus_specs.test.helpers.keys import get_vrf_proof
from eth_consensus_specs.utils import bls, xmss
from izar_epoch import (
    OPERATIONS,
    add_operation,
    check_invalid_signature,
    check_operation,
    invalid_operation,
)
from izar_fork_choice import replay_fork_choice, write_fork_choice
from ruamel.yaml import YAML


def prepare_izar(state, slot):
    ready = state.copy()
    if ready.slot < slot:
        izar.process_slots(ready, izar.Slot(slot))
    proposer = izar.get_beacon_proposer_index(ready)
    block = izar.BeaconBlock(
        slot=slot,
        proposer_index=proposer,
        parent_root=izar.hash_tree_root(ready.latest_block_header),
    )
    block.body.randao_reveal = izar.VRFProof(data=get_vrf_proof(proposer, slot))
    return ready, block


def verify_izar_block(state, signed):
    fork_slot = izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH)
    if signed.message.slot == state.slot == fork_slot:
        # At the fork slot Heze has already processed slots and then upgraded
        # the state. Check the remaining normal transition steps in order.
        if not izar.verify_block_signature(state, signed):
            raise ValueError("invalid fork-slot block signature")
        izar.process_block(state, signed.message)
        if signed.message.state_root != izar.hash_tree_root(state):
            raise ValueError("invalid fork-slot state root")
    else:
        izar.state_transition(state, signed)


def sign_izar(state, ready, block, signature_offset):
    izar.process_block(ready, block)
    block.state_root = izar.hash_tree_root(ready)
    key = izar.Bytes32((int(block.proposer_index) + 1).to_bytes(32, "big"))
    # Alternate histories use separate test XMSS leaf ranges.
    leaf = izar.Uint64(int(block.slot) * 2 + signature_offset)
    signed = izar.SignedBeaconBlock(
        message=block,
        signature=izar.get_block_signature(ready, block, key, leaf),
    )
    verify_izar_block(state, signed)
    return signed, key, leaf


def signed_izar_step(state, slot, parent_requests, execution=None, *, full_parent=False, funding=False, nested=False, cap=False, epoch=None, operation=None, sibling=False):
    ready, block = prepare_izar(state, slot)
    if parent_requests is not None:
        block.body.parent_execution_requests = izar.get_parent_execution_requests(parent_requests)
    if operation is not None:
        add_operation(ready, block, operation)
    if sibling:
        block.body.graffiti = izar.Bytes32(b"offline fork-choice sibling".ljust(32, b"\0"))
    parent_hash = ready.latest_block_hash
    if parent_requests is not None and (
        full_parent or slot > int(izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH))
    ):
        parent_hash = ready.latest_execution_payload_bid.block_hash
    payload_hash = izar.Hash32(izar.sha256(b"unrevealed test bid" + slot.to_bytes(8, "little")))
    payload_requests = izar.ExecutionRequests()
    gas_limit = ready.latest_execution_payload_bid.gas_limit
    fee_recipient = izar.ExecutionAddress()
    if execution is not None:
        payload_hash = execution.payload.block_hash
        payload_requests = execution.requests
        gas_limit = execution.payload.gas_limit
        fee_recipient = execution.payload.fee_recipient
    block.body.signed_execution_payload_bid.message = izar.ExecutionPayloadBid(
        parent_block_hash=parent_hash,
        parent_block_root=block.parent_root,
        block_hash=payload_hash,
        prev_randao=izar.get_randao_mix(ready, izar.get_current_epoch(ready)),
        fee_recipient=fee_recipient,
        gas_limit=gas_limit,
        builder_index=izar.BUILDER_INDEX_SELF_BUILD,
        slot=slot,
        execution_requests_root=izar.hash_tree_root(payload_requests),
    )
    offset = 256 * full_parent + 512 * funding + 128 * nested + 64 * cap
    if epoch is not None:
        offset = 32 if epoch == "empty" else 96
        cutoff_slot = int(izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH))
        if slot > epoch_stop(cutoff_slot):
            offset = 270 if epoch == "empty" else 318
    if sibling:
        offset = 768
    signed, key, leaf = sign_izar(state, ready, block, offset)
    if execution is None:
        return signed, None
    envelope = izar.ExecutionPayloadEnvelope(
        payload=execution.payload,
        execution_requests=payload_requests,
        builder_index=izar.BUILDER_INDEX_SELF_BUILD,
        beacon_block_root=izar.hash_tree_root(signed.message),
        parent_beacon_block_root=block.parent_root,
    )
    signed_envelope = izar.SignedExecutionPayloadEnvelope(
        message=envelope,
        signature=izar.get_execution_payload_envelope_signature(state, envelope, key, leaf + 1),
    )
    izar.verify_execution_payload_envelope(state, signed_envelope, execution)
    return signed, signed_envelope


def execute_stage(anchor, geth_source, output, later_slots, full_parent=False, funding=False, nested=False):
    executions = execute_prefix(anchor, geth_source, output, later_slots, full_parent, funding, nested)
    run = output / "execution/run-1"
    cutoff = ReplayedExecution(json.loads((run / "cutoff.json").read_text()), izar)
    next_payload = ReplayedExecution(json.loads((run / "next.json").read_text()), izar)
    return executions, cutoff, next_payload, run


def finality_prefix(anchor, first_execution, parent_execution=None, *, stop_before_parent=False):
    state = initialize(load_anchor(anchor))
    first, envelope, carried = verified_timeline(state, first_execution)
    steps = [(heze, first, envelope), (heze, carried, None)]
    cutoff_slot = int(izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH))
    parent_slot = cutoff_slot - 1
    for slot in range(4, parent_slot):
        steps.append((heze, withheld_block(state, slot, None, attestations=True), None))
    if stop_before_parent:
        return state, steps, None
    if parent_execution is None:
        steps.append((heze, withheld_block(state, parent_slot, None, attestations=True), None))
    else:
        block, envelope = full_block(state, parent_execution, parent_slot)
        steps.append((heze, block, envelope))
    heze.process_slots(state, heze.Slot(cutoff_slot))
    return state, steps, finalized_keys(state)


def finalized_keys(state):
    finalized_slot = heze.compute_start_slot_at_epoch(state.finalized_checkpoint.epoch)
    surviving_keys = [
        row.pq_data[:40] for row in state.validator_pq_registrations
        if row.slot <= finalized_slot and row.validator_index == row.target_index
    ]
    if surviving_keys != [xmss.SkToPk(i + 1) for i in range(REGISTERED_VALIDATORS)]:
        raise ValueError("unexpected finalized migration keys")
    return surviving_keys


def check_seal(el_run, parent_hash, surviving_keys):
    config = json.loads((el_run / "sealed-genesis.json").read_text())["config"]
    geth = config["registryDeposit"]
    reth = config["registryDepositFixture"]
    keys = [as_hex(key) for key in surviving_keys]
    if (
        geth["migrationParent"] != parent_hash
        or reth["migration_parent_hash"] != parent_hash
        or geth["survivingKeys"] != keys
        or reth["surviving_keys"] != keys
    ):
        raise ValueError("sealed client configurations disagree with the finalized migration")


def verify_topups(state, next_payload):
    topups = next_payload.requests.credential_top_ups
    known, unknown = xmss.SkToPk(1), xmss.SkToPk(VALIDATORS + 1)
    if [(req.pubkey, int(req.amount)) for req in topups] != [(known, 1), (unknown, 1)]:
        raise ValueError("missing paid known and unknown top-ups")
    queued = [row for row in state.pending_deposits if row.is_credential_top_up]
    if [(row.pubkey[8:], int(row.amount)) for row in queued] != [(known, 1)]:
        raise ValueError("expected consensus credit only for the known top-up")


def verify_deposits(state, execution):
    calls = deposit_scenario()
    expected = [bytes.fromhex(calls[i]["Data"][2:])[1:129] for i in (1, 4)]
    requests = execution.requests.credential_deposits
    if [request.encode_bytes() for request in requests] != expected:
        raise ValueError("EL deposit records differ from admitted direct and finalized calls")
    verify_pending_funding(state, requests)


def verify_pending_funding(state, requests, topups=None):
    pending = [entry for entry in state.pending_deposits if entry.is_credential_deposit]
    seen = [
        (entry.pubkey[8:], entry.signature[:40], entry.withdrawal_credentials,
         entry.sweep_threshold, entry.amount)
        for entry in pending
    ]
    wanted = [
        (request.pubkey, request.vrf_material, request.withdrawal_credentials,
         request.sweep_threshold, request.amount)
        for request in requests
    ]
    if seen != wanted:
        raise ValueError("consensus pending deposits differ from typed EL requests")
    if topups is not None:
        queued = [(row.pubkey[8:], row.amount) for row in state.pending_deposits if row.is_credential_top_up]
        if queued != topups:
            raise ValueError("consensus top-up queue differs from eligible typed EL requests")


@cache
def cap_calls():
    return deposit_cap_inputs()


CAP_BLOCKS = ("cap-full", "cap-reset")


def cap_runner(geth_source, output, source, **env):
    runner = Path(__file__).with_name("replay-geth-prefix.sh")
    subprocess.run(
        [str(runner), str(geth_source), str(output), "--verify", str(source)],
        env=os.environ | env,
        check=True,
    )


def check_cap_carriage(state, child, execution, index):
    requests = execution.requests
    parent_bid = state.latest_execution_payload_bid
    carriage = child.body.parent_execution_requests
    count = 32 if index == 0 else 1
    calls = cap_calls()[:32] if index == 0 else cap_calls()[32:]
    wanted = [bytes.fromhex(call[2:])[1:129] for call in calls]
    known = xmss.SkToPk(1)
    deposits = requests.credential_deposits
    topups = requests.credential_top_ups
    if (
        len(deposits) != count
        or [row.encode_bytes() for row in deposits] != wanted
        or [(row.pubkey, row.amount) for row in topups] != [(known, 1)] * count
        or carriage != izar.get_parent_execution_requests(requests)
        or child.body.signed_execution_payload_bid.message.parent_block_hash != parent_bid.block_hash
        or parent_bid.block_hash != execution.payload.block_hash
        or parent_bid.execution_requests_root != izar.hash_tree_root(requests)
    ):
        raise ValueError("cap carriage differs from the authenticated execution batches")
    if index == 0:
        for name in ("credential_deposits", "credential_top_ups"):
            batch = getattr(requests, name)
            try:
                type(batch).decode_bytes(batch.encode_bytes() + batch[0].encode_bytes())
            except ValueError:
                pass
            else:
                raise ValueError(f"{name} accepted 33 records")
            changed = child.copy()
            getattr(changed.body.parent_execution_requests, name)[0].amount += 1
            try:
                izar.process_parent_execution_payload(state.copy(), changed)
            except AssertionError:
                print(f"rejected over-bound and mutated carriage for {name}")
            else:
                raise ValueError(f"accepted mutated cap carriage for {name}")


def verify_cap_pending(state, funding, *caps):
    deposits = [row for payload in (funding, *caps) for row in payload.requests.credential_deposits]
    known = xmss.SkToPk(1)
    topups = [
        (row.pubkey, row.amount)
        for payload in (funding, *caps)
        for row in payload.requests.credential_top_ups
        if row.pubkey == known
    ]
    verify_pending_funding(state, deposits, topups)


def produce_cap(geth_source, output, base, state, steps, slot, funding):
    cap_dir = output / "el-cap"
    cap_dir.mkdir()
    calls_file = cap_dir / "deposits.json"
    write_json(calls_file, cap_calls())
    contexts = []
    payloads = []
    parent = funding
    for index, name in enumerate(CAP_BLOCKS):
        ready, block = prepare_izar(state, slot + index)
        contexts.append(slot_context(izar, ready, block))
        context_file = cap_dir / f"{name}-context.json"
        write_json(context_file, contexts)
        generated = cap_dir / name
        cap_runner(
            geth_source, generated, base,
            PAIRED_HISTORY_DEPOSIT_CAP_INPUT=str(calls_file.resolve()),
            PAIRED_HISTORY_CAP_CONTEXT=str(context_file.resolve()),
        )
        if index == 1:
            for suffix in ("rlp", "json"):
                filename = f"cap-full.{suffix}"
                if (cap_dir / "cap-full" / filename).read_bytes() != (generated / filename).read_bytes():
                    raise ValueError("reset context changed the full cap block")
            final = cap_dir / "input"
            shutil.copytree(base, final)
            for case in CAP_BLOCKS:
                for suffix in ("rlp", "json"):
                    filename = f"{case}.{suffix}"
                    shutil.copyfile(generated / filename, final / filename)
            cap_runner(geth_source, cap_dir / "verified", final, PAIRED_HISTORY_VERIFY_CAP_EXTENSION="1")
            generated = final

        prior = state.copy()
        execution = read_execution(generated, name, izar)
        block, envelope = signed_izar_step(
            state, slot + index, parent.requests, execution, funding=True, cap=True
        )
        if index:
            check_cap_carriage(prior, block.message, parent, index - 1)
            verify_cap_pending(state, funding, parent)
        else:
            verify_topups(state, funding)
            verify_deposits(state, funding)
        steps.append((izar, block, envelope))
        payloads.append(execution)
        parent = execution

    prior = state.copy()
    block, _ = signed_izar_step(state, slot + 2, parent.requests, funding=True, cap=True)
    check_cap_carriage(prior, block.message, parent, 1)
    verify_cap_pending(state, funding, *payloads)
    steps.append((izar, block, None))
    return final


def epoch_stop(cutoff_slot, epochs=1):
    return cutoff_slot + epochs * int(izar.SLOTS_PER_EPOCH)


def epoch_operation(slot, cutoff_slot, mode):
    index = slot - cutoff_slot - 5
    if mode == "operations":
        if 0 <= index < len(OPERATIONS):
            return OPERATIONS[index]
        if slot > epoch_stop(cutoff_slot) and (slot - cutoff_slot) % 4 == 2:
            return "attestations"
    return None


def check_invalid_epoch_operation(prior, signed, operation, directory, *, write=False):
    ready, _ = prepare_izar(prior, signed.message.slot)
    invalid = invalid_operation(ready, signed, operation)
    path = directory / f"{operation}.ssz"
    if write:
        path.write_bytes(invalid.encode_bytes())
    else:
        artifact = izar.SignedBeaconBlock.decode_bytes(path.read_bytes())
        if artifact != invalid:
            raise ValueError(f"invalid {operation} fixture differs from deterministic control")
        invalid = artifact
    if not izar.verify_block_signature(ready, invalid):
        raise ValueError(f"{operation} control did not preserve a valid outer signature")
    check_invalid_signature(ready, signed.message, invalid.message, operation)
    try:
        verify_izar_block(prior.copy(), invalid)
    except AssertionError:
        print(f"normal Izar transition rejected invalid {operation}")
    else:
        raise ValueError(f"normal Izar transition accepted invalid {operation}")


def produce_epoch(output, state, steps, cutoff_slot, mode, epochs):
    controls = output / "invalid-operations"
    if mode == "operations":
        controls.mkdir()
    for slot in range(cutoff_slot + 5, epoch_stop(cutoff_slot, epochs) + 1):
        prior = state.copy()
        operation = epoch_operation(slot, cutoff_slot, mode)
        signed, _ = signed_izar_step(state, slot, None, epoch=mode, operation=operation)
        check_operation(state, signed.message, operation)
        if operation is not None and slot < epoch_stop(cutoff_slot):
            check_invalid_epoch_operation(prior, signed, operation, controls, write=True)
        if mode == "empty" and slot == epoch_stop(cutoff_slot) + 1:
            alternate, _ = signed_izar_step(prior.copy(), slot, None, sibling=True)
            ancestry = [block for _, block, _ in steps[:-1]]
            write_fork_choice(output / "fork-choice", prior, steps[-1][1], ancestry, (signed, alternate))
        steps.append((izar, signed, None))


def read_execution(run, name, spec):
    return ReplayedExecution(json.loads((run / f"{name}.json").read_text()), spec)


def produce(anchor, geth_source, config, output, full_parent=False, funding_scenario=False, nested=False, cap=False, epoch=None, epochs=1):
    output.mkdir(mode=0o700)
    original, _, _, _ = execute_stage(anchor, geth_source, output / "el-prefix", (), full_parent, funding_scenario, nested)
    parent_slots = ()
    historical = candidate_historical = None
    if full_parent:
        before_parent, _, _ = finality_prefix(anchor, original[1], stop_before_parent=True)
        parent_slot = int(izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH)) - 1
        ready, block = prepare_block(before_parent, parent_slot)
        parent_slots = (slot_context(heze, ready, block),)
        original, _, _, run = execute_stage(
            anchor, geth_source, output / "el-heze-parent", parent_slots, full_parent, funding_scenario, nested
        )
        historical = read_execution(run, "heze-parent", heze)
        candidate_historical = read_execution(run, "candidate-heze-parent", heze)
    pre_fork, steps, surviving_keys = finality_prefix(anchor, original[1], historical)
    candidate, candidate_steps, candidate_keys = finality_prefix(
        anchor, original[0], candidate_historical
    )
    migration_parent = historical if full_parent else original[1]
    parent_requests = historical.requests if full_parent else izar.ExecutionRequests()
    if candidate != pre_fork or candidate_keys != surviving_keys:
        raise ValueError("sealing changed the finalized Heze state")
    for left, right in zip(steps, candidate_steps, strict=True):
        for obj, other in zip(left[1:], right[1:], strict=True):
            if obj is not None and obj.encode_bytes() != other.encode_bytes():
                raise ValueError("sealing changed the signed Heze history")

    at_fork = izar.upgrade_to_izar(pre_fork)
    cutoff_slot = int(at_fork.slot)
    ready, block = prepare_izar(at_fork, cutoff_slot)
    cutoff_context = slot_context(izar, ready, block)
    _, cutoff, _, _ = execute_stage(anchor, geth_source, output / "el-cutoff", (*parent_slots, cutoff_context), full_parent, funding_scenario, nested)
    after_cutoff = at_fork.copy()
    cutoff_block, cutoff_envelope = signed_izar_step(
        after_cutoff, cutoff_slot, parent_requests, cutoff, full_parent=full_parent, funding=funding_scenario, nested=nested
    )
    ready, block = prepare_izar(after_cutoff, cutoff_slot + 1)
    funding_context = slot_context(izar, ready, block)
    aligned, verified_cutoff, funding, el_output = execute_stage(
        anchor, geth_source, output / "el-aligned", (*parent_slots, cutoff_context, funding_context), full_parent, funding_scenario, nested
    )
    if aligned[1].payload != original[1].payload or verified_cutoff.payload != cutoff.payload:
        raise ValueError("later consensus contexts changed an earlier EL payload")
    if full_parent:
        aligned_parent = read_execution(el_output, "heze-parent", heze)
        if aligned_parent.payload != historical.payload or aligned_parent.requests != historical.requests:
            raise ValueError("cutoff contexts changed the full Heze payload")
    check_seal(el_output, as_hex(migration_parent.payload.block_hash), surviving_keys)
    steps.append((izar, cutoff_block, cutoff_envelope))
    funded, funding_envelope = signed_izar_step(
        after_cutoff, cutoff_slot + 1, verified_cutoff.requests, funding, full_parent=full_parent, funding=funding_scenario, nested=nested
    )
    steps.append((izar, funded, funding_envelope))
    if cap:
        el_output = produce_cap(geth_source, output, el_output, after_cutoff, steps, cutoff_slot + 2, funding)
        if epoch:
            produce_epoch(output, after_cutoff, steps, cutoff_slot, epoch, epochs)
    else:
        carried, _ = signed_izar_step(
            after_cutoff, cutoff_slot + 2, funding.requests, full_parent=full_parent, funding=funding_scenario, nested=nested
        )
        steps.append((izar, carried, None))
        verify_topups(after_cutoff, funding)
        if funding_scenario:
            verify_deposits(after_cutoff, funding)

    cl = output / "consensus"
    cl.mkdir()
    genesis = initialize(load_anchor(anchor))
    (cl / "genesis.ssz").write_bytes(genesis.encode_bytes())
    with (cl / "config.yaml").open("w") as stream:
        YAML().dump(config, stream)
    write_json(cl / "manifest.json", {
        "execution_genesis_hash": as_hex(genesis.latest_block_hash),
        "genesis_state_root": as_hex(heze.hash_tree_root(genesis)),
        "genesis_validators_root": as_hex(genesis.genesis_validators_root),
        "migration_parent": as_hex(migration_parent.payload.block_hash),
        "migration_keys": [as_hex(key) for key in surviving_keys],
        "heze_finalized_epoch": int(pre_fork.finalized_checkpoint.epoch),
        "el_witness": str(el_output.relative_to(output)),
        "steps": [write_step(cl, *step) for step in steps],
    })
    print((cl / "manifest.json").read_text())


def write_step(directory, spec, block, envelope):
    slot = int(block.message.slot)
    block_name = f"block-{slot}.ssz"
    (directory / block_name).write_bytes(block.encode_bytes())
    if envelope is not None:
        (directory / f"envelope-{slot}.ssz").write_bytes(envelope.encode_bytes())
    return step_record(spec, block, envelope)


def step_record(spec, block, envelope):
    slot = int(block.message.slot)
    entry = {
        "slot": slot,
        "fork": spec.fork,
        "block": f"block-{slot}.ssz",
        "block_root": as_hex(spec.hash_tree_root(block.message)),
        "state_root": as_hex(block.message.state_root),
        "parent_execution_requests_root": as_hex(
            spec.hash_tree_root(block.message.body.parent_execution_requests)
        ),
    }
    if envelope is not None:
        entry.update(
            envelope=f"envelope-{slot}.ssz",
            execution_block_hash=as_hex(envelope.message.payload.block_hash),
            execution_requests_root=as_hex(spec.hash_tree_root(envelope.message.execution_requests)),
        )
    return entry


def replay(anchor, geth_source, config, source, output, full_parent=False, funding_scenario=False, nested=False, cap=False, epoch=None, epochs=1, export_cutoff=False):
    aligned_context = json.loads((source / "el-aligned/context.json").read_text())
    executions, cutoff, funding, run = execute_stage(
        anchor, geth_source, output, aligned_context["Slots"][1:], full_parent, funding_scenario, nested
    )
    for file in run.iterdir():
        recorded = source / "el-aligned/execution/run-1" / file.name
        if recorded.read_bytes() != file.read_bytes():
            raise ValueError(f"replayed EL artifact differs: {file.name}")

    cl = source / "consensus"
    state = heze.BeaconState.decode_bytes((cl / "genesis.ssz").read_bytes())
    if state != initialize(load_anchor(anchor)):
        raise ValueError("CL genesis differs from the sealed EL anchor")
    with (cl / "config.yaml").open() as stream:
        if YAML(typ="safe").load(stream) != config:
            raise ValueError("private fork configuration differs")
    manifest = json.loads((cl / "manifest.json").read_text())

    historical = read_execution(run, "heze-parent", heze) if full_parent else None
    migration_parent = historical if full_parent else executions[1]
    witness = {
        "execution_genesis_hash": as_hex(state.latest_block_hash),
        "genesis_state_root": as_hex(heze.hash_tree_root(state)),
        "genesis_validators_root": as_hex(state.genesis_validators_root),
        "migration_parent": as_hex(migration_parent.payload.block_hash),
        "el_witness": "el-aligned/execution/run-1",
    }
    cutoff_slot = int(izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH))
    payloads = {1: executions[1], cutoff_slot: cutoff, cutoff_slot + 1: funding}
    if full_parent:
        payloads[cutoff_slot - 1] = historical
    caps = []
    if cap:
        cap_source = source / "el-cap/input"
        for file in run.iterdir():
            if (cap_source / file.name).read_bytes() != file.read_bytes():
                raise ValueError(f"cap extension changed the regenerated base: {file.name}")
        cap_runner(geth_source, output / "cap-verified", cap_source, PAIRED_HISTORY_VERIFY_CAP_EXTENSION="1")
        caps = [read_execution(cap_source, name, izar) for name in CAP_BLOCKS]
        payloads.update({cutoff_slot + i + 2: execution for i, execution in enumerate(caps)})
        witness["el_witness"] = "el-cap/input"
    records = []
    checkpoint = None
    cutoff_state = None
    recovery = []
    anchor_block = None
    ancestry = []
    last_slot = epoch_stop(cutoff_slot, epochs) if epoch else cutoff_slot + (4 if cap else 2)
    for slot in (1, *range(3, last_slot + 1)):
        if slot == cutoff_slot:
            heze.process_slots(state, heze.Slot(slot))
            witness["heze_finalized_epoch"] = int(state.finalized_checkpoint.epoch)
            keys = finalized_keys(state)
            check_seal(run, witness["migration_parent"], keys)
            witness["migration_keys"] = [as_hex(key) for key in keys]
            state = izar.upgrade_to_izar(state)
        spec = heze if slot < cutoff_slot else izar
        block = spec.SignedBeaconBlock.decode_bytes((cl / f"block-{slot}.ssz").read_bytes())
        if block.message.slot != slot:
            raise ValueError(f"wrong slot in block {slot}")
        if spec is heze:
            heze.state_transition(state, block)
        else:
            if full_parent and slot == cutoff_slot:
                check_full_parent(state, block, historical)
            if cap and slot in (cutoff_slot + 3, cutoff_slot + 4):
                index = slot - cutoff_slot - 3
                check_cap_carriage(state, block.message, caps[index], index)
            extension = epoch is not None and slot > cutoff_slot + 4
            if extension:
                prior = state.copy()
            verify_izar_block(state, block)
            if extension:
                operation = epoch_operation(slot, cutoff_slot, epoch)
                check_operation(state, block.message, operation)
                if operation is not None and slot < epoch_stop(cutoff_slot):
                    check_invalid_epoch_operation(prior, block, operation, source / "invalid-operations")
                if epoch == "empty" and slot == epoch_stop(cutoff_slot) + 1:
                    replay_fork_choice(source / "fork-choice", prior, anchor_block, ancestry, block)
            if cap and slot == cutoff_slot + 2:
                verify_topups(state, funding)
                verify_deposits(state, funding)
            if cap and slot in (cutoff_slot + 3, cutoff_slot + 4):
                verify_cap_pending(state, funding, *caps[:index + 1])

        envelope = None
        if slot in payloads:
            raw = (cl / f"envelope-{slot}.ssz").read_bytes()
            envelope = spec.SignedExecutionPayloadEnvelope.decode_bytes(raw)
            spec.verify_execution_payload_envelope(state, envelope, payloads[slot])
        records.append(step_record(spec, block, envelope))
        if export_cutoff and slot == cutoff_slot:
            cutoff_state = state.copy()
        if epoch == "empty" and epochs > 1:
            if slot < epoch_stop(cutoff_slot):
                ancestry.append(block)
            elif slot == epoch_stop(cutoff_slot):
                anchor_block = block
        if funding_scenario:
            if slot == cutoff_slot:
                checkpoint = state.copy()
            elif slot > cutoff_slot:
                recovery.append((block, envelope, payloads.get(slot)))
    if not cap:
        verify_topups(state, funding)
        if funding_scenario:
            verify_deposits(state, funding)
    if funding_scenario:
        if checkpoint is None or any(row.is_credential_deposit for row in checkpoint.pending_deposits):
            raise ValueError("funding leaked into the cutoff checkpoint")
        for block, envelope, execution in recovery:
            verify_izar_block(checkpoint, block)
            if envelope is not None:
                izar.verify_execution_payload_envelope(checkpoint, envelope, execution)
        if checkpoint != state:
            raise ValueError("funding replay diverged after restoring the cutoff checkpoint")
        print("replayed signed funding and carriage from the cutoff checkpoint")
    witness["steps"] = records
    if witness != manifest:
        raise ValueError("recomputed transition commitments differ")
    if export_cutoff:
        (output / "cutoff-state.ssz").write_bytes(cutoff_state.encode_bytes())
    print(json.dumps(witness, indent=2))


def check_full_parent(state, signed, historical):
    bid = state.latest_execution_payload_bid
    child = signed.message
    requests = child.body.parent_execution_requests
    if not (requests.validator_pq_registrations and requests.builder_pq_registrations):
        raise ValueError("the cutoff must carry both historical PQ lists")
    if (
        bid.slot != historical.payload.slot_number
        or izar.compute_epoch_at_slot(bid.slot) >= izar.config.IZAR_FORK_EPOCH
        or requests != izar.get_parent_execution_requests(historical.requests)
        or bid.block_hash != historical.payload.block_hash
        or child.body.signed_execution_payload_bid.message.parent_block_hash != bid.block_hash
        or izar.compute_pre_fork_execution_requests_root(requests) != bid.execution_requests_root
        or not izar.verify_block_signature(state, signed)
    ):
        raise ValueError("cutoff does not authenticate the full Heze parent")
    for name in ("validator_pq_registrations", "builder_pq_registrations"):
        for mutate in (False, True):
            changed = child.copy()
            carriage = changed.body.parent_execution_requests
            rows = getattr(carriage, name)
            if mutate:
                rows[0].source_address = izar.ExecutionAddress(b"\xff" * 20)
            else:
                setattr(carriage, name, type(rows)())
            try:
                izar.process_parent_execution_payload(state.copy(), changed)
            except AssertionError:
                print(f"rejected {'mutated' if mutate else 'omitted'} historical {name}")
            else:
                raise ValueError(f"accepted altered historical {name}")


def main():
    if not __debug__ or not bls.bls_active or not xmss.xmss_active:
        raise RuntimeError("reference assertions and signature verification must be enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("produce", "replay"))
    parser.add_argument("config_template", type=Path)
    parser.add_argument("el_anchor", type=Path)
    parser.add_argument("geth_source", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--replay-output", type=Path)
    parser.add_argument("--full-heze-parent", action="store_true")
    parser.add_argument("--funding-scenario", action="store_true")
    parser.add_argument("--nested-legacy", action="store_true")
    parser.add_argument("--cap-carriage", action="store_true")
    parser.add_argument("--izar-epoch", choices=("empty", "operations"))
    parser.add_argument("--izar-epoch-count", type=int, choices=(1, 2, 3), default=1)
    args = parser.parse_args()
    if args.izar_epoch_count != 1 and args.izar_epoch is None:
        parser.error("--izar-epoch-count requires --izar-epoch")
    cap = args.cap_carriage or args.izar_epoch is not None
    if cap and (args.full_heze_parent or args.nested_legacy):
        parser.error("cap carriage extends the original funding timeline")
    funding = args.funding_scenario or cap
    config = configure(args.config_template)
    if args.command == "produce":
        produce(args.el_anchor, args.geth_source, config, args.directory, args.full_heze_parent, funding, args.nested_legacy, cap, args.izar_epoch, args.izar_epoch_count)
    elif args.replay_output:
        replay(args.el_anchor, args.geth_source, config, args.directory, args.replay_output, args.full_heze_parent, funding, args.nested_legacy, cap, args.izar_epoch, args.izar_epoch_count)
    else:
        parser.error("replay requires --replay-output pointing to a fresh directory")


if __name__ == "__main__":
    main()
