#!/usr/bin/env python3
"""Build or verify a private Heze reference-spec prefix with real signatures."""

import argparse
from functools import cache
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

from eth_hash.auto import keccak
import rlp
from ruamel.yaml import YAML

from eth_consensus_specs.altair import minimal as altair
from eth_consensus_specs.bellatrix import minimal as bellatrix
from eth_consensus_specs.capella import minimal as capella
from eth_consensus_specs.deneb import minimal as deneb
from eth_consensus_specs.electra import minimal as electra
from eth_consensus_specs.fulu import minimal as fulu
from eth_consensus_specs.gloas import minimal as gloas
from eth_consensus_specs.heze import minimal as heze
from eth_consensus_specs.izar import minimal as izar
from eth_consensus_specs.phase0 import minimal as phase0
from eth_consensus_specs.test.helpers.attestations import get_valid_attestations_for_block_at_slot
from eth_consensus_specs.test.helpers.execution_payload import (
    compute_el_block_hash_with_new_fields,
    compute_requests_hash,
)
from eth_consensus_specs.test.helpers.keys import get_vrf_root
from eth_consensus_specs.utils import bls, xmss
from eth_consensus_specs.utils.merkle_minimal import calc_merkle_tree_from_leaves, get_merkle_proof


UPGRADES = (altair, bellatrix, capella, deneb, electra, fulu, gloas, heze)
PHASES = (phase0, *UPGRADES, izar)
VALIDATORS = 64
REGISTERED_VALIDATORS = 8
IZAR_EPOCH = 4
CHAIN_ID = 20261224022
REGISTRAR = bytes.fromhex("a27a18a9c7ac57b29ce8a414efc4b9ea3ac721e1")
DEPOSIT_ADDRESS = "0x00000000219ab540356cBB839Cbe05303d7705Fa"
PINNED_MINIMAL_CONFIG_SHA256 = "8c56a7d352dc6c93b128c4ab53bfe69195a05e6b0a5ea25c7f81a826ea626941"


def as_hex(value):
    return "0x" + bytes(value).hex()


def configure(template):
    template_bytes = template.read_bytes()
    if sha256(template_bytes).hexdigest() != PINNED_MINIMAL_CONFIG_SHA256:
        raise ValueError("config template does not match the pinned minimal preset configuration")
    config = YAML().load(template_bytes.decode("utf-8"))
    # A private genesis with all pre-Izar forks active and no EL-to-CL delay.
    changes = {
        "CONFIG_NAME": "registry-deposit-offline",
        "GENESIS_DELAY": 0,
        "DEPOSIT_CHAIN_ID": CHAIN_ID,
        "DEPOSIT_NETWORK_ID": CHAIN_ID,
        "DEPOSIT_CONTRACT_ADDRESS": DEPOSIT_ADDRESS,
        "TERMINAL_TOTAL_DIFFICULTY": 0,
        "IZAR_FORK_EPOCH": IZAR_EPOCH,
        **{f"{spec.fork.upper()}_FORK_EPOCH": 0 for spec in UPGRADES},
    }
    config.update(changes)
    for spec in PHASES:
        spec.config = spec.config._replace(
            **{
                key: type(getattr(spec.config, key))(value)
                for key, value in changes.items()
                if hasattr(spec.config, key) and key != "DEPOSIT_CONTRACT_ADDRESS"
            }
        )
    return config


def genesis_deposits():
    leaves = []
    deposits = []
    for key in range(1, VALIDATORS + 1):
        pubkey = bls.SkToPk(key)
        credentials = phase0.BLS_WITHDRAWAL_PREFIX + phase0.sha256(pubkey)[1:]
        if key <= REGISTERED_VALIDATORS:
            credentials = phase0.ETH1_ADDRESS_WITHDRAWAL_PREFIX + bytes(11) + REGISTRAR
        message = phase0.DepositMessage(
            pubkey=pubkey,
            withdrawal_credentials=credentials,
            amount=phase0.MAX_EFFECTIVE_BALANCE,
        )
        data = phase0.DepositData(
            pubkey=message.pubkey,
            withdrawal_credentials=message.withdrawal_credentials,
            amount=message.amount,
            signature=bls.Sign(
                key,
                phase0.compute_signing_root(message, phase0.compute_domain(phase0.DOMAIN_DEPOSIT)),
            ),
        )
        leaves.append(data.hash_tree_root())
        tree = calc_merkle_tree_from_leaves(tuple(leaves))
        proof = list(get_merkle_proof(tree, item_index=key - 1, tree_len=32))
        deposits.append(
            phase0.Deposit(proof=proof + [key.to_bytes(32, "little")], data=data)
        )
    return deposits


def initialize(el_genesis):
    header, *_ = rlp.decode(el_genesis)
    block_hash = keccak(rlp.encode(header))
    timestamp = int.from_bytes(header[11], "big")
    gas_limit = int.from_bytes(header[9], "big")
    state = phase0.initialize_beacon_state_from_eth1(
        block_hash, phase0.Uint64(timestamp), genesis_deposits()
    )
    if not phase0.is_valid_genesis_state(state) or len(state.validators) != VALIDATORS:
        raise ValueError("invalid private genesis: validator deposits or genesis constraints")

    for spec in UPGRADES:
        # The merge header anchors the subsequent Gloas execution head.
        if spec is gloas:
            state.latest_execution_payload_header.block_hash = fulu.Hash32(block_hash)
            state.latest_execution_payload_header.gas_limit = fulu.Uint64(gas_limit)
        state = getattr(spec, f"upgrade_to_{spec.fork}")(state)
    state.fork.previous_version = state.fork.current_version

    # An epoch-zero Heze genesis carries the EL genesis head but has no bid payload.
    # Match the genesis body construction used by the checkpoint's genesis loader.
    state.latest_execution_payload_bid.block_hash = heze.Hash32()
    state.latest_execution_payload_bid.parent_block_hash = heze.Hash32(block_hash)
    state.latest_execution_payload_bid.execution_requests_root = heze.hash_tree_root(
        heze.ExecutionRequests()
    )
    body = heze.BeaconBlockBody()
    body.signed_execution_payload_bid.message = state.latest_execution_payload_bid
    state.latest_block_header.body_root = heze.hash_tree_root(body)
    return state


def signing_context(state, slot):
    ready = state.copy()
    heze.process_slots(ready, heze.Slot(slot))
    epoch = heze.get_current_epoch(ready)
    if epoch >= izar.config.IZAR_FORK_EPOCH:
        raise ValueError(f"slot {slot} requires Izar fork dispatch")
    return ready, epoch, heze.get_beacon_proposer_index(ready)


def prepare_block(state, slot):
    ready, epoch, proposer = signing_context(state, slot)
    block = heze.BeaconBlock(
        slot=slot,
        proposer_index=proposer,
        parent_root=heze.hash_tree_root(ready.latest_block_header),
    )
    block.body.randao_reveal = bls.Sign(
        int(proposer) + 1,
        heze.compute_signing_root(epoch, heze.get_domain(ready, heze.DOMAIN_RANDAO)),
    )
    block.body.sync_aggregate.sync_committee_signature = bls.G2_POINT_AT_INFINITY
    return ready, block


def sign_transition(state, ready, block):
    heze.process_block(ready, block)
    block.state_root = heze.hash_tree_root(ready)
    root = heze.compute_signing_root(block, heze.get_domain(ready, heze.DOMAIN_BEACON_PROPOSER))
    signed = heze.SignedBeaconBlock(
        message=block, signature=bls.Sign(int(block.proposer_index) + 1, root)
    )
    # The normal transition verifies both signatures and the committed state root.
    heze.state_transition(state, signed)
    return signed


def withheld_block(state, slot, parent_requests, attestations=False):
    ready, block = prepare_block(state, slot)
    parent_hash = ready.latest_block_hash
    if parent_requests is not None:
        parent_hash = ready.latest_execution_payload_bid.block_hash
    bid = heze.ExecutionPayloadBid(
        parent_block_root=block.parent_root,
        parent_block_hash=parent_hash,
        block_hash=heze.Hash32(heze.sha256(b"unrevealed test bid" + slot.to_bytes(8, "little"))),
        prev_randao=heze.get_randao_mix(ready, heze.get_current_epoch(ready)),
        gas_limit=ready.latest_execution_payload_bid.gas_limit,
        builder_index=heze.BUILDER_INDEX_SELF_BUILD,
        slot=slot,
        execution_requests_root=heze.hash_tree_root(heze.ExecutionRequests()),
    )
    block.body.signed_execution_payload_bid = heze.SignedExecutionPayloadBid(
        message=bid, signature=bls.G2_POINT_AT_INFINITY
    )
    if parent_requests is not None:
        block.body.parent_execution_requests = parent_requests
    if attestations:
        for attestation in get_valid_attestations_for_block_at_slot(heze, ready, heze.Slot(slot - 1)):
            block.body.attestations.append(attestation)
    return sign_transition(state, ready, block)


def state_checkpoint(block):
    return {
        "slot": int(block.message.slot),
        "fork": "heze",
        "block_root": as_hex(heze.hash_tree_root(block.message)),
        "state_root": as_hex(block.message.state_root),
    }


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def load_anchor(path):
    witness = json.loads(path.read_text())
    return bytes.fromhex(witness["Genesis"].removeprefix("0x"))


def bytes_field(obj, key):
    return bytes.fromhex(obj[key].removeprefix("0x"))


def registration_proof(key):
    """Sign the EIP-8483 proof of possession for this private chain."""
    bls_key = bls.SkToPk(key)
    pq_key = xmss.SkToPk(key)
    domain = keccak(b"leanXMSS registration proof of possession v1")
    message = keccak(domain + CHAIN_ID.to_bytes(32, "big") + bls_key + pq_key) + bytes(8)
    signature = xmss.Sign(key, 0, message)
    if not xmss.Verify(pq_key, message, signature):
        raise ValueError("invalid EIP-8483 proof of possession")
    return bls_key, pq_key, signature


def registration_calldata(index):
    bls_key, pq_key, signature = registration_proof(index + 1)
    return bls_key + pq_key + get_vrf_root(index) + bytes(2) + signature


def signed_deposit(key, amount):
    address = bytes.fromhex("00" * 18 + "8394")
    domain = keccak(b"PQ validator deposit v1")
    settings = (
        xmss.SkToPk(key) + get_vrf_root(key - 1)
        + bytes([1]) + bytes(11) + REGISTRAR
        + (64_000_000_000).to_bytes(8, "little")
    )
    message = keccak(domain + CHAIN_ID.to_bytes(32, "big") + address + settings) + bytes(8)
    proof = xmss.Sign(key, 0, message)
    if not xmss.Verify(xmss.SkToPk(key), message, proof):
        raise ValueError("invalid private deposit proof")
    return settings, settings + amount.to_bytes(8, "little"), proof


def deposit_cap_inputs():
    """Unique valid direct deposits, including an overflow retried unchanged."""
    calls = []
    for key in range(VALIDATORS + 6, VALIDATORS + 39):
        _, record, proof = signed_deposit(key, 32_000_000_000)
        calls.append(as_hex(b"\x00" + record + proof))
    return calls


@cache
def deposit_scenario():
    """Signed deposit inputs for the accepted private runtime."""
    _, direct, direct_proof = signed_deposit(VALIDATORS + 3, 32_000_000_000)
    pre, final, pre_proof = signed_deposit(VALIDATORS + 4, 33_000_000_000)
    pending, bad, pending_proof = signed_deposit(VALIDATORS + 5, 32_000_000_000)
    mismatched = final[:100] + bytes([final[100] ^ 1]) + final[101:]
    corrupt_proof = pending_proof[:-1] + bytes([pending_proof[-1] ^ 1])
    calls = [
        (b"\x07" + final, 33),
        (b"\x00" + direct + direct_proof, 32),
        (b"\x06" + pre + pre_proof, 0),
        (b"\x07" + mismatched, 33),
        (b"\x07" + final, 33),
        (b"\x00" + direct + direct_proof, 32),
        (b"\x00" + bad + corrupt_proof, 32),
        (b"\x06" + pending + pending_proof, 0),
    ]
    return [{"Data": as_hex(raw), "AmountETH": amount} for raw, amount in calls]


def slot_context(spec, ready, block):
    return {
        "ParentBeaconRoot": as_hex(block.parent_root),
        "PrevRandao": as_hex(spec.get_randao_mix(ready, spec.get_current_epoch(ready))),
        "Slot": int(block.slot),
        "Timestamp": int(spec.compute_time_at_slot(ready.genesis_time, block.slot)),
    }


def execute_prefix(anchor, geth_source, output, later_slots=(), full_parent=False, funding=False, nested=False):
    state = initialize(load_anchor(anchor))
    ready, block = prepare_block(state, 1)
    context = {
        "Slots": [slot_context(heze, ready, block), *later_slots],
        "Registrar": as_hex(REGISTRAR),
        "Registrations": [
            as_hex(registration_calldata(i))
            for i in (*range(REGISTERED_VALIDATORS), VALIDATORS)
        ],
        "UnknownKey": as_hex(xmss.SkToPk(VALIDATORS + 1)),
        "BuilderRegistration": as_hex(b"".join(registration_proof(VALIDATORS + 2))),
        "SurvivingKeys": [as_hex(xmss.SkToPk(i + 1)) for i in range(REGISTERED_VALIDATORS)],
    }
    if full_parent:
        context["FullParent"] = True
    if nested:
        context["NestedLegacy"] = True
    if funding:
        context["FundingCalls"] = deposit_scenario()
    output.mkdir(mode=0o700)
    context_path = output / "context.json"
    write_json(context_path, context)
    runner = Path(__file__).resolve().with_name("replay-geth-prefix.sh")
    subprocess.run(
        [str(runner), str(geth_source.resolve()), str(output / "execution")],
        env=os.environ | {"PAIRED_HISTORY_CONTEXT": str(context_path.resolve())},
        check=True,
    )
    run_dir = output / "execution/run-1"
    witnesses = [json.loads((run_dir / name).read_text()) for name in (
        "candidate-prefix.json", "prefix.json"
    )]
    for witness in witnesses:
        if bytes_field(witness, "Genesis") != load_anchor(anchor):
            raise ValueError("EL reexecution changed the consensus genesis anchor")
    return [ReplayedExecution(witness) for witness in witnesses]


def decode_payload(witness, spec):
    header, transactions, ommers, withdrawals = rlp.decode(bytes_field(witness, "Block"))
    if len(header) != 23 or ommers or withdrawals:
        raise ValueError("unsupported historical payload layout")

    def integer(index):
        return int.from_bytes(header[index], "big")

    payload = spec.ExecutionPayload(
        parent_hash=header[0],
        fee_recipient=header[2],
        state_root=header[3],
        receipts_root=header[5],
        logs_bloom=header[6],
        prev_randao=header[13],
        block_number=integer(8),
        gas_limit=integer(9),
        gas_used=integer(10),
        timestamp=integer(11),
        extra_data=spec.ExtraData(data=list(header[12])),
        base_fee_per_gas=integer(15),
        block_hash=keccak(rlp.encode(header)),
        transactions=[
            spec.Transaction(data=list(rlp.encode(tx) if isinstance(tx, list) else tx))
            for tx in transactions
        ],
        blob_gas_used=integer(17),
        excess_blob_gas=integer(18),
        block_access_list=list(bytes_field(witness, "AccessList")),
        slot_number=integer(22),
    )
    requests = spec.ExecutionRequests()
    by_type = {
        heze: {
            b"\x05": ("validator_pq_registrations", heze.ValidatorPQRegistrationRequests),
            b"\x06": ("builder_pq_registrations", heze.BuilderPQRegistrationRequests),
        },
        izar: {
            b"\x09": ("credential_deposits", izar.DepositRequests),
            b"\x0a": ("credential_top_ups", izar.TopUpRequests),
        },
    }[spec]
    raw_requests = [bytes.fromhex(value.removeprefix("0x")) for value in (witness["Requests"] or ())]
    for request in raw_requests:
        if request[:1] not in by_type:
            raise ValueError("unsupported historical request type")
        name, ssz_type = by_type[request[:1]]
        setattr(requests, name, ssz_type.decode_bytes(request[1:]))
    if list(spec.get_execution_requests_list(requests)) != raw_requests:
        raise ValueError("execution request encoding differs")
    return payload, requests, header[19]


class ReplayedExecution:
    """Bind the spec callback to a prefix freshly imported by pinned Geth."""

    def __init__(self, witness, spec=heze):
        self.spec = spec
        self.payload, self.requests, self.parent_beacon_root = decode_payload(witness, spec)

    def verify_and_notify_new_payload(self, request):
        payload = request.execution_payload
        requests_hash = compute_requests_hash(self.spec.get_execution_requests_list(self.requests))
        return (
            not request.versioned_hashes
            and payload == self.payload
            and request.parent_beacon_block_root == self.parent_beacon_root
            and request.execution_requests == self.requests
            and payload.block_hash == compute_el_block_hash_with_new_fields(
                self.spec, payload, self.parent_beacon_root, requests_hash
            )
        )


def full_block(state, execution, slot=1):
    ready, block = prepare_block(state, slot)
    if slot > 1:
        for attestation in get_valid_attestations_for_block_at_slot(heze, ready, heze.Slot(slot - 1)):
            block.body.attestations.append(attestation)
    payload = execution.payload
    block.body.signed_execution_payload_bid = heze.SignedExecutionPayloadBid(
        message=heze.ExecutionPayloadBid(
            parent_block_hash=payload.parent_hash,
            parent_block_root=block.parent_root,
            block_hash=payload.block_hash,
            prev_randao=payload.prev_randao,
            fee_recipient=payload.fee_recipient,
            gas_limit=payload.gas_limit,
            slot=block.slot,
            builder_index=heze.BUILDER_INDEX_SELF_BUILD,
            execution_requests_root=heze.hash_tree_root(execution.requests),
        ),
        signature=bls.G2_POINT_AT_INFINITY,
    )
    signed = sign_transition(state, ready, block)
    envelope = heze.ExecutionPayloadEnvelope(
        payload=payload,
        execution_requests=execution.requests,
        builder_index=heze.BUILDER_INDEX_SELF_BUILD,
        beacon_block_root=heze.hash_tree_root(signed.message),
        parent_beacon_block_root=block.parent_root,
    )
    signed_envelope = heze.SignedExecutionPayloadEnvelope(
        message=envelope,
        signature=heze.get_execution_payload_envelope_signature(
            state, envelope, int(block.proposer_index) + 1
        ),
    )
    heze.verify_execution_payload_envelope(state, signed_envelope, execution)
    return signed, signed_envelope


def verified_timeline(state, execution):
    first, envelope = full_block(state, execution)
    # Slot 3 carries the full parent across a skipped slot. Its own execution
    # bid remains unrevealed.
    last = withheld_block(state, 3, execution.requests)
    check_registration(state)
    return first, envelope, last


def check_registration(state):
    registrations = state.validator_pq_registrations
    expected = {i: xmss.SkToPk(i + 1) for i in range(REGISTERED_VALIDATORS)}
    observed = {int(row.validator_index): row.pq_data[:40] for row in registrations}
    if observed != expected or len(registrations) != len(expected):
        raise ValueError("full parent did not register the expected test validators")


def checkpoints(first, envelope, last):
    payload = envelope.message.payload
    return [
        state_checkpoint(first) | {
            "block": "block-1.ssz",
            "envelope": "envelope-1.ssz",
            "execution_block_hash": as_hex(payload.block_hash),
            "execution_requests_root": as_hex(heze.hash_tree_root(envelope.message.execution_requests)),
        },
        state_checkpoint(last) | {
            "block": "block-3.ssz",
            "parent_execution_requests_root": as_hex(
                heze.hash_tree_root(last.message.body.parent_execution_requests)
            ),
        },
    ]


def produce(anchor, config, output, executions):
    output.mkdir(mode=0o700)
    state = initialize(load_anchor(anchor))
    (output / "genesis.ssz").write_bytes(state.encode_bytes())
    with (output / "config.yaml").open("w") as stream:
        YAML().dump(config, stream)
    manifest = {
        "genesis_state_root": as_hex(heze.hash_tree_root(state)),
        "genesis_validators_root": as_hex(state.genesis_validators_root),
        "execution_genesis_hash": as_hex(state.latest_block_hash),
        "steps": [],
    }
    candidate = verified_timeline(state.copy(), executions[0])
    sealed = verified_timeline(state.copy(), executions[1])
    if tuple(item.encode_bytes() for item in candidate) != tuple(item.encode_bytes() for item in sealed):
        raise ValueError("sealing changed the signed Heze history")
    first, envelope, last = sealed
    for name, obj in (("block-1", first), ("envelope-1", envelope), ("block-3", last)):
        (output / f"{name}.ssz").write_bytes(obj.encode_bytes())
    manifest["steps"] = checkpoints(first, envelope, last)
    write_json(output / "manifest.json", manifest)


def replay(anchor, config, source, execution):
    genesis = initialize(load_anchor(anchor))
    state = heze.BeaconState.decode_bytes((source / "genesis.ssz").read_bytes())
    if state != genesis:
        raise ValueError("genesis SSZ differs from reconstructed genesis")
    with (source / "config.yaml").open() as stream:
        if YAML(typ="safe").load(stream) != config:
            raise ValueError("private fork configuration differs")
    manifest = json.loads((source / "manifest.json").read_text())
    if manifest["genesis_state_root"] != as_hex(heze.hash_tree_root(state)):
        raise ValueError("genesis commitment differs")
    if manifest["genesis_validators_root"] != as_hex(state.genesis_validators_root):
        raise ValueError("genesis validator commitment differs")
    if manifest["execution_genesis_hash"] != as_hex(state.latest_block_hash):
        raise ValueError("execution genesis anchor differs")
    first = heze.SignedBeaconBlock.decode_bytes((source / "block-1.ssz").read_bytes())
    envelope = heze.SignedExecutionPayloadEnvelope.decode_bytes((source / "envelope-1.ssz").read_bytes())
    heze.state_transition(state, first)
    heze.verify_execution_payload_envelope(state, envelope, execution)
    last = heze.SignedBeaconBlock.decode_bytes((source / "block-3.ssz").read_bytes())
    heze.state_transition(state, last)
    check_registration(state)
    if [int(first.message.slot), int(last.message.slot)] != [1, 3]:
        raise ValueError("replayed history uses unexpected slots")
    if manifest["steps"] != checkpoints(first, envelope, last):
        raise ValueError("replayed history differs from manifest")
    return manifest


def main():
    if not __debug__ or not bls.bls_active or not xmss.xmss_active:
        raise RuntimeError("reference assertions and signature verification must be enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("produce", "replay"))
    parser.add_argument("config_template", type=Path)
    parser.add_argument("el_witness", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("geth_source", type=Path)
    parser.add_argument("execution_output", type=Path)
    args = parser.parse_args()
    config = configure(args.config_template)
    executions = execute_prefix(args.el_witness, args.geth_source, args.execution_output)
    if args.command == "produce":
        produce(args.el_witness, config, args.directory, executions)
    else:
        for execution in executions:
            manifest = replay(args.el_witness, config, args.directory, execution)
        print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
