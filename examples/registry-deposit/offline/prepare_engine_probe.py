#!/usr/bin/env python3
"""Prepare Engine JSON inputs from the reviewed signed corpus without opening an endpoint."""

import argparse
from hashlib import sha256
import shutil
import json
from pathlib import Path

from eth_hash.auto import keccak
import rlp

from competing_payload import digest
from consensus_prefix import ReplayedExecution, as_hex, heze, izar, write_json


GETH_REVISION = "7279a34ee43a4ab3c4243eabe5be548226149acf"
WRONG_SEAL = "0x" + "00" * 31 + "01"


def read(path):
    return json.loads(path.read_text())


def payload_json(payload):
    return {
        "parentHash": as_hex(payload.parent_hash),
        "feeRecipient": as_hex(payload.fee_recipient),
        "stateRoot": as_hex(payload.state_root),
        "receiptsRoot": as_hex(payload.receipts_root),
        "logsBloom": as_hex(payload.logs_bloom),
        "prevRandao": as_hex(payload.prev_randao),
        "blockNumber": hex(int(payload.block_number)),
        "gasLimit": hex(int(payload.gas_limit)),
        "gasUsed": hex(int(payload.gas_used)),
        "timestamp": hex(int(payload.timestamp)),
        "extraData": as_hex(bytes(payload.extra_data)),
        "baseFeePerGas": hex(int(payload.base_fee_per_gas)),
        "blockHash": as_hex(payload.block_hash),
        "transactions": [as_hex(bytes(tx)) for tx in payload.transactions],
        "withdrawals": [
            {"index": hex(int(w.index)), "validatorIndex": hex(int(w.validator_index)),
             "address": as_hex(w.address), "amount": hex(int(w.amount))}
            for w in payload.withdrawals
        ],
        "blobGasUsed": hex(int(payload.blob_gas_used)),
        "excessBlobGas": hex(int(payload.excess_blob_gas)),
        "blockAccessList": as_hex(bytes(payload.block_access_list)),
        "slotNumber": hex(int(payload.slot_number)),
    }


def receipt_view(witness):
    views = []
    for status, gas, _, logs in rlp.decode(bytes.fromhex(witness["Receipts"][2:])):
        views.append({
            "status": hex(int.from_bytes(status, "big")),
            "cumulativeGasUsed": hex(int.from_bytes(gas, "big")),
            "logs": [
                {"address": as_hex(address), "topics": [as_hex(topic) for topic in topics], "data": as_hex(data)}
                for address, topics, data in logs
            ],
        })
    return views


def checked_cases(bundle, manifest_sha, record_path, record_sha):
    manifest_path = bundle / "lighthouse-v1.json"
    if digest(manifest_path) != manifest_sha:
        raise ValueError("signed corpus manifest differs from the reviewed digest")
    manifest = read(manifest_path)
    if digest(record_path) != record_sha:
        raise ValueError("verified EL record file differs from the reviewed digest")
    records = read(record_path)
    el = manifest["el_context"]
    if (
        records["client"] != "geth" or records["revision"] != GETH_REVISION
        or records["execution_genesis_hash"] != el["execution_genesis_hash"]
        or records["migration_parent"] != el["migration_parent"]
        or records["chain_id"] != el["chain_id"]
        or records["sealed_genesis_sha256"] != el["sealed_genesis"]["sha256"]
    ):
        raise ValueError("verified EL record identity differs from the signed corpus")

    verified = iter(records["records"])
    cases = {}
    parent = records["execution_genesis_hash"]
    for step in manifest["steps"]:
        link = step["el_replay"]
        if link is None:
            continue
        record = next(verified)
        case = link["case_id"]
        fork = {"heze": heze, "izar": izar}[step["expected"]["fork"]]
        witness_file = checked_file(bundle, link["witness_json"])
        block_file = checked_file(bundle, link["block_rlp"])
        envelope_file = checked_file(bundle, step["signed_execution_payload_envelope_ssz"])
        beacon_file = checked_file(bundle, step["signed_beacon_block_ssz"])
        witness = read(witness_file)
        execution = ReplayedExecution(witness, fork)
        env = fork.SignedExecutionPayloadEnvelope.decode_bytes(envelope_file.read_bytes()).message
        beacon = fork.SignedBeaconBlock.decode_bytes(beacon_file.read_bytes()).message
        bid = beacon.body.signed_execution_payload_bid.message
        requests = fork.get_execution_requests_list(env.execution_requests)
        request_hash = as_hex(sha256(b"".join(sha256(batch).digest() for batch in requests)).digest())
        if (
            bid.blob_kzg_commitments
            or env.payload != execution.payload
            or env.execution_requests != execution.requests
            or env.parent_beacon_block_root != execution.parent_beacon_root
            or as_hex(env.beacon_block_root) != step["expected"]["beacon_block_root"]
            or env.beacon_block_root != fork.hash_tree_root(beacon)
            or env.parent_beacon_block_root != beacon.parent_root
            or bid.execution_requests_root != fork.hash_tree_root(env.execution_requests)
            or as_hex(env.payload.parent_hash) != parent
            or block_file.read_bytes() != bytes.fromhex(witness["Block"][2:])
            or case in cases
        ):
            raise ValueError(f"execution input or signed linkage differs for {case}")
        payload = payload_json(env.payload)
        parent = payload["blockHash"]
        expected = {
            "case_id": case, "slot": step["slot"], "parent_hash": payload["parentHash"],
            "parent_beacon_block_root": as_hex(env.parent_beacon_block_root), "block_hash": parent,
            "state_root": payload["stateRoot"], "receipts_root": payload["receiptsRoot"],
            "execution_requests": [as_hex(batch) for batch in requests],
            "execution_requests_hash": request_hash, "block_access_list": payload["blockAccessList"],
            "block_access_list_hash": as_hex(keccak(bytes(env.payload.block_access_list))),
            "block_rlp_sha256": digest(block_file), "witness_json_sha256": digest(witness_file),
        }
        if record != expected or parent != step["expected"]["el_block_hash"]:
            raise ValueError(f"verified record commitments differ at {case}")
        transactions = [as_hex(keccak(bytes(tx))) for tx in env.payload.transactions]
        receipts = receipt_view(witness)
        if len(receipts) != len(transactions):
            raise ValueError(f"receipt witness transaction coverage differs at {case}")
        cases[case] = {
            "wire": [payload, [], expected["parent_beacon_block_root"], expected["execution_requests"]],
            "verified": expected, "transaction_hashes": transactions, "receipts": receipts,
        }
    if next(verified, None) is not None:
        raise ValueError("unconsumed verified execution records")
    return records, cases


def checked_file(bundle, entry):
    path = bundle / entry["path"]
    if digest(path) != entry["sha256"]:
        raise ValueError(f"artifact digest mismatch: {entry['path']}")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aligned", type=Path)
    parser.add_argument("aligned_records", type=Path)
    parser.add_argument("original", type=Path)
    parser.add_argument("original_records", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    aligned, cases = checked_cases(
        args.aligned, "dcc989e9eda11946a644a11ada6da6f55001b3bd42ec9bc54bb0d6d467946702",
        args.aligned_records,
        "c6067552f1ca331aa62bfa7da919d7670a9c56abe417668b0d6aeb3aa075c83c",
    )
    original, base = checked_cases(
        args.original, "97f5448347073bc31264e24b63f45a66e5c36b94db7e3965ae4e52fef8319a14",
        args.original_records,
        "fc8cb227b4da797cb6607bf71a9c62cf92115c211e8f5367137aa230c3c05811",
    )
    if (
        {k: v for k, v in aligned.items() if k != "records"} != {k: v for k, v in original.items() if k != "records"}
        or list(cases) != ["prefix", "cutoff", "next", "cap-full", "cap-reset"]
        or list(base) != ["prefix", "cutoff", "next"]
        or any(cases[k] != base[k] for k in ("prefix", "cutoff"))
        or cases["next"]["verified"]["block_hash"] == base["next"]["verified"]["block_hash"]
        or cases["next"]["verified"]["parent_hash"] != base["next"]["verified"]["parent_hash"]
    ):
        raise ValueError("original and aligned funding inputs lack the exact shared cutoff")
    args.output.mkdir(mode=0o700)
    manifest = read(args.aligned / "lighthouse-v1.json")
    genesis = checked_file(args.aligned, manifest["el_context"]["sealed_genesis"]).read_bytes()
    (args.output / "sealed-genesis.json").write_bytes(genesis)
    prefix = manifest["steps"][0]["el_replay"]
    shutil.copyfile(checked_file(args.aligned, prefix["block_rlp"]), args.output / "prefix.rlp")
    cutoff_rlp = args.aligned / "el/cutoff.rlp"
    if digest(cutoff_rlp) != cases["cutoff"]["verified"]["block_rlp_sha256"]:
        raise ValueError("cutoff RLP differs from checked witness")
    retired = {}
    for batch in cases["prefix"]["wire"][3]:
        if batch[:4] not in ("0x05", "0x06"):
            raise ValueError("expected only the two historic PQ batches")
        header, *_ = rlp.decode(cutoff_rlp.read_bytes())
        header[20] = sha256(sha256(bytes.fromhex(batch[2:])).digest()).digest()
        payload, versions, beacon_parent, _ = cases["cutoff"]["wire"]
        changed_payload = payload | {"blockHash": as_hex(keccak(rlp.encode(header)))}
        retired[batch[:4]] = [changed_payload, versions, beacon_parent, [batch]]
    if set(retired) != {"0x05", "0x06"}:
        raise ValueError("expected both historic request types for cutoff controls")
    changed = json.loads(genesis)
    changed["config"]["registryDeposit"]["migrationParent"] = WRONG_SEAL
    changed["config"]["registryDepositFixture"]["migration_parent_hash"] = WRONG_SEAL
    write_json(args.output / "wrong-seal-genesis.json", changed)
    write_json(args.output / "engine-sample.json", {
        "client_method": "engine_newPayloadV5", "forkchoice_method": "engine_forkchoiceUpdatedV4",
        "genesis_hash": aligned["execution_genesis_hash"], "chain_id": aligned["chain_id"],
        "migration_parent": aligned["migration_parent"],
        "wrong_migration_parent": WRONG_SEAL,
        "source_manifests_sha256": {
            "aligned": digest(args.aligned / "lighthouse-v1.json"),
            "original": digest(args.original / "lighthouse-v1.json"),
        },
        "verified_records_sha256": {"aligned": digest(args.aligned_records), "original": digest(args.original_records)},
        "genesis_sha256": {"sealed": digest(args.output / "sealed-genesis.json"),
                           "wrong_seal": digest(args.output / "wrong-seal-genesis.json")},
        "prefix_rlp_sha256": digest(args.output / "prefix.rlp"),
        "retired_cutoff_controls": retired,
        "aligned_order": list(cases),
        "cases": cases | {"original-next": base["next"]},
    })


if __name__ == "__main__":
    main()
