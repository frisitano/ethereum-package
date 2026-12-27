#!/usr/bin/env python3
"""Replay the accepted original and funding histories as competing FULL payloads."""

import argparse
from copy import deepcopy
import hashlib
import json
import shutil
from pathlib import Path

from consensus_prefix import ReplayedExecution, as_hex, bytes_field, configure, heze, izar, write_json
from consensus_transition import cap_runner, replay
from eth_consensus_specs.test.helpers.attestations import get_valid_attestation
from eth_consensus_specs.utils import bls, xmss
from izar_epoch import committee_signers, signed_attestation
from izar_fork_choice import checkpoint_store


GETH = "7279a34ee43a4ab3c4243eabe5be548226149acf"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execution_for(directory, records, case):
    witness_path = directory / f"{case}.json"
    rlp = directory / f"{case}.rlp"
    witness = json.loads(witness_path.read_text())
    execution = ReplayedExecution(witness, izar)
    rows = [row for row in records["records"] if row["case_id"] == case]
    if len(rows) != 1:
        raise ValueError(f"expected exactly one fresh Geth execution record for {case}")
    expected = {
        "slot": int(execution.payload.slot_number),
        "block_hash": witness["Parent"],
        "parent_hash": as_hex(execution.payload.parent_hash),
        "parent_beacon_block_root": as_hex(execution.parent_beacon_root),
        "state_root": witness["StateRoot"],
        "receipts_root": witness["ReceiptsRoot"],
        "execution_requests": witness["Requests"] or [],
        "execution_requests_hash": witness["RequestsHash"],
        "block_access_list": witness["AccessList"],
        "block_access_list_hash": witness["BALHash"],
        "block_rlp_sha256": digest(rlp),
        "witness_json_sha256": digest(witness_path),
    }
    if rlp.read_bytes() != bytes_field(witness, "Block") or any(rows[0][key] != val for key, val in expected.items()):
        raise ValueError(f"Geth execution record differs from the complete {case} payload witness")
    return execution


def load_case(source, output, anchor, geth, config, funding):
    replay(anchor, geth, config, source, output, funding_scenario=funding, export_cutoff=True)
    el = output / "execution/run-1"
    cap_runner(geth, output / "verified", el)
    records = json.loads((output / "verified/verified-el.json").read_text())
    context = json.loads((el / "sealed-genesis.json").read_text())["config"]
    if (
        records["client"] != "geth"
        or records["revision"] != GETH
        or records["chain_id"] != context["chainId"]
        or records["migration_parent"] != context["registryDeposit"]["migrationParent"]
        or records["sealed_genesis_sha256"] != digest(el / "sealed-genesis.json")
    ):
        raise ValueError("unexpected verified execution context")
    return el, execution_for(el, records, "cutoff"), execution_for(el, records, "next")


def signed_block(path):
    return izar.SignedBeaconBlock.decode_bytes(path.read_bytes())


def envelope(path):
    return izar.SignedExecutionPayloadEnvelope.decode_bytes(path.read_bytes())


def admit_payload(store, signed, execution):
    # The ordinary spec handler reads its configured engine callback. Bind it
    # just for this envelope to exact local, freshly executed Geth material.
    block = store.blocks[signed.message.beacon_block_root]
    if block.body.signed_execution_payload_bid.message.blob_kzg_commitments:
        raise ValueError("the fixture supports only blob-free payloads")
    engine = izar.EXECUTION_ENGINE
    izar.EXECUTION_ENGINE = execution
    try:
        izar.on_execution_payload_envelope(store, signed)
    finally:
        izar.EXECUTION_ENGINE = engine


def expect_rejection(action, name):
    try:
        action()
    except AssertionError:
        return
    raise ValueError(f"reference fork choice did not reject {name}")


def core_vote(store, target, slot, *, payload_index, leaf):
    state = store.block_states[target].copy()
    izar.process_slots(state, izar.Slot(slot + 1))
    core = set(izar.get_attesting_set(state, izar.compute_epoch_at_slot(slot)).core)
    for committee, members in committee_signers(state, izar.Slot(slot)):
        if members & core:
            voter = min(members & core)
            break
    else:
        raise ValueError("no registered core voter for the competing payload fixture")
    vote = get_valid_attestation(
        izar, state, slot=izar.Slot(slot), index=izar.CommitteeIndex(committee),
        payload_index=payload_index, beacon_block_root=target,
        filter_participant_set=lambda members: set(members) & {voter},
    )
    vote.signature = signed_attestation(state, vote.data, [voter], leaf)
    return vote


def run_fixture(bundle, ancestry, cutoff, executions, replay_bundle=None):
    anchor = izar.BeaconState.decode_bytes((bundle / "anchor-state.ssz").read_bytes())
    anchor_block = signed_block(bundle / "anchor-block.ssz")
    anchor_envelope = envelope(bundle / "anchor-envelope.ssz")
    siblings = [signed_block(bundle / f"sibling-{i}.ssz") for i in range(2)]
    envelopes = [envelope(bundle / f"sibling-{i}-envelope.ssz") for i in range(2)]
    roots = [izar.hash_tree_root(block.message) for block in siblings]
    anchor_root = izar.hash_tree_root(anchor_block.message)
    slot = siblings[0].message.slot
    if roots[0] == roots[1] or any(block.message.slot != slot or block.message.parent_root != anchor_root for block in siblings):
        raise ValueError("the admitted branches must be distinct siblings on the shared cutoff")
    if {ex.payload.parent_hash for ex in executions} != {cutoff.payload.block_hash} or executions[0].payload.block_hash == executions[1].payload.block_hash:
        raise ValueError("the execution payloads are not competing on the exact common cutoff")
    dependency = izar.compute_shuffling_dependent_slot(izar.compute_epoch_at_slot(slot + 2))
    store, parents = checkpoint_store(anchor, anchor_block, ancestry, dependency)
    tick = izar.compute_time_at_slot_ms(store.genesis_time_ms, slot + 1)
    izar.on_tick(store, tick)
    expect_rejection(lambda: izar.on_block(store, siblings[0]), "child before its full anchor payload")
    admit_payload(store, anchor_envelope, cutoff)
    for sibling in siblings:
        izar.on_block(store, sibling)
    broken = envelopes[0].copy()
    broken.signature = izar.XMSSSignature()
    expect_rejection(lambda: admit_payload(store, broken, executions[0]), "bad envelope signature")
    expect_rejection(lambda: admit_payload(store, envelopes[0], executions[1]), "other branch's actual EL record")
    if set(store.payloads) != {anchor_root}:
        raise ValueError("a rejected envelope became available")
    target = min(roots)
    if replay_bundle is None:
        vote = core_vote(store, target, slot + 1, payload_index=1, leaf=53)
    else:
        vote = izar.Attestation.decode_bytes((replay_bundle / "attestation.ssz").read_bytes())
    if vote.data.beacon_block_root != target or vote.data.slot != slot + 1 or vote.data.index != 1:
        raise ValueError("fixture vote does not target the competing FULL sibling")
    izar.on_tick(store, izar.compute_time_at_slot_ms(store.genesis_time_ms, slot + 2))
    expect_rejection(lambda: izar.on_attestation(store, vote), "FULL vote before its payload")
    for signed, execution in zip(envelopes, executions, strict=True):
        admit_payload(store, signed, execution)
    before = izar.get_head(store)
    if before.root != max(roots) or before.payload_status != izar.PAYLOAD_STATUS_FULL:
        raise ValueError("competing verified payloads did not reach the expected FULL tie-break")
    invalid_vote = vote.copy()
    invalid_vote.signature[0] = izar.XMSSSignature()
    expect_rejection(lambda: izar.on_attestation(store, invalid_vote), "bad FULL vote signature")
    if store.latest_messages or izar.get_head(store) != before:
        raise ValueError("a rejected vote modified fork choice")
    izar.on_attestation(store, vote)
    after = izar.get_head(store)
    if after.root != target or after.payload_status != izar.PAYLOAD_STATUS_FULL or set(store.payloads) != {anchor_root, *roots}:
        raise ValueError("genuine vote did not select the other verified FULL sibling")
    (bundle / "attestation.ssz").write_bytes(vote.encode_bytes())
    (bundle / "bad-attestation.ssz").write_bytes(invalid_vote.encode_bytes())
    (bundle / "bad-envelope.ssz").write_bytes(broken.encode_bytes())
    write_json(bundle / "reference-fork-choice.json", {
        "anchor_root": as_hex(anchor_root), "anchor_slot": int(anchor.slot),
        "anchor_state_root": as_hex(izar.hash_tree_root(anchor)),
        "anchor_el_hash": as_hex(cutoff.payload.block_hash),
        "shuffling_ancestor_slot": int(dependency),
        "ancestry": [{"slot": int(block.slot), "root": as_hex(root)} for root, block in reversed(list(parents.items()))],
        "sibling_slot": int(slot), "import_tick": int(slot + 1), "vote_tick": int(slot + 2),
        "siblings": [
            {"root": as_hex(root), "state_root": as_hex(block.message.state_root), "el_hash": as_hex(ex.payload.block_hash)}
            for root, block, ex in zip(roots,siblings,executions,strict=True)
        ],
        "head_before": as_hex(before.root), "head_after": as_hex(after.root),
        "payload_status": "full", "voters": sorted(int(i) for i in store.latest_messages),
        "rejected_controls": ["child_without_anchor_payload", "invalid_envelope_signature",
                              "wrong_sibling_execution", "vote_without_payload", "invalid_vote_signature"],
    })
    return store


def continue_fixture(bundle, store, replay_bundle=None):
    """Produce the reference result for the events delivered after native reopen."""
    child = signed_block(bundle / "continuation-block.ssz")
    root = izar.hash_tree_root(child.message)
    before = izar.get_head(store)
    arrival = izar.get_current_slot(store)
    if not izar.is_parent_node_full(store, child.message) or child.message.parent_root not in store.payloads:
        raise ValueError("continuation does not build on the previously verified FULL sibling")

    bad = child.copy()
    bad.signature = izar.XMSSSignature()
    expect_rejection(lambda: izar.on_block(store, bad), "post-reopen child signature")
    if root in store.blocks or izar.get_head(store) != before:
        raise ValueError("invalid continuation changed fork choice")
    without_child = deepcopy(store)
    izar.on_block(store, child)
    after_child = izar.get_head(store)
    if after_child != before:
        raise ValueError("the delayed continuation changed the voted FULL head before a new vote")

    vote_slot = arrival
    if replay_bundle is None:
        vote = core_vote(store, root, vote_slot, payload_index=0, leaf=54)
    else:
        vote = izar.Attestation.decode_bytes((replay_bundle / "continuation-vote.ssz").read_bytes())
    if vote.data.beacon_block_root != root or vote.data.slot != vote_slot or vote.data.index != 0:
        raise ValueError("invalid continuation vote fixture target")
    vote_tick = vote_slot + 1
    vote_time = izar.compute_time_at_slot_ms(store.genesis_time_ms, vote_tick)
    izar.on_tick(without_child, vote_time)
    expect_rejection(lambda: izar.on_attestation(without_child, vote), "vote for unknown continuation")
    if izar.get_head(without_child) != before:
        raise ValueError("unknown continuation vote changed fork choice")
    izar.on_tick(store, vote_time)
    invalid = vote.copy()
    invalid.signature[0] = izar.XMSSSignature()
    previous_latest = store.latest_messages.copy()
    expect_rejection(lambda: izar.on_attestation(store, invalid), "post-reopen vote signature")
    if store.latest_messages != previous_latest or izar.get_head(store) != before:
        raise ValueError("invalid continuation vote changed fork choice")
    izar.on_attestation(store, vote)
    after = izar.get_head(store)
    if after.root != root or after.payload_status != izar.PAYLOAD_STATUS_EMPTY:
        raise ValueError("continuation vote did not move the head to the unrevealed child")
    (bundle / "bad-continuation-block.ssz").write_bytes(bad.encode_bytes())
    (bundle / "continuation-vote.ssz").write_bytes(vote.encode_bytes())
    (bundle / "bad-continuation-vote.ssz").write_bytes(invalid.encode_bytes())
    write_json(bundle / "reference-continuation.json", {
        "arrival_slot": int(arrival), "vote_tick": int(vote_tick),
        "initial_head": as_hex(before.root), "initial_status": "Full",
        "funding_parent": as_hex(child.message.parent_root),
        "child": as_hex(root), "child_slot": int(child.message.slot),
        "child_state_root": as_hex(child.message.state_root),
        "child_requests_carriage_root": as_hex(izar.hash_tree_root(child.message.body.parent_execution_requests)),
        "head_after_child": as_hex(after_child.root), "head_after_vote": as_hex(after.root),
        "final_status": "Empty", "vote_signers": sorted(int(i) for i in set(store.latest_messages) - set(previous_latest)),
        "rejected_controls": ["invalid_child_signature", "invalid_vote_signature", "vote_for_unknown_child"],
    })


def process_recovery_fixture(bundle, base_store, cap_source, cap_replay, replay_bundle=None):
    """Reference outcomes for a transient vote and a newly revealed payload."""
    shared = izar.get_head(base_store)
    arrival = izar.get_current_slot(base_store)
    next_tick = arrival + 1
    decision_time = izar.compute_time_at_slot_ms(base_store.genesis_time_ms, next_tick)

    queued = deepcopy(base_store)
    funding_child = signed_block(bundle / "continuation-block.ssz")
    queued_vote = izar.Attestation.decode_bytes((bundle / "continuation-vote.ssz").read_bytes())
    izar.on_block(queued, funding_child)
    # Reference on_attestation requires an eligible slot. The native harness
    # separately observes its own transient queue at arrival.
    expect_rejection(lambda: izar.on_attestation(queued, queued_vote), "vote before its eligible tick")
    if izar.get_head(queued) != shared:
        raise ValueError("pending vote unexpectedly changed the reference head")
    izar.on_tick(queued, decision_time)
    head_without_vote = izar.get_head(queued)
    izar.on_attestation(queued, queued_vote)
    head_after_vote = izar.get_head(queued)
    if (
        head_without_vote != shared
        or head_after_vote.root != izar.hash_tree_root(funding_child.message)
        or head_after_vote.payload_status != izar.PAYLOAD_STATUS_EMPTY
    ):
        raise ValueError("reference queue-boundary outcomes differ")

    cap = bundle / "aligned-cap"
    shutil.copytree(cap_source / "el-cap/input", cap)
    shutil.copyfile(cap_replay / "cap-verified/verified-el.json", cap / "verified-el.json")
    for name in ("sealed-genesis.json", "prefix.rlp", "cutoff.rlp", "next.rlp", "prefix.json", "cutoff.json", "next.json"):
        if (cap / name).read_bytes() != (bundle / "funding" / name).read_bytes():
            raise ValueError(f"aligned cap changed the accepted common EL history: {name}")
    if (cap_replay / "cutoff-state.ssz").read_bytes() != (bundle / "anchor-state.ssz").read_bytes():
        raise ValueError("aligned cap changed the trusted cutoff checkpoint")

    for name in ("block-34.ssz", "envelope-34.ssz"):
        shutil.copyfile(cap_source / "consensus" / name, cap / name)
    records = json.loads((cap / "verified-el.json").read_text())
    funding = json.loads((bundle / "funding/verified-el.json").read_text())
    if (
        {key: value for key, value in records.items() if key != "records"}
        != {key: value for key, value in funding.items() if key != "records"}
        or records["records"][:len(funding["records"])] != funding["records"]
    ):
        raise ValueError("aligned cap replay changed the accepted execution provenance or prefix")
    child = signed_block(cap / "block-34.ssz")
    signed = envelope(cap / "envelope-34.ssz")
    root = izar.hash_tree_root(child.message)
    execution = execution_for(cap, records, "cap-full")
    other_execution = execution_for(cap, records, "cap-reset")

    post = deepcopy(base_store)
    if child.message.parent_root not in post.payloads or not izar.is_parent_node_full(post, child.message):
        raise ValueError("post-recovery cap is not building on a verified FULL sibling")
    izar.on_block(post, child)
    if izar.get_head(post) != shared:
        raise ValueError("late cap block unexpectedly changed the reference head")
    if replay_bundle is None:
        vote = core_vote(post, root, arrival, payload_index=1, leaf=55)
    else:
        vote = izar.Attestation.decode_bytes((replay_bundle / "recovery-full-vote.ssz").read_bytes())
    if vote.data.beacon_block_root != root or vote.data.slot != arrival or vote.data.index != 1:
        raise ValueError("recovery vote does not name the newly revealed FULL node")
    izar.on_tick(post, decision_time)
    expect_rejection(lambda: izar.on_attestation(post, vote), "FULL vote for an unrevealed recovery payload")
    expect_rejection(lambda: admit_payload(post, signed, other_execution), "wrong fresh EL record after recovery")
    if root in post.payloads or izar.get_head(post) != shared:
        raise ValueError("rejected new payload input changed fork choice")
    admit_payload(post, signed, execution)
    head_after_payload = izar.get_head(post)
    izar.on_attestation(post, vote)
    head_after_full_vote = izar.get_head(post)
    if head_after_full_vote.root != root or head_after_full_vote.payload_status != izar.PAYLOAD_STATUS_FULL:
        raise ValueError("recovery FULL vote did not select the newly admitted payload")
    if set(post.payloads) != {*base_store.payloads, root}:
        raise ValueError("unexpected payload admission during recovery reference replay")

    def head(value):
        return {"root": as_hex(value.root),
                "payload_status": "Full" if value.payload_status == izar.PAYLOAD_STATUS_FULL else "Empty"}

    (bundle / "recovery-full-vote.ssz").write_bytes(vote.encode_bytes())
    write_json(bundle / "reference-process-recovery.json", {
        "save_slot": int(arrival), "decision_tick": int(next_tick),
        "saved_head": head(shared),
        "transient_vote": {
            "head_before_redelivery": head(head_without_vote),
            "head_after_redelivery": head(head_after_vote),
            "reference_early_vote_ineligible": True,
        },
        "new_payload": {
            "child_root": as_hex(root), "signed_post_state_root": as_hex(child.message.state_root),
            "el_block_hash": as_hex(execution.payload.block_hash),
            "el_parent_hash": as_hex(execution.payload.parent_hash),
            "verified_el_sha256": digest(cap / "verified-el.json"),
            "head_after_payload": head(head_after_payload),
            "head_after_vote": head(head_after_full_vote),
        },
    })


def native_manifests(bundle):
    """Use the same pinned artifacts with the owner's offline event contract."""
    ref = json.loads((bundle / "reference-fork-choice.json").read_text())
    records = json.loads((bundle / "original/verified-el.json").read_text())
    anchor = izar.BeaconState.decode_bytes((bundle / "anchor-state.ssz").read_bytes())

    def artifact(path):
        return {"path": path, "sha256": digest(bundle / path)}

    def envelope_event(slot, root, signed, branch, case):
        return {
            "current_slot": slot,
            "event": {
                "kind": "envelope", "block_root": root, "envelope": artifact(signed),
                "verified_el": artifact(f"{branch}/verified-el.json"), "case_id": case,
                "block_rlp": artifact(f"{branch}/{case}.rlp"),
                "witness_json": artifact(f"{branch}/{case}.json"),
            },
        }

    tick, vote_tick = ref["import_tick"], ref["vote_tick"]
    steps = [{"current_slot": tick, "event": {"kind": "tick"}}]
    steps.append(envelope_event(tick, ref["anchor_root"], "anchor-envelope.ssz", "original", "cutoff"))
    delay = (tick - ref["sibling_slot"]) * izar.config.SLOT_DURATION_MS
    for i in range(2):
        steps.append({"current_slot": tick, "event": {
            "kind": "block", "block": artifact(f"sibling-{i}.ssz"), "delay_millis": int(delay),
        }})
    steps.append({"current_slot": vote_tick, "event": {"kind": "tick"}})
    for i, branch in enumerate(("original", "funding")):
        steps.append(envelope_event(vote_tick, ref["siblings"][i]["root"], f"sibling-{i}-envelope.ssz", branch, "next"))
    steps[-1].update(expected_head_root=ref["head_before"], expected_payload_status="Full")
    steps.append({
        "current_slot": vote_tick, "event": {"kind": "attestation", "attestation": artifact("attestation.ssz")},
        "expected_head_root": ref["head_after"], "expected_payload_status": "Full",
    })
    manifest = {
        "schema_version": 1, "config": artifact("config.yaml"),
        "anchor_block": artifact("anchor-block.ssz"), "anchor_state": artifact("anchor-state.ssz"),
        "execution": {
            **{name: records[name] for name in ("client", "revision", "execution_genesis_hash", "migration_parent", "chain_id")},
            "sealed_genesis": artifact("original/sealed-genesis.json"),
            "anchor_execution_parent": as_hex(anchor.latest_block_hash),
        },
        "steps": steps,
    }
    write_json(bundle / "lighthouse-competing-payload.json", manifest)
    for step in steps:
        step.pop("expected_head_root", None)
        step.pop("expected_payload_status", None)
    write_json(bundle / "lighthouse-competing-payload-no-expected.json", manifest)

    def negative(name, events):
        write_json(bundle / f"lighthouse-{name}.json", manifest | {"steps": events})

    changed = deepcopy(steps[:6])
    changed[-1]["event"]["verified_el"] = artifact("funding/verified-el.json")
    negative("wrong-record", changed)
    changed = deepcopy(steps[:6])
    changed[-1]["event"]["envelope"] = artifact("bad-envelope.ssz")
    negative("bad-envelope", changed)
    changed = deepcopy(steps)
    changed[-1]["event"]["attestation"] = artifact("bad-attestation.ssz")
    negative("bad-vote", changed)
    negative("vote-without-payload", steps[:5] + steps[-1:])
    negative("child-without-anchor-payload", [steps[0], steps[2]])

    continuation_path = bundle / "reference-continuation.json"
    if not continuation_path.is_file():
        return
    continuation = json.loads(continuation_path.read_text())
    arrival, vote_tick = continuation["arrival_slot"], continuation["vote_tick"]
    steps[-1].update(expected_head_root=ref["head_after"], expected_payload_status="Full")
    reopen = {
        "current_slot": arrival, "event": {"kind": "reopen"},
        "expected_head_root": continuation["initial_head"], "expected_payload_status": "Full",
    }
    child = {
        "current_slot": arrival,
        "event": {
            "kind": "block", "block": artifact("continuation-block.ssz"),
            "delay_millis": int((arrival - continuation["child_slot"]) * izar.config.SLOT_DURATION_MS),
        },
        "expected_head_root": continuation["head_after_child"], "expected_payload_status": "Full",
    }
    vote = {
        "current_slot": vote_tick,
        "event": {"kind": "attestation", "attestation": artifact("continuation-vote.ssz")},
        "expected_head_root": continuation["head_after_vote"], "expected_payload_status": "Empty",
    }
    after_reopen = steps + [reopen, child, vote]
    negative("restore-continuation", after_reopen)
    stripped = [
        {key: value for key, value in step.items() if key not in ("expected_head_root", "expected_payload_status")}
        for step in after_reopen
    ]
    negative("restore-continuation-no-expected", stripped)
    broken_child = deepcopy(child)
    broken_child["event"]["block"] = artifact("bad-continuation-block.ssz")
    negative("restore-bad-child", steps + [reopen, broken_child])
    broken_vote = deepcopy(vote)
    broken_vote["event"]["attestation"] = artifact("bad-continuation-vote.ssz")
    negative("restore-bad-vote", steps + [reopen, child, broken_vote])
    negative("restore-unknown-vote", steps + [reopen, vote])



def native_process_manifests(bundle):
    def artifact(path):
        return {"path": path, "sha256": digest(bundle / path)}

    def step(slot, event, expected=None):
        result = {"current_slot": slot, "event": event}
        if expected is not None:
            result.update(expected_head_root=expected["root"], expected_payload_status=expected["payload_status"])
        return result

    def write(name, events):
        write_json(bundle / f"lighthouse-process-{name}.json", initial | {"steps": events})

    initial = json.loads((bundle / "lighthouse-competing-payload-no-expected.json").read_text())
    ref = json.loads((bundle / "reference-process-recovery.json").read_text())
    saved, decision = ref["save_slot"], ref["decision_tick"]
    arrival_delay = int(izar.config.SLOT_DURATION_MS)
    boundary = step(saved, {"kind": "reopen"}, ref["saved_head"])
    tick = step(decision, {"kind": "tick"})
    queue_vote = {"kind": "attestation", "attestation": artifact("continuation-vote.ssz")}
    queue = initial["steps"] + [
        step(saved, {"kind": "block", "block": artifact("continuation-block.ssz"), "delay_millis": arrival_delay}, ref["saved_head"]),
        step(saved, queue_vote, ref["saved_head"]),
        boundary, tick,
        step(decision, queue_vote, ref["transient_vote"]["head_after_redelivery"]),
    ]
    write("queue", queue)

    payload = ref["new_payload"]
    block = {"kind": "block", "block": artifact("aligned-cap/block-34.ssz"), "delay_millis": arrival_delay}
    reveal = {
        "kind": "envelope", "block_root": payload["child_root"],
        "envelope": artifact("aligned-cap/envelope-34.ssz"),
        "verified_el": artifact("aligned-cap/verified-el.json"),
        "case_id": "cap-full", "block_rlp": artifact("aligned-cap/cap-full.rlp"),
        "witness_json": artifact("aligned-cap/cap-full.json"),
    }
    vote = {"kind": "attestation", "attestation": artifact("recovery-full-vote.ssz")}
    resumed = initial["steps"] + [boundary, step(saved, block, ref["saved_head"]), tick]
    write("payload", resumed + [
        step(decision, reveal, payload["head_after_payload"]),
        step(decision, vote, payload["head_after_vote"]),
    ])
    mismatch = reveal | {
        "case_id": "cap-reset", "block_rlp": artifact("aligned-cap/cap-reset.rlp"),
        "witness_json": artifact("aligned-cap/cap-reset.json"),
    }
    write("wrong-payload-record", resumed + [step(decision, mismatch)])
    write("vote-without-payload", resumed + [step(decision, vote)])

def main():
    if not __debug__ or not bls.bls_active or not xmss.xmss_active:
        raise RuntimeError("reference assertions and signatures must be enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config_template", type=Path)
    parser.add_argument("el_anchor", type=Path)
    parser.add_argument("geth_source", type=Path)
    parser.add_argument("original", type=Path)
    parser.add_argument("funding", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--replay-bundle", type=Path)
    parser.add_argument("--restore-continuation", action="store_true")
    parser.add_argument("--process-recovery-cap", type=Path)
    args = parser.parse_args()
    if args.process_recovery_cap is not None and not args.restore_continuation:
        parser.error("--process-recovery-cap requires --restore-continuation")
    config = configure(args.config_template)
    args.output.mkdir(mode=0o700)
    first, cutoff, original = load_case(args.original, args.output / "original", args.el_anchor, args.geth_source, config, False)
    second, other_cutoff, funding = load_case(args.funding, args.output / "funding", args.el_anchor, args.geth_source, config, True)
    for name in ("sealed-genesis.json", "prefix.rlp", "cutoff.rlp", "prefix.json", "cutoff.json"):
        if (first / name).read_bytes() != (second / name).read_bytes():
            raise ValueError(f"competing histories changed their common {name}")
    if cutoff.payload != other_cutoff.payload or cutoff.requests != other_cutoff.requests:
        raise ValueError("shared cutoff execution differs")
    bundle = args.output / "bundle"
    bundle.mkdir()
    original_cl, funding_cl = args.original / "consensus", args.funding / "consensus"
    anchor = args.output / "original/cutoff-state.ssz"
    if anchor.read_bytes() != (args.output / "funding/cutoff-state.ssz").read_bytes():
        raise ValueError("competing siblings do not share the exact beacon checkpoint")
    shutil.copyfile(anchor, bundle / "anchor-state.ssz")
    for src, name in (
        (original_cl / "config.yaml", "config.yaml"),
        (original_cl / "block-32.ssz", "anchor-block.ssz"),
        (original_cl / "envelope-32.ssz", "anchor-envelope.ssz"),
        (original_cl / "block-33.ssz", "sibling-0.ssz"),
        (original_cl / "envelope-33.ssz", "sibling-0-envelope.ssz"),
        (funding_cl / "block-33.ssz", "sibling-1.ssz"),
        (funding_cl / "envelope-33.ssz", "sibling-1-envelope.ssz"),
    ):
        shutil.copyfile(src, bundle / name)
    for name, source_el in (("original", first), ("funding", second)):
        target = bundle / name
        shutil.copytree(source_el, target)
        shutil.copyfile(args.output / name / "verified/verified-el.json", target / "verified-el.json")
    ancestors = bundle / "ancestry"
    ancestors.mkdir()
    ancestry = []
    dependent = int(izar.compute_shuffling_dependent_slot(izar.compute_epoch_at_slot(35)))
    for slot in range(dependent, 32):
        name = f"block-{slot}.ssz"
        shutil.copyfile(original_cl / name, ancestors / name)
        ancestry.append(heze.SignedBeaconBlock.decode_bytes((ancestors / name).read_bytes()))
    store = run_fixture(bundle, ancestry, cutoff, (original, funding), args.replay_bundle)
    if args.restore_continuation:
        shutil.copyfile(funding_cl / "block-34.ssz", bundle / "continuation-block.ssz")
        if args.process_recovery_cap is not None:
            recovery_store = deepcopy(store)
        continue_fixture(bundle, store, args.replay_bundle)
        if args.process_recovery_cap is not None:
            cap_replay = args.output / "aligned-cap-replay"
            replay(
                args.el_anchor, args.geth_source, config, args.process_recovery_cap,
                cap_replay, funding_scenario=True, cap=True, export_cutoff=True,
            )
            process_recovery_fixture(bundle, recovery_store, args.process_recovery_cap, cap_replay, args.replay_bundle)
    native_manifests(bundle)
    if args.process_recovery_cap is not None:
        native_process_manifests(bundle)
    files = sorted(path for path in bundle.rglob("*") if path.is_file())
    inventory = {str(path.relative_to(bundle)): digest(path) for path in files}
    if args.replay_bundle is not None:
        expected_paths = {str(path.relative_to(args.replay_bundle)) for path in args.replay_bundle.rglob("*") if path.is_file()}
        if set(inventory) != expected_paths or any(
            (bundle / path).read_bytes() != (args.replay_bundle / path).read_bytes()
            for path in inventory
        ):
            raise ValueError("competing-payload replay differs from the supplied signed fixture")
    write_json(args.output / "identities.json", inventory)
    print("verified competing FULL payloads and authenticated the head switch")


if __name__ == "__main__":
    main()
