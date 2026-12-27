"""A signed fork-choice fixture anchored to the replayed Izar epoch boundary."""

import json

from consensus_prefix import as_hex, izar, write_json
from eth_consensus_specs.test.helpers.attestations import get_valid_attestation
from izar_epoch import committee_signers, signed_attestation


def make_vote(anchor, siblings):
    by_root = {izar.hash_tree_root(block.message): block.message for block in siblings}
    target = min(by_root)
    slot = by_root[target].slot
    ready = anchor.copy()
    izar.process_slots(ready, izar.Slot(slot + 1))
    core = set(izar.get_attesting_set(ready, izar.get_current_epoch(ready)).core)
    for index, members in committee_signers(ready, slot):
        if members & core:
            voter = min(members & core)
            break
    else:
        raise ValueError("fixture has no registered core voter at the sibling slot")
    vote = get_valid_attestation(
        izar, ready, slot=slot, index=izar.CommitteeIndex(index), payload_index=0,
        beacon_block_root=target, filter_participant_set=lambda members: set(members) & {voter},
    )
    vote.signature = signed_attestation(ready, vote.data, [voter], 52)
    return vote


def checkpoint_store(anchor, anchor_block, ancestry, dependent):
    store = izar.get_forkchoice_store(anchor, anchor_block.message)
    # Lookup context comes from the independently replayed pre-anchor history.
    parents = {}
    child = anchor_block.message
    for signed in reversed(ancestry):
        parent = signed.message
        root = izar.hash_tree_root(parent)
        if child.parent_root != root or parent.slot >= child.slot:
            raise ValueError("fork-choice checkpoint ancestry is not a contiguous verified path")
        parents[root] = parent
        child = parent
        if parent.slot <= dependent:
            break
    if child.slot > dependent:
        raise ValueError("verified fork-choice shuffling ancestor is missing")
    store.blocks.update(parents)
    return store, parents


def run_fork_choice(anchor, anchor_block, ancestry, siblings, vote):
    roots = [izar.hash_tree_root(block.message) for block in siblings]
    slot = siblings[0].message.slot
    if (
        roots[0] == roots[1]
        or any(block.message.slot != slot for block in siblings)
        or any(block.message.parent_root != izar.hash_tree_root(anchor_block.message) for block in siblings)
    ):
        raise ValueError("fork-choice fixture must contain distinct siblings on the replayed anchor")
    if vote.data.beacon_block_root != min(roots):
        raise ValueError("fixture vote must target the sibling that loses the tie-break")

    dependent = izar.compute_shuffling_dependent_slot(izar.compute_epoch_at_slot(slot + 1))
    store, parents = checkpoint_store(anchor, anchor_block, ancestry, dependent)

    # Admit both after their slot so neither can receive proposer boost.
    tick = izar.compute_time_at_slot_ms(store.genesis_time_ms, slot + 1)
    izar.on_tick(store, tick)
    for sibling in siblings:
        izar.on_block(store, sibling)
    before = izar.get_head(store)
    if before.root != max(roots) or before.payload_status != izar.PAYLOAD_STATUS_EMPTY:
        raise ValueError("equal-weight siblings did not use the expected empty-node tie-break")

    invalid = vote.copy()
    invalid.signature[0] = izar.XMSSSignature()
    try:
        izar.on_attestation(store, invalid)
    except AssertionError:
        if store.latest_messages or izar.get_head(store) != before:
            raise ValueError("an invalid fork-choice vote affected the head")
    else:
        raise ValueError("fork choice accepted a bad vote signature")

    izar.on_attestation(store, vote)
    after = izar.get_head(store)
    if after.root != min(roots) or after.payload_status != izar.PAYLOAD_STATUS_EMPTY:
        raise ValueError("the genuine core vote did not change the empty-node head")
    if set(store.blocks) != {*parents, *roots, izar.hash_tree_root(anchor_block.message)}:
        raise ValueError("fork-choice fixture lost one of the competing histories")
    return {
        "anchor_slot": int(anchor.slot),
        "anchor_root": as_hex(izar.hash_tree_root(anchor_block.message)),
        "anchor_state_root": as_hex(izar.hash_tree_root(anchor)),
        "shuffling_dependent_slot": int(dependent),
        "ancestry": [
            {"slot": int(block.slot), "root": as_hex(root), "path": f"consensus/block-{block.slot}.ssz"}
            for root, block in reversed(list(parents.items()))
        ],
        "sibling_slot": int(slot),
        "tick_ms": int(tick),
        "siblings_in_import_order": [as_hex(root) for root in roots],
        "head_before": as_hex(before.root),
        "head_after": as_hex(after.root),
        "payload_status": "empty",
        "voters": sorted(int(index) for index in store.latest_messages),
        "bad_vote_signature_rejected": True,
    }


def write_fork_choice(directory, anchor, anchor_block, ancestry, siblings):
    vote = make_vote(anchor, siblings)
    manifest = run_fork_choice(anchor, anchor_block, ancestry, siblings, vote)
    directory.mkdir()
    (directory / "anchor-state.ssz").write_bytes(anchor.encode_bytes())
    (directory / "anchor-block.ssz").write_bytes(anchor_block.encode_bytes())
    for index, block in enumerate(siblings):
        (directory / f"sibling-{index}.ssz").write_bytes(block.encode_bytes())
    (directory / "attestation.ssz").write_bytes(vote.encode_bytes())
    write_json(directory / "manifest.json", manifest)
    print("reference Izar fork choice changed head after the genuine core vote")


def replay_fork_choice(directory, anchor, anchor_block, ancestry, first_sibling):
    if (
        (directory / "anchor-state.ssz").read_bytes() != anchor.encode_bytes()
        or (directory / "anchor-block.ssz").read_bytes() != anchor_block.encode_bytes()
        or (directory / "sibling-0.ssz").read_bytes() != first_sibling.encode_bytes()
    ):
        raise ValueError("fork-choice input does not extend the verified anchor history")
    second = izar.SignedBeaconBlock.decode_bytes((directory / "sibling-1.ssz").read_bytes())
    vote = izar.Attestation.decode_bytes((directory / "attestation.ssz").read_bytes())
    actual = run_fork_choice(anchor, anchor_block, ancestry, (first_sibling, second), vote)
    if actual != json.loads((directory / "manifest.json").read_text()):
        raise ValueError("replayed fork-choice decisions differ")
    print("reference Izar fork choice replayed the competing heads")
