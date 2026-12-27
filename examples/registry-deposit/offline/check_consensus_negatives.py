#!/usr/bin/env python3
"""Reject altered inputs through the pinned Heze transition and envelope verifier."""

import argparse
import json
from pathlib import Path

from consensus_prefix import (
    ReplayedExecution,
    configure,
    heze,
    initialize,
    izar,
    load_anchor,
    replay,
    signing_context,
)
from consensus_transition import verify_izar_block
from eth_consensus_specs.utils import bls, xmss


def reject(label, verify):
    try:
        verify()
    except AssertionError:
        print(f"rejected {label}")
    else:
        raise RuntimeError(f"accepted {label}")


def resign(state, block):
    ready, _, proposer = signing_context(state, int(block.slot))
    signing_root = heze.compute_signing_root(
        block, heze.get_domain(ready, heze.DOMAIN_BEACON_PROPOSER)
    )
    return heze.SignedBeaconBlock(
        message=block,
        signature=bls.Sign(int(proposer) + 1, signing_root),
    )


def main():
    if not __debug__ or not bls.bls_active or not xmss.xmss_active:
        raise RuntimeError("reference assertions and BLS verification must be enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config_template", type=Path)
    parser.add_argument("el_anchor", type=Path)
    parser.add_argument("cl_history", type=Path)
    parser.add_argument("reexecuted_el", type=Path)
    parser.add_argument("--full-transition", action="store_true")
    opts = parser.parse_args()

    config = configure(opts.config_template)
    source = opts.cl_history
    execution = ReplayedExecution(json.loads(opts.reexecuted_el.read_text()))
    if not opts.full_transition:
        replay(opts.el_anchor, config, source, execution)
    genesis = initialize(load_anchor(opts.el_anchor))
    first = heze.SignedBeaconBlock.decode_bytes((source / "block-1.ssz").read_bytes())
    last = heze.SignedBeaconBlock.decode_bytes((source / "block-3.ssz").read_bytes())
    envelope = heze.SignedExecutionPayloadEnvelope.decode_bytes(
        (source / "envelope-1.ssz").read_bytes()
    )

    bad_signature = first.copy()
    bad_signature.signature = heze.BLSSignature()
    reject("block signature", lambda: heze.state_transition(genesis.copy(), bad_signature))
    reject("missing historical block", lambda: heze.state_transition(genesis.copy(), last))

    mutated_genesis = genesis.copy()
    mutated_genesis.genesis_time += 1
    reject("altered genesis", lambda: heze.state_transition(mutated_genesis, first))

    bad_root = first.message.copy()
    bad_root.state_root = heze.Root()
    bad_root_signed = resign(genesis, bad_root)
    reject("altered state root", lambda: heze.state_transition(genesis.copy(), bad_root_signed))

    after_first = genesis.copy()
    heze.state_transition(after_first, first)
    bad_envelope = envelope.copy()
    bad_envelope.signature = heze.BLSSignature()
    reject(
        "payload envelope signature",
        lambda: heze.verify_execution_payload_envelope(after_first, bad_envelope, execution),
    )

    bad_requests = last.message.copy()
    bad_requests.body.parent_execution_requests = heze.ExecutionRequests()
    bad_requests_signed = resign(after_first, bad_requests)
    reject(
        "missing typed parent requests",
        lambda: heze.state_transition(after_first.copy(), bad_requests_signed),
    )

    if opts.full_transition:
        check_izar(source, after_first, last, opts.reexecuted_el.parent)


def check_izar(source, after_first, last, el_dir):
    cutoff_slot = int(izar.compute_start_slot_at_epoch(izar.config.IZAR_FORK_EPOCH))
    heze.state_transition(after_first, last)
    for slot in range(4, cutoff_slot):
        block = heze.SignedBeaconBlock.decode_bytes((source / f"block-{slot}.ssz").read_bytes())
        heze.state_transition(after_first, block)
    heze.process_slots(after_first, heze.Slot(cutoff_slot))
    state = izar.upgrade_to_izar(after_first)
    cutoff = izar.SignedBeaconBlock.decode_bytes((source / f"block-{cutoff_slot}.ssz").read_bytes())
    funding = izar.SignedBeaconBlock.decode_bytes((source / f"block-{cutoff_slot + 1}.ssz").read_bytes())
    bad_signature = cutoff.copy()
    bad_signature.signature = izar.XMSSSignature()
    try:
        verify_izar_block(state.copy(), bad_signature)
    except ValueError as exc:
        if str(exc) != "invalid fork-slot block signature":
            raise
        print("rejected Izar fork-slot signature")
    else:
        raise RuntimeError("accepted Izar fork-slot signature")
    verify_izar_block(state, cutoff)
    verify_izar_block(state, funding)
    raw = (source / f"envelope-{cutoff_slot + 1}.ssz").read_bytes()
    envelope = izar.SignedExecutionPayloadEnvelope.decode_bytes(raw)
    execution = ReplayedExecution(json.loads((el_dir / "next.json").read_text()), izar)
    izar.verify_execution_payload_envelope(state, envelope, execution)
    envelope.message.execution_requests = izar.ExecutionRequests()
    reject(
        "altered Izar typed request commitment",
        lambda: izar.verify_execution_payload_envelope(state, envelope, execution),
    )


if __name__ == "__main__":
    main()
