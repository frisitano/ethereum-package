"""Signed operation fixtures for the accepted first Izar epoch."""

from consensus_prefix import izar
from eth_consensus_specs.test.helpers.attestations import get_valid_attestation
from eth_consensus_specs.test.helpers.attester_slashings import get_valid_attester_slashing_by_indices
from eth_consensus_specs.test.helpers.keys import pubkey_to_privkey
from eth_consensus_specs.test.helpers.proposer_slashings import get_valid_proposer_slashing


OPERATIONS = ("attestations", "attester_slashings", "proposer_slashings")


def fixture_key(state, index):
    key = pubkey_to_privkey[state.validators[index].pubkey]
    return izar.Bytes32(key.to_bytes(32, "big"))


def signed_attestation(state, data, indices, leaf):
    return izar.XMSSSignatures(data=[
        izar.get_attestation_signature(state, data, fixture_key(state, index), izar.Uint64(leaf))
        for index in sorted(indices)
    ])


def committee_signers(state, slot):
    count = izar.get_committee_count_per_slot(state, izar.compute_epoch_at_slot(slot))
    for index in range(count):
        committee = izar.get_beacon_committee(state, izar.Slot(slot), izar.CommitteeIndex(index))
        participants = {
            i for i in committee
            if state.validators[i].pubkey in pubkey_to_privkey and not state.validators[i].slashed
        }
        if participants:
            yield index, participants


def future_proposers(state):
    epoch = izar.get_current_epoch(state)
    boundary = izar.compute_start_slot_at_epoch(epoch + 1)
    advanced = state.copy()
    izar.process_slots(advanced, boundary)
    remaining = state.proposer_lookahead[state.slot % izar.SLOTS_PER_EPOCH:]
    return {*remaining, izar.get_beacon_proposer_index(advanced)}


def add_operation(state, block, operation):
    slot = int(block.slot)
    if operation == "attestations":
        first = int(izar.compute_start_slot_at_epoch(izar.get_current_epoch(state)))
        for attested_slot in range(slot - 1, first - 1, -1):
            candidate = next(committee_signers(state, attested_slot), None)
            if candidate is not None:
                committee, participants = candidate
                break
        else:
            raise ValueError("no registered attester before the inclusion slot")
        attestation = get_valid_attestation(
            izar, state, slot=izar.Slot(attested_slot), index=izar.CommitteeIndex(committee),
            payload_index=0, filter_participant_set=lambda members: set(members) & participants,
        )
        attestation.signature = signed_attestation(
            state, attestation.data, izar.get_attesting_indices(state, attestation),
            20 if slot <= 40 else 30 + (slot - 41) // 4,
        )
        block.body.attestations.append(attestation)
        return

    reserved = future_proposers(state)
    first_slot = izar.compute_start_slot_at_epoch(izar.get_current_epoch(state))
    if operation == "attester_slashings":
        for prior in range(slot - 1, first_slot - 1, -1):
            candidates = set().union(*(members for _, members in committee_signers(state, prior))) - reserved
            if candidates:
                break
        else:
            raise ValueError("no registered attester available for a genuine slashing fixture")
        slashing = get_valid_attester_slashing_by_indices(
            izar, state, [min(candidates)], slot=izar.Slot(prior),
        )
        for leaf, vote in enumerate((slashing.attestation_1, slashing.attestation_2), start=21):
            vote.signature = signed_attestation(state, vote.data, vote.attesting_indices, leaf)
        block.body.attester_slashings.append(slashing)
        return

    for prior in range(slot - 1, first_slot - 1, -1):
        index = state.proposer_lookahead[prior % izar.SLOTS_PER_EPOCH]
        if index not in reserved and not state.validators[index].slashed:
            break
    else:
        raise ValueError("no earlier unslashed proposer available for a genuine slashing fixture")
    slashing = get_valid_proposer_slashing(izar, state, slashed_index=index, slot=izar.Slot(prior))
    for leaf, header in enumerate((slashing.signed_header_1, slashing.signed_header_2), start=23):
        domain = izar.get_domain(state, izar.DOMAIN_BEACON_PROPOSER, izar.compute_epoch_at_slot(header.message.slot))
        header.signature = izar.xmss_sign(
            fixture_key(state, index), izar.Uint64(leaf), izar.compute_signing_root(header.message, domain),
        )
    block.body.proposer_slashings.append(slashing)


def check_operation(state, block, operation):
    for name in OPERATIONS:
        if len(getattr(block.body, name)) != int(name == operation):
            raise ValueError(f"unexpected {name} fixture length")
    if operation == "attestations":
        indices = izar.get_attesting_indices(state, block.body.attestations[0])
        if not indices or not all(state.current_epoch_participation[i] for i in indices):
            raise ValueError("valid attestation did not record participation")
    elif operation == "attester_slashings":
        pair = block.body.attester_slashings[0]
        for index in set(pair.attestation_1.attesting_indices) & set(pair.attestation_2.attesting_indices):
            if not state.validators[index].slashed:
                raise ValueError("valid attester slashing did not slash the validator")
    elif operation == "proposer_slashings":
        index = block.body.proposer_slashings[0].signed_header_1.message.proposer_index
        if not state.validators[index].slashed:
            raise ValueError("valid proposer slashing did not slash the validator")


def invalid_operation(state, signed, operation):
    """Keep the outer proposer signature valid while invalidating one operation signature."""
    block = signed.message.copy()
    item = getattr(block.body, operation)[0]
    if operation == "attestations":
        item.signature[0] = izar.XMSSSignature()
    elif operation == "attester_slashings":
        item.attestation_2.signature[0] = izar.XMSSSignature()
    else:
        item.signed_header_2.signature = izar.XMSSSignature()
    signature = izar.get_block_signature(
        state, block, fixture_key(state, block.proposer_index),
        izar.Uint64(900 + OPERATIONS.index(operation)),
    )
    return izar.SignedBeaconBlock(message=block, signature=signature)


def check_invalid_signature(state, valid, invalid, operation):
    """Identify rejection at operation verification before checking the whole block."""
    def process(block):
        ready = state.copy()
        item = getattr(block.body, operation)[0]
        if operation == "attestations":
            izar.process_attestation(ready, item, ready.latest_block_header.slot)
        elif operation == "attester_slashings":
            izar.process_attester_slashing(ready, item)
        else:
            izar.process_proposer_slashing(ready, item)

    process(valid)
    try:
        process(invalid)
    except AssertionError:
        return
    raise ValueError(f"accepted invalid {operation} signature in operation processing")
