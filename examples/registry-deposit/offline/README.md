# Offline migration-parent experiment

The execution-layer probe builds a private genesis from the pinned Geth
fixture allocations and signs a fresh sequence of transactions for chain
20261224022. It builds and imports the same prefix twice, changing only the
logical migration parent in the two client extensions. The initial value is
zero. The sealed value is the hash of the imported prefix block. Geth compares
decoded settings, genesis and prefix RLP, historical request bytes, receipts,
state root, requests hash and block access list (BAL) hash. It imports cutoff
and the next funding block under the seal, rolls back to the parent and
reimports. The unsealed configuration must reject cutoff.

On Linux amd64 with Go 1.26.10, run from this directory with absolute paths
to the pinned Geth source and the accepted Linux builds:

```bash
./replay-geth-prefix.sh "$GETH_REPOSITORY" "$OUTPUT"
./replay-client-imports.sh "$GETH_BINARY" "$RETH_BINARY" "$OUTPUT/run-1" "$IMPORTS_1"
./replay-client-imports.sh "$GETH_BINARY" "$RETH_BINARY" "$OUTPUT/run-2" "$IMPORTS_2"
```

Use fresh output directories outside Git. The Geth runner archives the pinned
commit, adds the test through Go's overlay and compares the two witness
directories byte for byte. Both binaries initialize from the same genesis
JSON. The Reth command imports the prefix under both settings and imports
cutoff and the next block under the seal. Its wrong-parent import can exit
successfully after stopping at the last valid block, so the replay checks
both the execution error and imported block count. Geth uses an in-memory
proof-of-stake chain with a test engine for block construction and import.
The transactions carry real EIP-155 signatures. The beacon roots and
timestamps serve the EL experiment.

## Lighthouse checkpoint

With Rust 1.91.0 and the pinned Lighthouse build dependencies, run:

```bash
./check-lighthouse-fork.sh "$LIGHTHOUSE_REPOSITORY" "$CL_PROBE_OUTPUT"
```

The test runs the checkpoint's normal config-file parser and fork dispatch.
It schedules Izar at epoch 1 on a Heze-at-genesis config. The Izar fields
have no effect on the parsed config. Slot dispatch therefore stays on Heze,
and the fork-name parser returns `unknown fork name: izar`. The checkpoint
blocks normal Lighthouse verification through cutoff.

The Lighthouse owner can close this dependency at a linked Izar revision
with a narrow offline replay entry point. It should take a private chain
config, Heze genesis SSZ, ordered signed blocks and payload envelopes, and
the verifier's corresponding execution replay inputs. It should use normal
fork-aware decoding and signature and state-transition verification, with
execution acceptance from an in-process replay of the linked payload. It
should return the earliest failing slot or block and the recomputed
commitments. Existing Heze input should reverify. The new tests should accept
an actual sealed Heze-to-Izar history, reject a competing migration parent
and a modified genesis, signature, epoch, typed request or payload, and
reject a sequence missing the historical parent. Keep the existing parent
equality check and wire formats.

The EL experiment covers one nonempty prefix and one cutoff timeline.
The reference-spec path below adds paired genesis, signed beacon history
and typed consensus roots.

## Reference-spec paired transition

Use the pinned consensus-spec archive and its locked Python environment on
Linux. Run the commands below from this directory. The Go probe requires the
same pinned Geth source and toolchain as the execution-only experiment.

```bash
./prepare-consensus-specs.sh "$CONSENSUS_SPECS_REPOSITORY" "$SPECS"
export PYTHONPATH="$SPECS/tests/core/pyspec"
"$SPECS/.venv/bin/python" consensus_transition.py produce \
    "$SPECS/configs/minimal.yaml" "$OUTPUT/run-1/prefix.json" \
    "$GETH_REPOSITORY" "$PAIRED"
"$SPECS/.venv/bin/python" consensus_transition.py replay \
    "$SPECS/configs/minimal.yaml" "$OUTPUT/run-1/prefix.json" \
    "$GETH_REPOSITORY" "$PAIRED" --replay-output "$REPLAY"
./replay-client-imports.sh "$GETH_BINARY" "$RETH_BINARY" \
    "$PAIRED/el-aligned/execution/run-1" "$PAIRED_IMPORTS"
"$SPECS/.venv/bin/python" check_consensus_negatives.py \
    "$SPECS/configs/minimal.yaml" "$OUTPUT/run-1/prefix.json" \
    "$PAIRED/consensus" "$REPLAY/execution/run-1/prefix.json" --full-transition
```

The paired runner uses consensus spec revision
`8009b67c6e31401b37ec76f4cf733457b4448263`. Izar decodes `0x09` with
`izar.DepositRequests` and `0x0a` with `izar.TopUpRequests`, whose element
types are `izar.DepositRequest` and `izar.TopUpRequest`. The wire tags,
container fields and list bounds match revision
`add2cb5b458034677e4bd31ad056dbb31b3364a8`. Historical Heze deposit records
use `heze.DepositRequest` and `heze.DepositRequests` when verifying the
historical parent commitment. The planning checker retains its original
fixture pins.

The producer rebuilds Heze genesis using 64 signed genesis deposits and
pinned fork upgrades. It binds slot 1 to the Geth genesis and supplies the
actual beacon parent root, timestamp and RANDAO to EL block production. The
first payload carries validator and builder registration batches with
chain-bound proofs of possession. Eight known validator keys register on
the CL, and one key absent from the CL occupies the EL registry.
BLS-signed blocks carry the typed historical requests over a skipped slot,
then signed attestations finalize the known registrations. The two candidate
parent settings produce identical signed Heze histories.

At slot 32, the reference spec upgrades the finalized Heze state to Izar.
The preceding Heze beacon block has an unrevealed bid. The last admitted EL
payload is the real sealed parent from slot 1. The producer aligns the cutoff
and next execution block with the verified Izar context, checks signed
envelopes against fresh Geth imports, and carries the next block's two paid
top-ups in slot 34. Only the known key enters the consensus top-up queue. Native EL checks cover
the writer grant and revocation, consolidation exclusion, both legacy queue
enqueues at cutoff, the inhibited cutoff attempt, and rollback and reimport. The
reference replay decodes the saved signed SSZ, runs the state transitions and
signatures, and compares recomputed commitments with the manifest.

The corpus has one sealed timeline. It exercises the historical full parent
across a skipped slot and an empty beacon parent at cutoff. It still requires
a reviewed linked Lighthouse replay. The full-parent variant below uses
a separately sealed timeline. The broader deposit and cap scenario matrix
remains open.

## Verify supplied execution history for the v1 adapter

Use the EL files referenced by the v1 manifest, with the names
`sealed-genesis.json`, `prefix.rlp`, `cutoff.rlp`, `next.rlp` and their
corresponding witness JSON files. With the pinned Geth source and a fresh
output directory, run:

```bash
./replay-geth-prefix.sh "$GETH_REPOSITORY" "$VERIFIED" --verify "$BUNDLE/el"
```

This mode opens the sealed genesis and processes the supplied RLP through
Geth's state processor, state validator and chain importer. It uses the
imported parent state and exports the execution requests and block access
list recomputed during execution. It compares the witness only after that
execution and writes `verified-el.json` after all three blocks become
canonical. The supplied cutoff block must occupy the configured cutoff
height and build on the sealed migration parent.

The record set identifies the Geth revision, chain ID, genesis hash,
sealed genesis file digest and migration parent. Each case binds the slot,
block and parent hashes, beacon parent root, RLP and witness digests, and
validated state, receipt, request and BAL commitments. A consumer needs to
trust the fresh replay output and bind it to the full decoded native
payload, including transaction and withdrawal encodings, raw requests and
BAL, and the case and ancestry. This is the execution side of the offline
adapter. The native consensus driver owns the fork-aware signed-envelope
checks and the callback transport.

For the local EL top-up cap regression, set `PAIRED_HISTORY_CHECK_TOPUP_CAP=1`
when verifying the accepted bundle. After importing its sealed history, Geth
builds and imports two extra EL blocks. The first admits 32 of 33 signed
top-ups. The second admits a top-up after the block counter resets. The
probe checks exact request records, receipt status, retained payments and
validated roots. The exported v1 records still cover the original three
payloads.

## Full Heze parent at cutoff

Add `--full-heze-parent` to both the reference `produce` and `replay`
commands. Use fresh output directories for this timeline and its replay.
The producer attaches an EL payload to Heze slot 31 with actual validator
and builder PQ registration requests. It separately seals that payload
as the migration parent. The resulting EL chain uses block 3 as cutoff
and block 4 as the first funding block.

The slot-32 Izar block carries both historical lists. The replay binds
the full parent to its authenticated envelope and uses the actual bid
slot to recompute the original Heze request root. It rejects both omission
and mutation of either list through the spec's parent processing. The
existing Geth `--verify` mode also imports the four-block RLP history and
checks the separately sealed cutoff. The full-parent run uses the accepted
runtime and the existing reference-spec verification.

## Direct deposit, preregistration and finalization

Add `--funding-scenario` to both `produce` and `replay`, using new output
directories. The producer signs deposit proofs for the private chain and
appends their signed transactions to the first-open block. It checks direct
deposit, preregistration followed by finalization, and a preregistration
left pending. Finalization without a preregistration, mismatched settings,
a duplicate deposit and an invalid proof all revert.

The probe checks the imported receipts, retained payments, registry words,
and exact `0x09` records. EL rollback restores the sealed parent and removes
the funding writes. Reimport restores the same outcome. The reference
replay verifies the signed envelope and checks that its child queues the
same typed deposit amounts, settings and VRF material. It also restores
the reference cutoff checkpoint and replays the signed funding and
carriage steps.

During Geth `--verify` of this funding scenario, set
`PAIRED_HISTORY_COMPETING_NEXT_RLP` to the original empty-parent bundle's
`next.rlp` to exercise both first-open siblings. The probe restores their
common cutoff parent, imports each branch through Geth, and checks that
only the deposit branch adds the new occupied keys.

## Nested legacy calls and independent funding caps

Add `--nested-legacy` to reference `produce` and `replay`. At the
cutoff, signed contract creations deploy forwarding wrappers. Signed calls
through those wrappers pay the legacy deposit and both registration
contracts. Geth checks successful receipts, the retained payments, the
legacy deposit log, both queue advances without dequeue, and an empty
cutoff request batch. The eligible execution parent stays the same.

For the EL cap extension, use the configured reference-spec Python
environment and import `deposit_cap_inputs` from `consensus_prefix`.
Serialize its result as JSON. Set `PAIRED_HISTORY_DEPOSIT_CAP_INPUT` to
that file during the existing Geth `--verify` of the funding corpus.
The extension submits 33 distinct signed deposits and 33 signed top-ups
in one block. It checks 32 admissions per type, reverts both overflows,
checks exact request records and balances, and retries both after reset.

Stage the two emitted `cap-full` and `cap-reset` RLP and JSON pairs
alongside a copy of the base EL input. Unset the generation variable and
set `PAIRED_HISTORY_VERIFY_CAP_EXTENSION=1` for a fresh `--verify` run
over all five execution blocks. The cap extension is EL-only.

To include cap carriage in the signed CL history, use `--cap-carriage` on
both reference commands. This extends the original funding scenario. The
producer aligns the two cap blocks to the signed beacon parents at slots
34 and 35, then reimports the resulting five execution blocks through
the normal Geth verification path. Replay repeats that import before
using the payloads. The base funding blocks and their migration seal
retain their exact bytes.

Slot 35 carries the 32 deposit and 32 top-up records. Slot 36 carries
one record of each type after reset. The reference transition checks
the authenticated typed roots and pending entries at both steps. The
first-open known top-up enters the pending queue and its paid unknown
counterpart does not. Each bounded SSZ list rejects a 33rd record, and
normal parent processing rejects mutation of either carried batch.

## First Izar epoch and signed operations

Use `--izar-epoch empty` or `--izar-epoch operations` on the existing
reference produce and replay commands. Each extends the aligned cap
timeline with four signed beacon blocks and crosses the first Izar
epoch boundary at slot 40. Those blocks keep the last admitted EL tip
with empty parent carriage. The five existing EL payloads and their
record bindings remain exact.

The operations variant includes a genuine attestation at slot 37,
attester slashing at slot 38 and proposer slashing at slot 39. Each
control corrupts one inner signature and carries a valid outer proposer
signature using a separate test leaf. The producer and replay check
rejection by the specific operation processor and the whole-block
transition. The empty variant isolates the epoch boundary from the
operation paths.

## Later Izar epochs and reference fork choice

Add `--izar-epoch-count 3` to either epoch profile to extend its signed
history through slot 56, the start of Izar epoch 7. The operations
profile adds genuine attestations in epochs 5 and 6. Both continue to
bind the same five execution payloads. The default epoch count stays
at one.

The longer empty profile also emits a `fork-choice/` fixture. Its
slot-40 checkpoint and shuffling ancestors come from the verified
history. The fixture admits two signed empty-payload siblings after
slot 41, so neither receives proposer boost. The reference fork-choice
path selects the equal-weight tie-break winner, rejects a bad vote
signature, then switches heads after an authenticated core vote for
the other sibling. Replay checks the event outcomes against the fixture
manifest. This exercises reference fork choice through the spec's store
and event functions. The native offline history CLI still consumes a
linear block sequence.

## Competing FULL payloads

Run `competing_payload.py CONFIG EL_ANCHOR GETH ORIGINAL FUNDING OUTPUT`
with the same pinned reference Python and Geth environment used by the
paired runner. Supply the original and funding producer directories. The
command reuses normal signed history replay and fresh Geth verification
for both branches. It requires the exact same sealed cutoff, beacon
checkpoint and eligible EL parent. The fixture carries the accepted
signed cutoff envelope and both existing first-open signed blocks and
envelopes. It authenticates each envelope against that branch's fresh
execution record before admitting its payload to reference fork choice.

At tick 35 a genuine core attestation for slot 34 switches the FULL head
between those siblings. The reference rejects a child without its anchor
payload, an invalid envelope signature, the other sibling's execution
record, a FULL vote without its payload and an invalid vote signature.
Use `--replay-bundle OUTPUT/bundle` with a fresh output directory to
verify the saved signed vote again and reproduce the whole bundle.
The generated Lighthouse manifests use the separately owned native
fork-choice contract. No RPC or Engine process is part of this runner.

Add `--restore-continuation` to produce and replay the extension after
the FULL switch. The existing signed funding child carries the funded
parent's verified requests. It is admitted late at tick 35, so the
original voted FULL head remains until a genuine slot-35 vote delivered
at tick 36 selects the EMPTY child. Reference replay checks that
sequence continuously. The generated native manifest inserts a
persistent-store reopen at tick 35, before admitting the child.
Companion manifests remove the expected results or exercise bad child
and vote signatures and a vote for an unknown child. No new execution
payload is needed.

To create separate-process recovery evidence, also pass
`--process-recovery-cap ALIGNED_CAP_PRODUCER_DIRECTORY`. This replays
the accepted aligned cap history and reexecutes its five EL blocks
through the normal verified Geth path before staging the exact
cap-full block, envelope, witness and records.

The queue fixture submits the genuine continuation vote at tick 35
before it can take effect. A checkpoint and resume use the same pinned
manifest. At tick 36 the resumed native instance requires redelivery
of the same signed vote. The continuous run applies the queued vote
as the tick advances. Reference replay checks the before/after head
commitments using the normal attestation eligibility and transition
functions.

The other recovery fixture introduces the signed cap child after
resume, binds its envelope to the restored funding parent and the
independently verified cap-full record, then votes for the FULL node.
Wrong-record and unavailable-payload controls use the same restored
history. The separate native entry point owns the disk checkpoint and
subsequent process restart.
