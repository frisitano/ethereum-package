# Scheduled offline registry and builder replay

This fixture driver pairs the existing offline consensus producer with the
normal EELS fork dispatcher. Provision the exact dependency sources and lock
files in [scheduled-replay-dependencies.json](scheduled-replay-dependencies.json).
The driver checks source fingerprints for the EELS CLI and lock, the generated
minimal CL modules and config, and the runtime installed at the cutoff. The
parent integration controls source acquisition and verifies the full Git trees
and lock identities before provisioning. The native t8n/EEST profile is a
separate dependency and is not required by this driver.

Use CPython 3.12 for EELS. Provision its environment with the source's required
uv version and `uv sync --offline --locked --no-default-groups --group test`.
Generate the CL minimal reference modules from its reviewed commit in a separate
locked environment. Run with assertions enabled and the exact generated modules
and helpers importable by the CL interpreter.

```sh
"$CL_PYTHON" scheduled_native_replay.py \
  --input "$PRIVATE_PHASED_INPUT" --expected-witness "$PRIVATE_EL_WITNESS" \
  --config "$PINNED_MINIMAL_CONFIG" --el-source "$EELS_SOURCE" \
  --el-python "$EELS_PYTHON" --output "$NEW_PRIVATE_OUTPUT"
```

Supply the four-block native EELS adapter input with chain ID, canonical
genesis block RLP, allocation, coverage block 2, cutoff block 3 and signed
transaction bodies and contexts. The allocation carries the checked
pre-coverage SYSTEM grant. The phased schedule enqueues at slot 1, dequeues at slot 2, carries
the Heze payload at slot 4 after skipped slot 3, and produces cutoff and
first-open at slots 32/33 with carriage at 34. The driver derives the beacon
context independently and verifies it against the supplied fields before
dispatch. The separately supplied EL witness array is used only for comparison
with normal replay. It is never passed to the dispatcher. The builder negative
omits the typed full-parent record in the inner commitment check.

The package is source-only. Fixture genesis and allocations, signed transactions
and proofs, SSZ and EL witnesses, logs, keys, credentials, local environments,
host paths, review metadata, and the Engine packet are caller-owned or private.
The driver accepts no runtime override, migration or activation-parent override.
Use only deterministic fixture identities from the existing reference producer.
No optional execution client or Engine endpoint is required.
