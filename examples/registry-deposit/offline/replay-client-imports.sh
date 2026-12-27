#!/usr/bin/env bash
set -euo pipefail
umask 077
export NO_COLOR=1

if (( $# != 4 )); then
    echo "usage: $0 GETH_BINARY RETH_BINARY GETH_WITNESS_RUN NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
geth="$(realpath "$1")"
reth="$(realpath "$2")"
witness="$(realpath "$3")"
mkdir "$4"
output="$(realpath "$4")"

printf '%s  %s\n' \
    75dc2b0ec8052c287319311e7ac4bf6a6509d4614b60cd0c36bfb91e26900f0d "$geth" \
    94a287447ccffe48565bd48da4fe51e51723ff2fc1279bf2d0a3621e0e4e5117 "$reth" \
    | sha256sum --check

for label in candidate sealed; do
    genesis="$witness/$label-genesis.json"
    "$geth" --datadir "$output/geth-$label" init "$genesis" > "$output/geth-$label.log" 2>&1
    "$reth" init --chain "$genesis" --datadir "$output/reth-$label" \
        --log.file.directory "$output/reth-logs" > "$output/reth-$label-init.log" 2>&1
    "$reth" import --chain "$genesis" --datadir "$output/reth-$label" \
        --log.file.directory "$output/reth-logs" "$witness/prefix.rlp" \
        > "$output/reth-$label-prefix.log" 2>&1
    rg -F 'Import complete. Total: 1/1 blocks' "$output/reth-$label-prefix.log"
done

"$reth" import --chain "$witness/sealed-genesis.json" --datadir "$output/reth-sealed" \
    --log.file.directory "$output/reth-logs" "$witness/cutoff.rlp" "$witness/next.rlp" \
    > "$output/reth-sealed-cutoff.log" 2>&1
rg -F 'Import complete. Total: 2/2 blocks' "$output/reth-sealed-cutoff.log"

# Reth can report an invalid block and return success after retaining the prefix.
"$reth" import --chain "$witness/candidate-genesis.json" --datadir "$output/reth-candidate" \
    --log.file.directory "$output/reth-logs" "$witness/cutoff.rlp" \
    > "$output/reth-unsealed-cutoff.log" 2>&1
rg -F 'unexpected fixture migration parent' "$output/reth-unsealed-cutoff.log"
rg -F 'Import complete. Total: 0/1 blocks' "$output/reth-unsealed-cutoff.log"
