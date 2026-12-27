#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( $# != 2 )) && [[ $# != 4 || $3 != --verify ]]; then
    echo "usage: $0 PINNED_GETH_REPOSITORY NEW_OUTPUT_DIRECTORY [--verify EL_WITNESS_DIRECTORY]" >&2
    exit 2
fi
if (( $# == 4 )); then
    export PAIRED_HISTORY_INPUT="$(cd "$4" && pwd)"
fi
source_dir=$1
output_dir=$2
probe="$(cd "$(dirname "$0")" && pwd)/geth_prefix_test.go"
revision=7279a34ee43a4ab3c4243eabe5be548226149acf
git -C "$source_dir" cat-file -e "$revision^{commit}"
mkdir "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
mkdir "$output_dir/geth"
git -C "$source_dir" archive "$revision" | tar -x -C "$output_dir/geth"

python3 - "$output_dir" "$probe" <<'PY'
import json
from pathlib import Path
import sys

output, probe = map(Path, sys.argv[1:])
overlay = {"Replace": {str(output / "geth/core/paired_history_test.go"): str(probe)}}
(output / "overlay.json").write_text(json.dumps(overlay))
PY

export CGO_ENABLED=0 GOTOOLCHAIN=local
cd "$output_dir/geth"
go version
if (( $# == 4 )); then
    PAIRED_HISTORY_OUTPUT="$output_dir/verified-el.json" \
        go test -mod=readonly -p 4 -overlay "$output_dir/overlay.json" ./core \
        -run '^TestOfflineVerifiedELRecords$' -count=1 -v
    exit
fi
for run in run-1 run-2; do
    PAIRED_HISTORY_OUTPUT="$output_dir/$run" \
        go test -mod=readonly -p 4 -overlay "$output_dir/overlay.json" ./core \
        -run '^TestOfflineMigrationParentPrefix$' -count=1 -v
done
diff -r "$output_dir/run-1" "$output_dir/run-2"
