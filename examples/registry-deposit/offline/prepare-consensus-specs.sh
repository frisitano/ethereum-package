#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( $# != 2 )); then
    echo "usage: $0 CONSENSUS_SPECS_REPOSITORY NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
source_dir=$1
output_dir=$2
revision=8009b67c6e31401b37ec76f4cf733457b4448263
git -C "$source_dir" cat-file -e "$revision^{commit}"
mkdir "$output_dir"
git -C "$source_dir" archive "$revision" | tar -x -C "$output_dir"

cd "$output_dir"
export UV_PYTHON_DOWNLOADS=never
uv sync --locked --extra test
uv run --locked --extra test python -m pysetup.generate_specs --all-forks
