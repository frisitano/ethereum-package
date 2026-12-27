#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( $# != 2 )); then
    echo "usage: $0 LIGHTHOUSE_REPOSITORY NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
source_dir=$1
output_dir=$2
probe="$(cd "$(dirname "$0")" && pwd)/lighthouse_fork_test.rs"
revision=9ea2f49098de2255618da8fb9333e020ebdfd414
git -C "$source_dir" cat-file -e "$revision^{commit}"
mkdir "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
git -C "$source_dir" archive "$revision" | tar -x -C "$output_dir"

cd "$output_dir"
cp "$probe" consensus/types/tests/paired_history_fork.rs
cat >> consensus/types/Cargo.toml <<'TOML'

[[test]]
name = "paired_history_fork"
path = "tests/paired_history_fork.rs"
TOML
rustup run 1.91.0 rustc --version
CARGO_TARGET_DIR="$output_dir/target" rustup run 1.91.0 cargo test --locked -j 4 \
    -p types --test paired_history_fork -- --nocapture
