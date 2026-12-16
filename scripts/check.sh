#!/bin/bash
# Hardware-independent verification. This never connects to the CVM or starts a protected service.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/.."
python=${PYTHON:-python3}
if (( $# > 1 )) || [[ $# == 1 && $1 != --collector ]]; then
    echo "Usage: scripts/check.sh [--collector]" >&2
    exit 2
fi
export PYTHONDONTWRITEBYTECODE=1
scripts/link-actrium.sh .local/actrium
"$python" -IB scripts/test_publication.py
"$python" -m unittest discover -s images/actrium-os/dev -p 'test_*.py'
cargo fmt --all -- --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
if [[ ${1:-} == --collector ]]; then
    test "$(uname -s)" = Linux
    collector=crates/nahwa-collector/Cargo.toml
    cargo fmt --manifest-path "$collector" -- --check
    cargo test --locked --manifest-path "$collector"
    cargo clippy --locked --manifest-path "$collector" --all-targets -- -D warnings
fi
echo "Hardware-independent checks passed"
