#!/bin/bash
# Select the public checkout without writing into it or copying any credentials.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/.."
if [[ $# != 1 ]]; then
    echo "Usage: scripts/link-actrium.sh /absolute/path/to/actrium" >&2
    exit 2
fi
source_root=$(realpath "$1")
revision=$(sed -n 's/^actrium_revision = "\([a-f0-9]*\)"$/\1/p' images/actrium-os/runtime.toml)
[[ $revision =~ ^[0-9a-f]{40}$ ]] || { echo "Invalid Actrium revision pin." >&2; exit 1; }
git_source() {
    git --no-replace-objects -C "$source_root" "$@"
}
test "$(git_source rev-parse --show-toplevel)" = "$source_root"
if [[ $(git_source rev-parse --verify HEAD) != "$revision" ]] ||
   ! git_source diff --quiet --no-ext-diff HEAD -- ||
   [[ -n $(git_source ls-files --others --exclude-standard) ]]; then
    echo "Expected the clean public revision from runtime.toml." >&2
    exit 1
fi
test -f "$source_root/Cargo.toml"
test -f "$source_root/crates/actr-protocol/src/verifier/compute.rs"
test -f "$source_root/crates/actr-protocol/src/verifier/compute/receipt.rs"
mkdir -p .local
if [[ -L .local/actrium && $(realpath .local/actrium) == "$source_root" ]]; then
    exit 0
fi
if [[ -L .local/actrium || -e .local/actrium ]]; then
    echo "A different Actrium checkout is already selected." >&2
    exit 1
fi
ln -s "$source_root" .local/actrium
