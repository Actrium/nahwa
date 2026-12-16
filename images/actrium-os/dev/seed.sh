#!/bin/bash
# Build the Ubuntu development root and an independent matching toolchain.
set -euo pipefail
image=$(dirname "$(dirname "$(realpath "$0")")")
python3 "$image/check-mkosi.py"
kernel=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["build"]["kernel"])' "$image/runtime.toml")
epoch=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["build"]["source_date_epoch"])' "$image/runtime.toml")
work=$(realpath -m "$1")
mkdir -m 700 -- "$work"
mkdir -p "$work"/{config/mkosi.profiles,out,workspace,cache,packages,tmp}
cp "$image"/mkosi/mkosi{,.tools}.conf "$work/config/"
cp "$image"/mkosi/mkosi.profiles/*.conf "$work/config/mkosi.profiles/"
export TMPDIR="$work/tmp"
options=()
if [[ $# -eq 2 ]]; then
    # Optional offline mirror configuration. Keep apt signature checks enabled.
    sandbox=$(realpath -e "$2")
    options+=(--sandbox-tree="$sandbox" --tools-tree-sandbox-tree="$sandbox")
fi
# Pin both halves of the kernel package set in the native UEFI profile.
for name in linux-headers linux-image linux-modules linux-modules-extra; do
    grep -Fxq "        $name-$kernel" "$work/config/mkosi.profiles/uefi.conf"
done
mkosi --directory "$work/config" --profile oci_h20,uefi --source-date-epoch="$epoch" \
    --output-directory "$work/out" --workspace-directory "$work/workspace" \
    --cache-directory "$work/cache" --package-cache-directory "$work/packages" \
    "${options[@]}" build
test -s "$work/out/actrium-os-oci-h20-seed.tar"
test -s "$work/out/actrium-os-oci-h20-seed.manifest"
test -f "$work/config/mkosi.tools/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
