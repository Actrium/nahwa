#!/bin/bash
# Compile only guest modules. Never install into the builder's module tree.
set -euo pipefail
tools=$(realpath -e "$1")
source=$(realpath -e "$2")
mkdir -m 700 -- "$3"
out=$(realpath -e "$3")
manifest="$(dirname "$(dirname "$(realpath "$0")")")/runtime.toml"
get_pin() { python3 -c 'import sys,tomllib;print(tomllib.load(open(sys.argv[1],"rb"))[sys.argv[2]][sys.argv[3]])' "$manifest" "$1" "$2"; }
release=$(get_pin build kernel)
epoch=$(get_pin build source_date_epoch)
driver=$(get_pin nvidia driver)
test -s "$tools/boot/vmlinuz-$release"
test -s "$tools/usr/src/linux-headers-$release/Module.symvers"
# The source cache is owned by the runner. The isolated compiler needs a
# private writable copy even when the outer build runs as root.
cp -a --no-preserve=ownership "$source/." "$out/"
bwrap --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind "$tools" / --dev /dev --proc /proc --tmpfs /tmp \
    --bind "$out" /tmp/nvidia --chdir /tmp/nvidia \
    --setenv PATH /usr/bin:/usr/sbin --setenv SOURCE_DATE_EPOCH "$epoch" \
    -- make -j"${JOBS:-4}" KERNEL_UNAME="$release" \
    NV_KERNEL_MODULES="nvidia nvidia-uvm" modules
for module in "$out/nvidia.ko" "$out/nvidia-uvm.ko"; do
    test "$(modinfo -F version "$module")" = "$driver"
    test "$(modinfo -F license "$module")" = 'Dual MIT/GPL'
    test "$(modinfo -F vermagic "$module" | cut -d ' ' -f1)" = "$release"
done
