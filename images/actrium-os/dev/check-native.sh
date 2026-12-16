#!/bin/bash
# Read-only local preflight for a separately booted, unassigned native canary.
# Run only through an independently authorized provisioning mechanism.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
fail() { echo "Native preflight stopped at $1" >&2; exit 1; }
[[ $# == 4 && $1 =~ ^[0-9a-f]{64}$ && $2 =~ ^[0-9a-f]{64}$ && -n $3 &&
   $4 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "expected OS root, Runtime root, device name and driver version"
[[ $EUID == 0 && $(uname -m) == x86_64 && -d /sys/firmware/efi ]] || fail "native guest environment"
for item in ID=actrium-os ID_LIKE=ubuntu VERSION_CODENAME=noble VERSION_ID=24.04 VARIANT_ID=oci_gpu_preview; do
    grep -Fxq "$item" /etc/os-release || fail "OS identity"
done
grep -qw tdx_guest /proc/cpuinfo || fail "native CPU TEE"
[[ -c /dev/tdx_guest && -d /sys/kernel/config/tsm/report &&
   -s /sys/firmware/acpi/tables/data/CCEL ]] || fail "attestation interfaces"
secure=(/sys/firmware/efi/efivars/SecureBoot-*)
[[ ${#secure[@]} == 1 && -f ${secure[0]} && ! -L ${secure[0]} ]] || fail "EFI Secure Boot variable"
[[ $(od -An -t u1 -j 4 -N 1 "${secure[0]}" | tr -d '[:space:]') == 1 ]] || fail "Secure Boot state"

verify_volume() {
    local name=$1 path=$2 expected=$3
    [[ $(findmnt -n -M "$path" -o SOURCE) == "/dev/mapper/$name" ]] || fail "$name mount"
    [[ $(findmnt -n -M "$path" -o FSTYPE) == squashfs ]] || fail "$name filesystem"
    findmnt -n -M "$path" -o OPTIONS | tr ',' '\n' | grep -qx ro || fail "$name read-only flag"
    dmsetup status "$name" | grep -Eq '^[0-9]+ [0-9]+ verity V$' || fail "$name state"
    dmsetup table "$name" | awk -v expected="$expected" '
        $3 == "verity" && $4 == 1 && $7 == 4096 && $8 == 4096 && $11 == "sha256" && $12 == expected { valid++ }
        END { exit !(NR == 1 && valid == 1) }
    ' || fail "$name root digest"
}
verify_volume actrium-root / "$1"
verify_volume actrium-runtime /opt/actr/runtime "$2"
for unit in actrium-check.service actrium-h20.service actrium-provision.service; do
    systemctl is-active --quiet "$unit" || fail "boot checks"
done
[[ -s /run/actrium/provision.state && ! -L /run/actrium/provision.state ]] || fail "provisioning status"
[[ -x /usr/sbin/blkid && -x /usr/sbin/veritysetup ]] || fail "block device tools"
for tool in systemctl systemd-run nsenter timeout ip mount umount unshare findmnt mktemp \
    bwrap umoci nvidia-smi timedatectl networkctl lsblk systemd-analyze openssl setpriv; do
    [[ -x /usr/bin/$tool ]] || fail "missing launcher tool"
done
[[ $(realpath -e /usr/sbin/ip) == /usr/bin/ip ]] || fail "iproute2 alias"
/usr/sbin/ip -j link show lo >/dev/null || fail "network namespace tooling"
[[ -c /dev/fuse && ! -L /dev/fuse && $(stat -c '%u:%t:%T' /dev/fuse) == 0:a:e5 &&
   -c /dev/loop-control && ! -L /dev/loop-control &&
   $(stat -c '%u:%t:%T' /dev/loop-control) == 0:a:ed ]] || fail "model or runtime mount devices"
for fs in fuse overlay squashfs ext4; do
    grep -qw "$fs" /proc/filesystems || fail "required filesystem"
done
[[ -d /data && ! -L /data && $(stat -c %u /data) == 0 ]] || fail "data mountpoint"
if findmnt -n -M /data >/dev/null; then
    mode=$(stat -c %a /data)
    (( (8#$mode & 0022) == 0 )) || fail "writable data root"
else
    [[ $(stat -c %a /data) == 711 && -z $(ls -A /data) ]] || fail "unprovisioned data root"
fi
lib=/usr/lib/x86_64-linux-gnu
for name in libcuda.so.1 libnvidia-ml.so.1 libnvidia-ptxjitcompiler.so.1 \
    libnvidia-nvvm.so.4 "libnvidia-gpucomp.so.$4" libnvidia-allocator.so.1 \
    "libnvidia-pkcs11-openssl3.so.$4"; do
    [[ $(realpath -e "$lib/$name") == "$lib/${name%%.so.*}.so.$4" ]] || fail "driver alias"
done
runtime=/opt/actr/runtime/bin/actr
[[ $(realpath -e /usr/local/bin/actr) == "$runtime" ]] || fail "Runtime path"
[[ $(stat -c '%u:%G:%a' /opt/actr/agent/actr) == 0:asp-agent:750 &&
   $(stat -c '%u:%g:%a' /opt/actr/launcher/actr) == 0:0:700 &&
   $(stat -c '%u:%g:%a' /usr/local/libexec/nahwa-provision) == 0:0:700 ]] || fail "service role ownership"
probe=/usr/local/libexec/actrium-profiles
setpriv --reuid=asp-agent --regid=asp-agent --clear-groups --no-new-privs "$probe" agent || fail "ASP interface"
setpriv --reuid=asp-service --regid=asp-service --clear-groups --no-new-privs "$probe" runtime || fail "OCI interface"
"$probe" launcher || fail "launcher interface"
[[ $(nvidia-smi --query-gpu=name,driver_version --format=csv,noheader) == "$3, $4" &&
   $(cat /sys/module/nvidia/version) == "$4" && ! -e /dev/nvidia1 ]] || fail "device inventory"
for node in /dev/nvidia0 /dev/nvidiactl /dev/nvidia-uvm; do
    [[ -c $node && ! -L $node && $(stat -c '%u:%g:%a' "$node") == 0:0:600 ]] ||
        fail "unexpected device access"
done
check_field() {
    awk -F: -v key="$1" -v expected="$2" '
        {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1)}
        $1 == key {
            fields++
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2)
            if (NF == 2 && $2 == expected) valid++
        }
        END {exit !(fields == 1 && valid == 1)}
    ' || fail "$1"
}
cc=$(nvidia-smi conf-compute -q) || fail "CC query"
debug=$(nvidia-smi conf-compute -d) || fail "DevTools query"
check_field "CC State" ON <<<"$cc"
check_field "CC GPUs Ready State" Ready <<<"$cc"
check_field "CPU CC Capabilities" "INTEL TDX" <<<"$cc"
check_field "Multi-GPU Mode" None <<<"$cc"
check_field "DevTools Mode" OFF <<<"$debug"
clients=$(nvidia-smi --query-compute-apps=pid --format=csv,noheader,nounits) || fail "compute client query"
[[ -z $clients ]] || fail "device already in use"
echo "Local boot and idle device checks passed. Enrollment and live verification are still required."
