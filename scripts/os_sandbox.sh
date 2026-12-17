#!/bin/bash
# Check both unprivileged launch identities on the disposable hosted runner.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
# The pinned SDK imports well-known types shipped separately from protoc.
protoc -I/usr/include --descriptor_set_out=/dev/null \
    google/protobuf/descriptor.proto google/protobuf/timestamp.proto
probe() {
    "$@" /usr/bin/bwrap --unshare-user --unshare-net --unshare-pid --unshare-ipc --unshare-uts \
        --die-with-parent --new-session --clearenv --cap-drop ALL \
        --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
        --symlink usr/lib64 /lib64 --dev /dev --proc /proc --tmpfs /tmp -- \
        /usr/bin/python3 -IB -c '
import os, re, socket
from pathlib import Path
status = Path("/proc/self/status").read_text()
assert os.geteuid() != 0 and os.getegid() != 0
assert re.search(r"^NoNewPrivs:\s*1$", status, re.M)
assert re.search(r"^CapEff:\s*0+$", status, re.M)
assert {name for _, name in socket.if_nameindex()} == {"lo"}
assert len(Path("/proc/net/route").read_text().splitlines()) == 1
assert not Path("/home/runner").exists()
'
}
compiler=(setpriv --no-new-privs --)
emulator=(sudo setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs --)
if ! probe "${compiler[@]}" || ! probe "${emulator[@]}"; then
    # Ubuntu restricts capabilities in unprivileged user namespaces. Grant
    # userns only to the packaged sandbox tool, never to the job or its shell.
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_KIND:-} == github-hosted ]]
    [[ $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns) == 1 ]]
    [[ $(stat -c '%u:%a' /usr/bin/bwrap) == 0:755 ]]
    sudo apparmor_parser --add <<'PROFILE'
abi <abi/4.0>,
profile actrium-os-ci-bwrap /usr/bin/bwrap flags=(unconfined) {
    userns,
}
PROFILE
    probe "${compiler[@]}"
    probe "${emulator[@]}"
fi
echo "Compiler and QEMU sandbox probes passed"
