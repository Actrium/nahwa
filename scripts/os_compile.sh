#!/bin/bash
# Run source builds on the disposable hosted VM without signing credentials.
set -euo pipefail
umask 077
if [[ ${1:-} != --isolated ]]; then
    # Cargo build scripts can run arbitrary code. Give them a disposable
    # process tree, no sudo, no runner control files and no signing inputs.
    host=${RUNNER_TEMP:?}/actrium-os
    sandbox="$host/compiler"
    mkdir -m700 "$sandbox" "$sandbox/source" "$sandbox/actrium-os"
    git -c tar.umask=0022 archive HEAD | tar -xf - -C "$sandbox/source"
    if [[ -f "$host/inputs/metadata.toml" ]]; then
        mkdir -m700 "$sandbox/actrium-os/inputs"
        cp "$host/inputs/metadata.toml" "$sandbox/actrium-os/inputs/"
    fi
    toolchain=$(rustup run 1.99.0 rustc --print sysroot)
    extra=()
    if [[ -d /run/systemd/resolve ]]; then
        extra+=(--ro-bind /run/systemd/resolve /run/systemd/resolve)
    fi
    setpriv --no-new-privs -- bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session \
        --clearenv --ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin \
        --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
        --dev /dev --proc /proc --tmpfs /tmp --ro-bind "$toolchain" /rust \
        --bind "$sandbox" /workspace --chdir / "${extra[@]}" \
        --setenv HOME /workspace --setenv RUNNER_TEMP /workspace --setenv LANG C.UTF-8 \
        --setenv PATH /rust/bin:/usr/bin:/usr/sbin:/bin --cap-drop ALL -- \
        /bin/bash /workspace/source/scripts/os_compile.sh --isolated
    test ! -L "$sandbox/actrium-os"
    for name in components sdk; do
        test -d "$sandbox/actrium-os/$name"
        test ! -L "$sandbox/actrium-os/$name"
        mv "$sandbox/actrium-os/$name" "$host/$name"
    done
    exit 0
fi
cd "${RUNNER_TEMP:?}/source"
work=$RUNNER_TEMP/actrium-os
mkdir -m700 "$work"/{components,records}
rustc --version | grep -q "^rustc 1[.]99[.]0 "
export CARGO_TARGET_DIR="$work/target"
export CARGO_BUILD_JOBS=3
export CARGO_PROFILE_RELEASE_STRIP=symbols
export CARGO_PROFILE_RELEASE_INCREMENTAL=false
export RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=/rust/cargo --remap-path-prefix=$work=/rust/inputs --remap-path-prefix=$PWD=/rust/source"
export CFLAGS="-ffile-prefix-map=$HOME/.cargo=/rust/cargo -ffile-prefix-map=$work=/rust/inputs -ffile-prefix-map=$PWD=/rust/source"
export CXXFLAGS="$CFLAGS"
export CC=gcc CXX=g++
# Build log paths, third-party diagnostics and protocol constants stay private.
trap 'echo "Host compilation failed. No release was published." >&2' ERR
exec 3>&2
exec >"$work/compile.log" 2>&1
trap 'echo "Host compilation failed at line $LINENO." >&3' ERR

revision() {
    python3 -IB -c 'import sys,tomllib; print(tomllib.load(open("images/actrium-os/runtime.toml","rb"))[sys.argv[1]])' "$1"
}
checkout_pin() {
    local name=$1 repo=$2 commit=$3
    [[ $commit =~ ^[0-9a-f]{40}$ ]]
    git init -q "$work/$name"
    git -C "$work/$name" fetch -q --no-tags --depth=1 "$repo" "$commit"
    git -C "$work/$name" checkout -q --detach "$commit"
    test "$(git -C "$work/$name" rev-parse HEAD)" = "$commit"
}
checkout_pin sdk https://github.com/Actrium/actrium.git "$(revision actrium_revision)"
checkout_pin dstack https://github.com/Dstack-TEE/dstack.git "$(revision dstack_revision)"
scripts/link-actrium.sh "$work/sdk"
python3 -IB crates/nahwa-collector/prepare.py --source "$work/dstack"
build_role() {
    local role=$1 binary=$2 dest=$3
    shift 3
    echo "Building $role" >&3
    cargo build --locked --release --message-format=json-render-diagnostics "$@" >"$work/records/$role.jsonl"
    install -m0755 "$CARGO_TARGET_DIR/release/$binary" "$work/components/$dest"
}
build_role supervisor actr-oci-supervisor actr-oci-supervisor --manifest-path "$work/sdk/Cargo.toml" -p actr-hyper --features oci-engine --bin actr-oci-supervisor
build_role collector nahwa-collector nahwa-collector --manifest-path crates/nahwa-collector/Cargo.toml --bin nahwa-collector
for role in runtime agent launcher; do
    name=actr-$role
    if [[ $role == runtime ]]; then name=actr; fi
    build_role "$role" actr "$name" -p nahwa-runtime --no-default-features --features "$role" --bins
done
install -m0755 "$CARGO_TARGET_DIR/release/jit-guard" "$work/components/jit-guard"
if [[ -f "$work/inputs/metadata.toml" ]]; then
    read_profile() {
        python3 -IB -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))[sys.argv[2]])' "$work/inputs/metadata.toml" "$1"
    }
    ACTRIUM_IMDS_IPV4=$(read_profile address)
    ACTRIUM_IMDS_TTL_HEADER=$(read_profile ttl_header)
    ACTRIUM_IMDS_TOKEN_HEADER=$(read_profile token_header)
    export ACTRIUM_IMDS_IPV4 ACTRIUM_IMDS_TTL_HEADER ACTRIUM_IMDS_TOKEN_HEADER
fi
build_role provision nahwa-provision nahwa-provision -p nahwa-provision --bin nahwa-provision
# Retire only this run's temporary compiler output before the disk build.
cargo clean --target-dir "$work/target"
