#!/bin/bash
# Run source builds on the disposable hosted VM without signing credentials.
set -euo pipefail
umask 077
if [[ ${1:-} != --isolated ]]; then
    # Cargo build scripts can run arbitrary code. Give them a disposable
    # process tree, no sudo, no runner control files and no signing inputs.
    host=${OS_WORK:?}
    sandbox="$host/compiler"
    mkdir -m700 "$sandbox" "$sandbox/source" "$sandbox/actrium-os"
    git -c tar.umask=0022 archive HEAD | tar -xf - -C "$sandbox/source"
    setpriv --no-new-privs -- bwrap --unshare-net --unshare-user --unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session \
        --clearenv --ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin \
        --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
        --dev /dev --proc /proc --tmpfs /tmp --ro-bind "$host/inputs" /inputs \
        --bind "$sandbox" /workspace --chdir / \
        --setenv HOME /workspace --setenv RUNNER_TEMP /workspace --setenv LANG C.UTF-8 \
        --setenv PATH /inputs/rust/bin:/usr/bin:/usr/sbin:/bin --cap-drop ALL -- \
        /bin/bash /workspace/source/scripts/os_compile.sh --isolated
    test ! -L "$sandbox/actrium-os"
    test -d "$sandbox/actrium-os/components"
    test ! -L "$sandbox/actrium-os/components"
    mv "$sandbox/actrium-os/components" "$host/components"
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
export PROTOC=/usr/bin/protoc PROTOC_INCLUDE=/usr/include
# Build log paths, third-party diagnostics and protocol constants stay private.
trap 'echo "Host compilation failed. No release was published." >&2' ERR
exec 3>&2
exec >"$work/compile.log" 2>&1
trap 'echo "Host compilation failed at line $LINENO." >&3' ERR

# All dependencies are verified before entering this networkless namespace.
mkdir -p crates/nahwa-collector/upstream "$HOME/.cargo"
cp -R /inputs/cargo-git "$HOME/.cargo/git"
ln -s /inputs/dstack/dstack crates/nahwa-collector/upstream/dstack
cat >"$HOME/.cargo/config.toml" <<'EOF'
[source.crates-io]
replace-with = "locked"
[source.locked]
directory = "/inputs/vendor"
[net]
offline = true
EOF
build_role() {
    local role=$1 binary=$2 dest=$3
    shift 3
    echo "Building $role" >&3
    if ! cargo build --frozen --release --message-format=json-render-diagnostics "$@" >"$work/records/$role.jsonl"; then
        # Emit only fixed categories from the private build log.
        local cause=compiler
        if grep -qi 'No space left on device' "$work/compile.log"; then cause=storage
        elif grep -qiE 'signal: 9|SIGKILL' "$work/compile.log"; then cause=killed
        elif grep -qiE 'protoc failed|google/protobuf/.*not found' "$work/compile.log"; then cause=protobuf
        elif grep -qiE 'Permission denied|Read-only file system' "$work/compile.log"; then cause=permissions
        elif grep -qi 'failed to run custom build command' "$work/compile.log"; then cause=build-script
        elif grep -qi 'linking with' "$work/compile.log"; then cause=linker
        fi
        echo "Host compilation failed for $role ($cause)." >&3
        return 1
    fi
    install -m0755 "$CARGO_TARGET_DIR/release/$binary" "$work/components/$dest"
}
build_role supervisor actr-oci-supervisor actr-oci-supervisor --manifest-path "/inputs/sdk/Cargo.toml" -p actr-hyper --features oci-engine --bin actr-oci-supervisor
build_role collector nahwa-collector nahwa-collector --manifest-path crates/nahwa-collector/Cargo.toml --bin nahwa-collector
for role in runtime agent launcher; do
    name=actr-$role
    if [[ $role == runtime ]]; then name=actr; fi
    build_role "$role" actr "$name" -p nahwa-runtime --no-default-features --features "$role" --bins
done
install -m0755 "$CARGO_TARGET_DIR/release/jit-guard" "$work/components/jit-guard"
read_profile() {
    python3 -IB -c 'import sys,tomllib; print(tomllib.load(open("/inputs/metadata.toml","rb"))[sys.argv[1]])' "$1"
}
ACTRIUM_IMDS_IPV4=$(read_profile address)
ACTRIUM_IMDS_TTL_HEADER=$(read_profile ttl_header)
ACTRIUM_IMDS_TOKEN_HEADER=$(read_profile token_header)
export ACTRIUM_IMDS_IPV4 ACTRIUM_IMDS_TTL_HEADER ACTRIUM_IMDS_TOKEN_HEADER
build_role provision nahwa-provision nahwa-provision -p nahwa-provision --bin nahwa-provision
echo "Building libseccomp and Syd" >&3
# Keep the upstream autotools timestamps so make uses the shipped configure files.
cp -a /inputs/seccomp "$work/seccomp"
(
    cd "$work/seccomp"
    ./configure --prefix="$work/native" --disable-static
    make -j3
    make install
)
export LIBSECCOMP_LIB_PATH="$work/native/lib"
export PKG_CONFIG_PATH="$LIBSECCOMP_LIB_PATH/pkgconfig"
export C_INCLUDE_PATH="$work/native/include"
export LD_LIBRARY_PATH="$LIBSECCOMP_LIB_PATH"
pkg-config --exact-version=2.6.0 libseccomp
install -m0644 "$LIBSECCOMP_LIB_PATH/libseccomp.so.2" "$work/components/libseccomp.so.2"
build_role syd syd-oci syd-oci --manifest-path /inputs/syd/Cargo.toml --no-default-features --features oci,log --bin syd-oci
# The target loader and the signed guest probe check the installed binary
# and version. Running Syd inside the build namespace requires extra privileges.
readelf -d "$work/components/syd-oci" | grep -F 'Shared library: [libseccomp.so.2]'
# Retire only this run's temporary compiler output before the disk build.
cargo clean --target-dir "$work/target"
