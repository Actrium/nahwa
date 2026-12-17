# Offline library inventory

Use `library_inventory.py` on Linux with Python 3.11 or newer and GNU
`/usr/bin/readelf`. Use an unprivileged, offline environment. Provide immutable,
independently verified filesystem trees from the OS disk reader and the
workload image reader. The scanner never mounts images, executes inspected
programs, modifies the trees or removes libraries. Keep generated inventories
and reports private and outside the source and artifact directories.

## OS audit

For the OS side, use the root filesystem. The separate embedded Actrium
Runtime partition is outside the set of candidate providers. The optional
`--contract` check compares all seven expected user-mode driver library links
to their exact versioned paths, architecture and SONAME. It fails on missing,
ambiguous or unsafe targets. Driver ownership and launch authorization remain
with the OS and the trusted launcher.

```bash
python3 -IB images/actrium-os/dev/library_inventory.py \
  --os-root "$OS_ROOT" --os-image "$OS_ROOT_IMAGE" \
  --contract images/actrium-os/runtime.toml \
  --entry usr/bin/nvidia-smi --manifest "$PRIVATE_DIR/os-elf.json"
```

## Compare a workload

Supply the extracted workload runtime with `--guest-root` and its signed
SquashFS file with `--guest-image`. With a Guest, paths passed to `--entry`
and `--retain` identify Guest ELF objects. Use canonical paths relative to the
image root. Repeat `--entry` for each program. Repeat `--retain` for runtime
plugins, dynamic loads, JIT compilers and other dependencies determined by
separate application review. Each retained object's transitive closure stays
in the package. Omitted dynamic loads cannot be discovered reliably from
static metadata.

```bash
python3 -IB images/actrium-os/dev/library_inventory.py \
  --os-root "$OS_ROOT" --os-image "$OS_ROOT_IMAGE" \
  --guest-root "$WORKLOAD_ROOT" --guest-image "$WORKLOAD_IMAGE" \
  --entry "$ENTRY_PATH" --retain "$DYNAMIC_PLUGIN_PATH" \
  --manifest "$PRIVATE_DIR/combined-elf.json"
```

The default report records unresolved references. Add `--strict` to reject
missing, shadowed or incompatible dependencies, unsupported architecture and
custom search paths within the selected static closure. The scan resolves
links inside the supplied tree. It tracks direct `DT_NEEDED` edges, version
definitions and requirements, and interpreter dependencies. The static graph
cannot establish the effective search path of a running process. Inspect the
actual private mount layout and exercise dynamic loads and JIT offline.

## Reading the output

The optional manifest is compact sorted JSON with one trailing LF, written
once with owner-only permissions. Its SHA-256 identifies the exact bytes for
independent signing or comparison. The caller must establish that the input
trees match their images. The tool hashes each supplied image independently.
A manifest does not authorize a library mount. Keep every Guest library unless
an approved OS inventory, signed workload contract, measured launch plan and
isolated runtime validation also permit that specific mapping.

Only byte-identical copies of a small set of base libraries in the default
multiarch directory can enter `review`. The analysis requires unambiguous
matching providers, compatible versioned dependency closures and a matching
loader and libc. It excludes custom search paths and multiple hard links.
Keep the loader and libc together. Driver libraries, application libraries,
interpreters and toolchains stay with their original owners. A SONAME match
alone is insufficient.

Standard output contains summary values only. `file_bytes` counts regular
file payloads and `allocated_bytes` counts their filesystem blocks on the
inspection machine, once per inode. `elf_bytes` covers only executables and
shared objects. `image_bytes` is the actual supplied image file length.
`review_bytes` is an uncompressed candidate count and gives no compression
or deployment guarantee. To report space savings, compare the same workload
before and after a verified rebuild, measuring the OCI layer, compressed
SquashFS and entire signed archive separately. Do not extrapolate from a
model size or add an image length to an archive that already contains it.
