# Accelerator distribution materials

Run [the offline checker](dev/vendor_materials.py) against the **independently
verified, extracted root** of the release candidate. Keep the resulting
directory private until the component review, source review and publication
approval are complete. These checks cover the GPU inputs of the current
Linux x86-64 profile. The [overall distribution review](../../THIRD_PARTY.md)
also covers Linux, the operating system, the Runtime and the verification
archive. Nahwa's Apache-2.0 license applies to its own code only.

## Acquire the exact inputs

Use an isolated staging directory outside Git and the image. Keep the
original installer, binary packages, prepared source inputs and output in
separate directories. Review the pins in `dev/vendor_materials.py` against
their independent publishers before use. The script consumes pinned inputs
offline. It never executes the installer or package maintenance scripts.

- Obtain the [580.178.04 driver](https://download.nvidia.com/XFree86/Linux-x86_64/580.178.04/NVIDIA-Linux-x86_64-580.178.04.run)
  and verify the [published SHA-256](https://download.nvidia.com/XFree86/Linux-x86_64/580.178.04/NVIDIA-Linux-x86_64-580.178.04.run.sha256sum).
- From the [NVIDIA Ubuntu 24.04 amd64 archive](https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64/),
  obtain `nvattest` and `libnvat` version `2.1.0.1795211591-1` and
  `nvidia-container-toolkit-base` version `1.20.3-1` in the original
  `PACKAGE_VERSION_amd64.deb` files. Verify the repository's signed
  metadata before accepting new pins. Preserve the package copyright
  files, including their third-party terms.
- Obtain the [nvidia-modprobe source](https://download.nvidia.com/XFree86/nvidia-modprobe/nvidia-modprobe-580.178.04.tar.bz2)
  and the [published digest](https://download.nvidia.com/XFree86/nvidia-modprobe/nvidia-modprobe-580.178.04.tar.bz2.sha256sum).
  Obtain the [full open kernel module source](https://github.com/NVIDIA/open-gpu-kernel-modules/tree/c8e699821c23e4335bf23330a54a23d15cfb95e9)
  for the same driver. The installer includes a prebuilt object, so a copy
  of its interface directory alone would omit source.
- Add the toolkit's [dependency notices](https://github.com/NVIDIA/nvidia-container-toolkit/blob/1f7f78de3121d9ac306e3edb700245b2b4fd717b/THIRD_PARTY_NOTICES.md)
  and Go [license](https://github.com/golang/go/blob/go1.27.5/LICENSE) and
  [patent grant](https://github.com/golang/go/blob/go1.27.5/PATENTS).
  The package's copyright file does not include these documents.

For an authorized, networked preparation step with an empty `SOURCES`
directory, obtain the five files below. The kernel source pin identifies
the commit behind the upstream `580.178.04` tag. If archive encoding changes,
stop and recheck the source tree and archive before reviewing a new pin.

```sh
set -eu
cd "$SOURCES"
curl -fsSL https://download.nvidia.com/XFree86/nvidia-modprobe/nvidia-modprobe-580.178.04.tar.bz2 \
  -o nvidia-modprobe-580.178.04.tar.bz2
curl -fsSL https://codeload.github.com/NVIDIA/open-gpu-kernel-modules/tar.gz/c8e699821c23e4335bf23330a54a23d15cfb95e9 \
  -o open-gpu-kernel-modules-580.178.04.tar.gz
curl -fsSL https://raw.githubusercontent.com/NVIDIA/nvidia-container-toolkit/1f7f78de3121d9ac306e3edb700245b2b4fd717b/THIRD_PARTY_NOTICES.md \
  -o toolkit-THIRD_PARTY_NOTICES.md
for file in LICENSE PATENTS; do
  curl -fsSL "https://raw.githubusercontent.com/golang/go/go1.27.5/$file" -o "go-$file"
done
```

## Prepare the private candidate

Use the same trusted Linux builder and binutils as the image build, with
Python 3.11+, `zstd`, `dpkg-deb`, `strip`, OpenSSL and procfs available.
Use canonical, access-controlled paths and a fresh destination whose parent
is owned by the current user. Keep inputs immutable throughout the check.
Set `MODULES` to the complete build tree produced by
[build-modules.sh](dev/build-modules.sh). Supply `MODULES_SHA256` and
`CERT_SHA256` from the **approved** `[digests]` entries `modules` and
`cert` used for the build. Supply only the public certificate.

```sh
cd "$NAHWA/images/actrium-os"
python3 -IB dev/vendor_materials.py \
  --root "$VERIFIED_ROOT" --installer "$DRIVER_INSTALLER" \
  --debs "$PACKAGES" --sources "$SOURCES" --modules "$MODULES" \
  --modules-sha256 "$MODULES_SHA256" \
  --cert "$PUBLIC_UKI_CERT" --cert-sha256 "$CERT_SHA256" \
  --output "$MATERIALS"
(cd "$MATERIALS" && sha256sum -c SHA256SUMS)
```

The checker compares the Go tools and attestation SDK payloads to the
original packages. It verifies all eight [driver mounts](runtime.toml),
including the allocator and confidential-computing PKCS#11 helper, plus
the configuration library, module helper and both GSP firmware files.
The hardware-specific driver link view is created at launch. No host
Python or application archive is an input.

For the two GPU modules, it matches the original installer inputs against
the module build tree. The installer expands `dkms.conf` locally. The
direct `make modules` build does not consume that template. The checker
repeats the debug-symbol stripping, verifies the exact stripped bytes,
and checks the appended CMS signatures against the pinned public certificate.
The pin anchors the signer independently of any certificates in the CMS
object. Supply the matching kernel source, toolchain requirements, Kbuild
configuration, installation instructions and build scripts from the same
source release. Recipients who rebuild must provision their own signing
material. Never distribute private signing keys.

## Conditions before distribution

| Component | Release material and remaining review |
| --- | --- |
| Linux driver and GSP firmware | Supply the full `DRIVER-AGREEMENT.txt` to each recipient. Confirm the qualifying kernel license, unchanged covered binaries, supported hardware and intended use under [sections 1.1(d) and 2](https://download.nvidia.com/XFree86/Linux-x86_64/580.178.04/license.txt). The [component descriptions](https://download.nvidia.com/XFree86/Linux-x86_64/580.178.04/README/installedcomponents.html) help identify the files. |
| Open kernel modules | Preserve the file-specific terms, [MIT/GPLv2 module license](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/c8e699821c23e4335bf23330a54a23d15cfb95e9/COPYING), bundled third-party notices and full source. Confirm any downstream changes and the exact corresponding inputs. |
| Module helper | Preserve [GPLv2](https://github.com/NVIDIA/nvidia-modprobe/blob/580.178.04/COPYING) and provide corresponding source with equivalent access alongside the binary, including applicable build and installation scripts. |
| Container tools | Include the package copyright, [toolkit license](https://github.com/NVIDIA/nvidia-container-toolkit/blob/v1.20.3/LICENSE), toolkit dependency notices and the Go terms above. Review linked dependencies against the exact distribution. |
| NVAT | Include both package copyright files with all bundled notices. The [SDK license](https://github.com/NVIDIA/attestation-sdk/blob/main/LICENSE) does not by itself establish coverage of every statically linked dependency. Obtain a complete dependency and notice inventory from the supplier or another independently verified source. Resolve any gaps before redistribution. |

The output contains the selected terms, unchanged upstream source archives,
module build recipe, component hashes and checksums. Keep the complete
Nahwa source at the matching tag available, including sibling scripts used by
the recipe. Inspect all nested source material and review rights, privacy
and license obligations before attaching anything to a release. Do not
publish an incomplete bundle. If a required input cannot be distributed,
hold the binary release pending a separately approved packaging design.
