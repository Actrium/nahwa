# Third-party licensing

The project's [Apache License, Version 2.0](LICENSE) applies to Nahwa-owned
contributions. Build dependencies, system packages, drivers, firmware and
workload payloads retain their original terms. The package license declarations,
file-level notices and license files for each pinned input are the authoritative
records for that input. A package lock or signed binary digest records identity
and provenance. License compliance requires the associated terms and notices.

## Source checkout

| Component | How Nahwa uses it | License and attribution |
| --- | --- | --- |
| Actrium | Public protocol, package verification, runtime, ASP and Verifier interfaces | Apache-2.0 for Actrium-owned code. Keep the applicable Actrium and dependency notices with redistributed builds. [Actrium license](https://github.com/Actrium/actrium/blob/main/LICENSE) · [Actrium notices](https://github.com/Actrium/actrium/blob/main/THIRD_PARTY_NOTICES.md) |
| dstack | The collector builds pinned upstream `tdx-attest`, `cc-eventlog`, `lspci` and `nvattest` Rust crates. The source preparation script verifies the extracted tree. | The pinned workspace declares MIT in Cargo metadata. The inspected crate sources carry Apache-2.0 file-level declarations and their authors' attribution. Retain the original tree's notices for the components actually used, including the license evidence outside the extracted Cargo workspace. [Pinned workspace](https://github.com/Dstack-TEE/dstack/blob/5c93a28b3ee73f0da5c74686d4d80425afcf78bf/dstack/Cargo.toml) · [Pinned upstream license](https://github.com/Dstack-TEE/dstack/blob/5c93a28b3ee73f0da5c74686d4d80425afcf78bf/LICENSE) |
| DCAP Quote Verification Library | The appraiser uses the `dcap-qvl` crate for TDX quote and collateral verification. | The locked crate declares MIT. Retain its license and the applicable notices for its dependencies. Intel collateral and trust material have their own provenance and usage terms. [DCAP QVL source](https://github.com/Phala-Network/dcap-qvl) |

For any additional imported source, preserve the original license, attributions
and required change notices. Capture the dependency graph and license texts from
the exact build, including native libraries and code generators linked into
shipped outputs. Treat the root workspace and the collector's separate Cargo
workspace as distinct inputs to that inventory.

## Actrium OS image and verification bundle

Actrium OS assembly uses Ubuntu 24.04 package inputs and a separate mkosi tools
environment. The release license inventory must describe the final guest and
its UKI, embedded initramfs and verified Runtime filesystem. The Ubuntu package
manifest covers the base input and the tools package manifest covers the
builder. Resolve those lists against the delivered bytes. Separately supplied
components and files removed or resealed during assembly also need to be tracked.

| Component | Material and license to preserve |
| --- | --- |
| Ubuntu packages and Linux kernel | Keep the copyright and license records for the Ubuntu packages represented in the final output. Include the exact corresponding Linux source for the kernel and modules, the distributor's package sources and signing or packaging inputs where required, and corresponding source for other copyleft system components, such as BusyBox. The signed kernel package identifies a separate signing package and the kernel source it was built from. Review the image branding and any use of the Ubuntu marks under Canonical's policy. [Ubuntu intellectual property policy](https://canonical.com/legal/intellectual-property-policy) · [Linux license](https://github.com/torvalds/linux/blob/master/COPYING) |
| Syd and libseccomp | The staged `syd-oci` build uses Syd 3.60.0, whose source package declares GPL-3.0-only. For redistribution, retain the license and offer access to exact corresponding source under a conforming GPL mechanism. Include the build configuration, dependency sources and scripts or changes needed to produce the shipped build, including the runtime linking adjustment. The staged libseccomp shared library has its own license. [Syd source package](https://docs.rs/crate/syd/3.60.0) · [GPL-3.0-only](https://spdx.org/licenses/GPL-3.0-only.html) · [libseccomp license](https://github.com/seccomp/libseccomp/blob/main/LICENSE) |
| Open GPU kernel modules | Retain the dual MIT/GPLv2 terms for the applicable module release. Record the source and build inputs for the modules installed into the image, including the stripping and signing steps. Keep third-party notices and any component-specific obligations. [Open GPU kernel module license](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/main/COPYING) |
| Linux GPU driver and GSP firmware | The matching Linux driver agreement permits redistribution with a qualifying open-source kernel when the covered binaries are unchanged and each recipient receives the agreement. Match the included firmware, libraries and tools to the exact distribution and deliver its complete terms. Confirm separately licensed components under the appropriate license. [Linux driver agreement](https://download.nvidia.com/XFree86/Linux-x86_64/580.178.04/license.txt) · [Driver component list](https://download.nvidia.com/XFree86/Linux-x86_64/580.178.04/README/installedcomponents.html) |
| NVIDIA Attestation SDK and Container Toolkit | The checked `nvattest` and `libnvat` packages carry an Apache-2.0 notice with further bundled dependency terms. The NVIDIA Container Toolkit package lists Apache-2.0 and supplies the CDI tools. Include the full, version-matched package copyright files and any required notices with redistributed components. Review any separate vendor or service agreement that applies to the build inputs or intended use. [Attestation SDK license](https://github.com/NVIDIA/attestation-sdk/blob/main/LICENSE) · [Container Toolkit license](https://github.com/NVIDIA/nvidia-container-toolkit/blob/main/LICENSE) |
| mkosi, QEMU and firmware used for testing | The build uses mkosi and the validation harness uses QEMU and separate OVMF firmware files. The current image export packages the guest, firmware boot payload and evidence needed to verify the image. It omits the host emulator toolchain and OVMF test variable stores. Redistributing those build tools requires their own license files and corresponding source where applicable. [mkosi licenses](https://github.com/systemd/mkosi/tree/v26/LICENSES) · [QEMU licensing](https://www.qemu.org/docs/master/about/license.html) · [EDK II license](https://github.com/tianocore/edk2/blob/master/License.txt) |

Binary redistribution remains a separate release decision for a public asset
or an access-controlled distribution to another party. Repository visibility,
a prerelease label and a successful verification run do not fulfill license
terms. For each distributed build, supply the applicable license texts and
notices and a conforming way for recipients to obtain the exact corresponding
source wherever required. For a downloadable release, supplying source with
equivalent access is one practical option when the applicable terms allow it.
Include the build scripts, patches, configurations and installation information
required by the applicable terms. [GPLv2, section 3](https://spdx.org/licenses/GPL-2.0-only.html) ·
[GPLv3, section 6](https://spdx.org/licenses/GPL-3.0-only.html)

Prepare the [distribution materials](images/actrium-os/DISTRO-SOURCES.md),
[GPU materials](images/actrium-os/VENDOR-MATERIALS.md) and
[Rust and sandbox materials](images/actrium-os/RUST-SOURCES.md) in separate
restricted directories. Preserve original notices, source packages and
upstream attribution intact. Approval requires an independent review of
the resulting files, missing notices and the intended distribution method.

The existing export contains a QCOW2, a verification archive and checksums.
The verification archive itself includes executable material, including the
kernel, UKI, initramfs and verified Runtime. The same distribution review applies
if that archive is shipped separately. The existing export lacks a complete
binary license inventory and corresponding source set. Keep such a build as an
internal candidate until the release material and redistribution rights have
been checked against its final contents. When an input cannot be redistributed,
give recipients a source recipe and let them obtain that input from the rights
holder under its applicable terms.

## Self-contained workload archives

An OCI workload compressed into a signed `.actr` archive remains a separate
distribution. A release of such a package must account for the specific model,
interpreter, system libraries, CUDA user-space libraries, wheel dependencies,
toolchain and licenses included in that package. Follow the workload
publisher's input and attribution records. Review the specific CUDA toolkit
terms and redistributable component list for that archive. Keep acquired model
weights, third-party binary caches and local archives outside the source
repository. [CUDA toolkit license](https://docs.nvidia.com/cuda/eula/index.html)
