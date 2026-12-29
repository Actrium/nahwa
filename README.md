# Nahwa

[简体中文](docs/overview.zh-CN.md) · [Architecture](docs/architecture.md) · [Qualification](docs/qualification.md) · [Actrium OS](images/actrium-os/README.md)

Nahwa runs signed Actrium OCI services inside a confidential VM. Its Rust launcher checks the deployment and archive, assigns one accelerator and starts the Guest under Syd. Loran Verifier decides whether that Guest may read the model and whether an authenticated RPC channel may reach the measured Service. The Service can reach readiness without any caller online.

**Current scope** · Linux x86-64, Intel TDX and one confidential NVIDIA H20. The policy covers approved public data. Private models, confidential prompts and key release are outside this scope. Actrium OS `0.1.0-alpha.34` ships with a signed Runtime, Hyper, ASP Agent and launcher. Native CVM qualification and binary distribution review remain open.

**Realm placement** · Approve each protected Service independently. The signed Realm AppProfile can include several Services, each with its own placement and resource budget. A protected target explicitly requires `measured_rpc: true` and an independently trusted Realm Verifier for startup-once hardware admission and Discovery assurance. The VM can become ready with no caller online. After startup admission succeeds, live calls and streams rely on authenticated identities, Noise-encrypted channels, Realm ACLs, and Tab topology without per-RPC Verifier gating. See [Service approval and RPC authorization](docs/serving-sessions.md).

## How a request reaches the Guest

```mermaid
flowchart LR
    ASP["ASP scheduler"] -->|Authenticated assignment| Agent["ASP Agent"]
    Agent --> Launcher["Trusted launcher"]
    Package["Local signed .actr"] -->|Verify resources| Launcher
    Launcher -->|Exclusive device lease| Guest["Syd OCI Guest"]
    Launcher --> Collector["Isolated collector"]
    Collector -->|Challenge-bound evidence| Verifier["Loran Verifier + Rust appraiser"]
    Verifier -->|Signed runtime admission| Launcher
    Caller["Browser · authenticated Front"] <-->|Encrypted peer RPC| Hyper["Actrium Hyper"]
    Caller <-->|Signed RPC authorization| Verifier
    Hyper <-->|Signed RPC authorization| Verifier
    Launcher -->|Runtime admission and revocation| Hyper
    Hyper <-->|Controlled local IPC| Guest
```

1. **Place the service.** ASP supplies authenticated deployment metadata and the archive digest. Fresh ASP requires a separately staged Service package or an independently authorized source. A missing artifact without a trusted source blocks launch.
2. **Authenticate the launch.** The launcher checks the current ASP direct approval, signed package, resource index, OCI entry, RPC contract and host inventory. It starts a rootless Guest under a device-specific lease. The model view stays hidden.
3. **Admit the runtime.** The collector binds the CPU quote, boot log and GPU report to a fresh challenge. The appraiser returns verified facts. Loran binds its decision to the Actor, measured launch, policy, deployment and lease. Only a current `runtime-admission` grant exposes read-only model ranges.
4. **Report Service readiness.** Verify engine health and device ownership under the live admission. ASP can report a ready Service with no active sessions.
5. **Authorize RPC.** Both endpoints query the Realm Verifier over HTTPS for signed grants valid for at most five seconds. Hyper authenticates the caller, checks the same-Realm ACL and route, and pins the grants to the actual encrypted channel and admitted Service instance. Expiry, replacement or revocation fences the affected work. Teardown must drain the process group and remove private device nodes before reuse. Incomplete cleanup leaves the device quarantined.

The measured Service Hyper is part of the trusted computing base and receives plaintext RPCs before controlled Guest IPC. Standard FFI and transport are used; the prior peer gateway and separate business-encryption protocol are not required. The current controlled authorization requires a non-Debug signed release. Debug is marked and cannot be treated as controlled.

The signed ZIP64 `.actr` carries the OCI layer, workload userspace, model index and weights. Actrium caps the complete archive at **128 GiB** and expanded OCI layers at **256 GiB**. Nahwa applies tighter limits to the code, model and runtime. Disk and memory quotas remain independent. The launcher reads model ranges from the authenticated archive through FUSE. A Python inference engine brings its own interpreter and dependencies in the signed runtime layer. The host supplies the approved driver and leased devices. [Archive and launch contract](docs/rust-migration.md#large-artifacts-and-protected-launch)

## Admission policy

Loran produces a single `ALLOW` or `DENY` under `default-v1`. Admission requires all mandatory checks to pass.

| Authenticated observation | Signed warning | Meaning |
| --- | --- | --- |
| CPU TCB is `OutOfDate` | None | The signed observation preserves the reported TCB status and advisory IDs. The policy treats `UpToDate` and `OutOfDate` identically. |
| Physical attachment is `Unknown` | None | A valid GPU report does not establish physical co-location with the VM. |

Missing or invalid evidence, stale challenges, invalid or revoked certificates, conflicting attachment claims and unauthorized devices fail closed. Enforcing only the latest TCB or requiring proven physical attachment is outside this version. [Decision matrix](docs/loran-verifier.md#default-v1-admission) · [Evidence binding](docs/binding-v1.md)

## Build from source

Use a Linux x86-64 builder with Git, Rust 1.99, Cargo, Python 3.12 or newer, a C toolchain, pkg-config, OpenSSL development files and protoc. Cargo resolves Actrium at the full Git commit recorded in the [image contract](images/actrium-os/runtime.toml). The Collector has a separate lockfile and uses six [vendored dstack libraries](third_party/dstack/README.md). Both workspaces use the same Actrium protocol revision. Rebuild and re-sign the Guest package, clients and affected authorizations when changing the SDK revision. Actrium builds independently of Nahwa.

```sh
python3 -IB scripts/sdk_source.py
cargo fetch --locked
cargo fetch --locked --manifest-path crates/nahwa-collector/Cargo.toml
cargo build --release --locked -p nahwa-runtime --no-default-features --features runtime
for role in agent launcher; do
  cargo build --release --locked -p nahwa-runtime --no-default-features \
    --features "$role" --target-dir "target/$role"
done
cargo build --release --locked -p nahwa-provision -p nahwa-loran
cargo build --release --locked --manifest-path crates/nahwa-collector/Cargo.toml
```

The slim `actr` binary runs the measured Hyper host. The Collector, Agent and Loran remain separate processes with distinct privileges. The [appraiser](crates/nahwa-appraiser/) is a library injected into Loran. Nahwa owns the grammar and implementation of the optional operator CLI. Build it in a separate target directory so it cannot replace the service binary.

```sh
cargo build --release --locked -p nahwa-runtime --no-default-features \
  --features operator --target-dir target/operator
target/operator/release/actr confidential --help
scripts/check.sh --collector
```

[Build prerequisites](docs/rust-progress.md#build-prerequisites) · [Inspect, verify and audit evidence](docs/evidence-cli.md) · [Serving sessions](docs/serving-sessions.md) · [Runtime updates](docs/runtime-update.md)

## Build or verify Actrium OS

Actrium OS uses Ubuntu 24.04 LTS and mkosi 26. The signed release manifest commits to the measured, unsigned Unified Kernel Image and the separately signed Runtime. Prepare the [builder and external signing inputs](images/actrium-os/dev/PRERELEASE.md) first. Run the appropriate command from the repository root.

```sh
images/actrium-os/actrium-os build --config "$BUILD_CONFIG"
images/actrium-os/actrium-os verify --config "$VERIFY_CONFIG"
```

[Fresh ASP](images/actrium-os/PROVISIONING.md) uses one measured image across ASPs. Local DMI selects the [Alibaba Cloud ECS or AWS EC2 metadata protocol](images/actrium-os/PROVISIONING.md#select-the-metadata-service). Trusted User Data supplies the ASP HTTPS URL, public CA and initial invitation. Optional [`capacity` limits](images/actrium-os/PROVISIONING.md#supply-instance-metadata) cap CPU, memory or storage independently. Omitted fields use guest discovery. The OS [prepares local storage](images/actrium-os/PROVISIONING.md#local-data-storage) before starting the Agent. Supply both UUIDs for a dedicated disk or omit `data_volume` to use free system disk space. The Agent keeps its identity on the unencrypted `actrium-state` partition and reports live capacity. ASP confirms the boot and authorizes deployments independently. [Maintenance commands](docs/authorization-admin.md) cover inventory, spool checks and recovery.

The builder checks the disk independently and runs isolated QEMU boots and tamper cases before exporting `actrium-os-0.1.0-alpha.34-x86_64.qcow2`, `verification.tar.gz` and `SHA256SUMS`. These checks cover the image and boot chain. Only a separate [native canary](images/actrium-os/PROVISIONING.md) can establish confidential boot and hardware evidence for that image. Reviewed binaries belong in [GitHub Releases](https://github.com/Actrium/nahwa/releases) after redistribution approval.

GitHub Actions builds tagged releases from digest-pinned public inputs and a verified download cache. Set [`OS_RELEASE_KEY_B64`](docs/github-release.md#signing-keys) to the Base64 body of the Ed25519 private key before [publishing a version](docs/github-release.md#publish-a-version).

## Contributing and licensing

Install the [local publication checks](CONTRIBUTING.md) before contributing. Keep environments, experiments, test data, logs and signing material outside Git. Report vulnerabilities through the [private disclosure process](SECURITY.md).

Nahwa-owned code is licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [third-party licensing](THIRD_PARTY.md) for attribution and binary redistribution requirements.
