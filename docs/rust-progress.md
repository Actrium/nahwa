# Rust implementation and acceptance

Use the [migration plan](rust-migration.md) for ownership and the full qualification checklist. Stages below summarize implemented behavior and its acceptance method. The [qualification gates](qualification.md) track the remaining managed and native checks.

## Build prerequisites

Use Rust 1.95 or newer, Cargo, Python 3.12 or newer and protoc. Follow the [Linux build recipe](../images/actrium-os/RUST-SOURCES.md#capture-the-actual-build) for image inputs. Cargo fetches the exact Actrium commit pinned in [runtime.toml](../images/actrium-os/runtime.toml). Qualify the SDK, Guests, clients and affected approvals together before distribution. Ordinary Actrium builds resolve no Nahwa dependency.

```sh
python3 -IB scripts/sdk_source.py
cargo fetch --locked
cargo fetch --locked --manifest-path crates/nahwa-collector/Cargo.toml
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

See [diagnostic input and trust configuration](evidence-cli.md), [Service approvals and session authorization](serving-sessions.md) and [whole-image upgrades](runtime-update.md). The optional operator build enables `actr confidential` and its `profile`, `inventory`, `check-spool`, `recover`, `evidence inspect`, `evidence verify` and `evidence audit` commands. The ordinary Runtime uses `actr oci managed-relay`. Keep the ASP Agent, Collector and Loran in their respective permission domains.

The Collector reads [dstack sources](../third_party/dstack/README.md) from this checkout. Run `cargo build --frozen --manifest-path crates/nahwa-collector/Cargo.toml` after fetching its dependencies. Use the Linux environment for kernel and filesystem integration tests. Build and test Actrium OS separately through its [preflight and offline build](../images/actrium-os/dev/PRERELEASE.md).

## M0 · Audit and decisions

The plan records which modules own placement, authority, hardware adaptation and the Guest runtime. Python remains available for image assembly and offline tools. This release uses Rust for trusted live operations. The inference workload carries its own userspace in the signed archive.

## M1 · Binding and proof verification

The public compute module defines the 24-field context, object digest, exact evidence binding, canonical frame, purpose-specific possession proofs and signed projection. Nahwa uses these definitions in the launcher, evidence tools and relying-party channel. Generate synthetic inputs locally for mutations and cross-scope rejection. Hardware diagnostics check the original challenged evidence with the approved profile and reference set as a separate operation from issuance.

Both Hyper endpoints verify signed short-lived RPC grants for the actual transport context and invocation. The channel pin covers the route, endpoint keys, handshake, transcript and generation; the measured grant also binds the admitted Service and Guest. Exercise reordered replies, replay, channel substitution, stale generations and expiry. [Wire details and diagnostic limits](binding-v1.md)

## M2 · GPU leases and model integrity

The authoritative ASP slot store binds the accelerator to the active assignment and persists its generation independently of placement. The launcher checks the ASP slot observation authenticated over mTLS, holds an exclusive local guard and validates effective private devices. Acceptance requires device denial before grant, correct computation under grant and device denial after removal. Lifecycle checks include fencing, concurrent claims and quarantine after uncertain cleanup.

The launcher compares the signed model inventory, membership, sizes and hashes. It retains the verified archive and serves bounded ranges only through the admitted read-only model view.

## M3 · Protected launch

The `agent` build runs `actr asp-agent run` as an unprivileged principal. The `launcher` build runs `actr confidential broker` and `actr confidential workload` as separate privileged processes. The trusted launcher rechecks the ASP-approved deployment, host inventory and measured OCI configuration, then grants private GPU access under the supervisor. The measured Hyper is in the trusted computing base and uses the standard RPC and FFI path to communicate through controlled Guest IPC. Qualify the Service without a companion archive or connected caller. Then qualify an authenticated same-Realm caller and approved route with a live, channel-pinned Verifier grant. Preserve challenge, channel and replay checks at renewal and after revocation. The embedded `actr` Runtime composes public Hyper and protocol APIs for `actr oci managed-relay`.

## M4 · Signed ZIP64 delivery and deployment

The launcher inherits Actrium’s 128 GiB archive and 256 GiB expanded-layer ceilings. Staging, memory and storage quotas can further restrict a deployment. Verification exercises a complete file-backed ZIP64 archive with the model and bundled runtime. The launcher stages the code and runtime and exposes the admitted model directly from verified resources through FUSE. ASP carries authenticated deployment metadata. The Agent resolves an archive by digest in the local cache and rejects a cache miss without an independently approved source. Fresh registration supplies no download origin. Reject an unapproved URL, mismatched trust root, changed cache entry or invalid package. [Resource contract](rust-migration.md#resource-contract)

## M5 · Appraisal and Loran

The Nahwa composition of Loran injects the Rust appraiser into the public optional compute Verifier. The hardware path validates original challenged evidence and matching approved references. Loran remains the sole issuer of signed admission. Use the `default-v1` acceptance matrix to check that `UpToDate` and `OutOfDate` yield the same decision and that an unknown attachment is retained without a warning.

An operator-enabled `actr confidential evidence inspect` checks framing and expected digests. `evidence verify` runs hardware diagnostics. `evidence audit` checks signed projections and their linkage. Only live Loran can issue a grant. Qualify managed serving, renewal, revocation and cleanup against the selected Runtime. [Decision and evidence boundaries](loran-verifier.md)

## M6 · Actrium OS

The Actrium OS 0.1.0-alpha.34 candidate path assembles Ubuntu 24.04 offline through mkosi 26 with an unsigned UKI, separate OS and Runtime integrity, nine approved component pins and signed disk readback. Exercise NVMe and virtio UEFI boot and negative boot inputs using `actrium-os-0.1.0-alpha.34-x86_64.qcow2` and its verification inputs. The embedded Runtime has a separate signature and read-only partition. Changes require complete OS replacement. Verify the 11 baseline boots and the 12 metadata probes on both build and verification paths separately from native canary enrollment and physical accelerator checks.

The Rust `nahwa-provision` entry point accepts only [Fresh ASP registration](../images/actrium-os/PROVISIONING.md). A missing input leaves the machine unenrolled. The persistent Agent reports only `actr.container/1` on the `vm` backend. The OS measures local storage before enrollment. The Broker waits for the independently confirmed boot assignment. Each deployment needs a matching current ASP approval. [Build and verification procedure](../images/actrium-os/dev/PRERELEASE.md)

M7 tracks the complete managed and native end-to-end acceptance. M8 tracks removal of superseded integration paths after equivalent failure and rollback checks. [Stage gates](rust-migration.md#delivery-order-and-rollback)
