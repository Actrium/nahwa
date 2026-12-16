# Rust implementation and acceptance

Use the [migration plan](rust-migration.md) for ownership and the full qualification checklist. Stages below summarize implemented behavior and its acceptance method. The [qualification gates](qualification.md) track the remaining managed and native checks.

## Build prerequisites

Use Rust 1.95 or newer, Cargo, protoc and separate Actrium and Nahwa source trees. Use a separate clean checkout of the public commit pinned in [runtime.toml](../images/actrium-os/runtime.toml). The protected-runtime interfaces are available in [the upstream pull request](https://github.com/Actrium/actrium/pull/788). The selector checks the exact Git commit, tracked changes and untracked source before creating the ignored link. It never changes the selected checkout. Ordinary Actrium builds resolve no Nahwa dependency. Review ignored build inputs independently.

```sh
# ACTRIUM names a new, empty destination outside the Nahwa checkout.
git init "$ACTRIUM"
git -C "$ACTRIUM" fetch --no-tags --depth=1 https://github.com/Actrium/actrium.git 71901bdffe63be30247bcff5fb74c03621e6c0de
git -C "$ACTRIUM" checkout --detach 71901bdffe63be30247bcff5fb74c03621e6c0de
scripts/link-actrium.sh "$ACTRIUM"
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

See [diagnostic input and trust configuration](evidence-cli.md), [external client enrollment](external-front.md) and [Runtime update](runtime-update.md). The optional operator build enables `actr confidential` and its `profile`, `inventory`, `approve`, `sign-deployment`, `check-spool`, `recover`, `evidence inspect`, `evidence verify` and `evidence audit` commands. The ordinary Runtime uses `actr oci managed-relay`. Keep the ASP Agent, Collector and Loran in their respective permission domains.

Prepare the collector's independently pinned source snapshot through `crates/nahwa-collector/prepare.py`. Use the Linux environment for kernel and filesystem integration tests. Build and test Actrium OS separately through its [preflight and offline build](../images/actrium-os/dev/PRERELEASE.md).

## M0 · Audit and decisions

The plan records which modules own placement, authority, hardware adaptation and the Guest runtime. Python remains available for image assembly and offline tools. This release uses Rust for trusted live operations. The inference workload carries its own userspace in the signed archive.

## M1 · Binding and proof verification

The public compute module defines the 24-field context, object digest, exact evidence binding, canonical frame, purpose-specific possession proofs and signed projection. Nahwa uses these definitions in the launcher, evidence tools and relying-party channel. Generate synthetic inputs locally for mutations and cross-scope rejection. Hardware diagnostics check the original challenged evidence with the approved profile and reference set as a separate operation from issuance.

The client authenticates the complete route, transcript, sequence and request ID on protected multiplexed frames. Exercise reordered replies, replay, channel substitution, stale generations and expiry with conformance tests. [Wire details and diagnostic limits](binding-v1.md)

## M2 · GPU leases and model integrity

The authoritative ASP slot store binds the accelerator to the active assignment and persists its generation independently of placement. The launcher checks the signed slot observation, holds an exclusive local guard and validates effective private devices. Acceptance requires device denial before grant, correct computation under grant and device denial after removal. Lifecycle checks include fencing, concurrent claims and quarantine after uncertain cleanup.

The launcher compares the signed model inventory, membership, sizes and hashes. It retains the verified archive and serves bounded ranges only through the admitted read-only model view.

## M3 · Protected launch

The trusted ASP launcher rechecks the signed deployment, host inventory and measured OCI configuration, then grants private GPU access under the supervisor. Qualify protected launch with independently provisioned Service and Viewer credentials. Co-located validation uses an enrolled Viewer and an authenticated Hyper route. Qualify external peer routing separately. The independent slim `actr` Runtime composes public Hyper and protocol APIs for `actr oci managed-relay`.

## M4 · Local signed ZIP64 deployment

The launcher inherits Actrium’s 128 GiB archive and 256 GiB expanded-layer ceilings. Staging, memory and storage quotas can further restrict a deployment. Verification exercises a complete file-backed ZIP64 archive with the model and bundled runtime. The launcher stages the code and runtime and exposes the admitted model directly from verified resources through FUSE. Use the local spool for payload transfer. ASP carries the signed release and placement metadata. [Resource contract](rust-migration.md#resource-contract)

## M5 · Appraisal and Loran

The private Loran composition injects the Rust appraiser into the public optional compute Verifier. The hardware path validates original challenged evidence and matching approved references. Loran remains the sole issuer of signed admission. Use the `default-v1` acceptance matrix to check both warnings and their order when authenticated CPU status is `OutOfDate` and attachment is `Unknown`.

An operator-enabled `actr confidential evidence inspect` checks framing and expected digests. `evidence verify` runs hardware diagnostics. `evidence audit` checks signed projections and their linkage. Only live Loran can issue a grant. Qualify managed serving, renewal, revocation and cleanup against the selected Runtime. [Decision and evidence boundaries](loran-verifier.md)

## M6 · Actrium OS

The Actrium OS 0.1.0-rc.1 candidate path assembles Ubuntu 24.04 offline through mkosi 26 with a signed UKI, separate OS and Runtime integrity, seven approved component pins and signed disk readback. Exercise NVMe and virtio Secure Boot and negative boot inputs using `actrium-os-0.1.0-rc.1-x86_64.qcow2` and its verification inputs. Exact release qualification, native canary enrollment and physical accelerator checks remain separate. [Build and verification procedure](../images/actrium-os/dev/PRERELEASE.md)

M7 tracks the complete managed and native end-to-end acceptance. M8 tracks removal of superseded integration paths after equivalent failure and rollback checks. [Stage gates](rust-migration.md#delivery-order-and-rollback)
