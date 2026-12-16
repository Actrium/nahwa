# Provisioning a separate Actrium OS canary

This image boots unenrolled. The local startup checks provide no permission
to serve. Use a separately authorized provisioning mechanism. Keep existing
workload disks detached and deployment identities out of the image.

1. Verify the signed release and independent boot anchors using the
   [release instructions](dev/PRERELEASE.md). Boot a separate canary with
   the approved firmware policy. Confirm both read-only verity mappings,
   then run [the native check](dev/check-native.sh) with the expected root
   digests, device name and driver version. Startup exercises a temporary
   read-only driver overlay in a private mount namespace and checks the
   FUSE and loop devices. Qualification still requires the real model
   view, accelerator and workload.
2. The image reserves an empty root-owned `/data` directory, mode `0711`.
   No device is selected, formatted or mounted there at boot. Attach a
   new authenticated volume through the trusted control plane after boot.
   Check its identity, capacity, free space and execution policy, including
   private device node support. Keep the service ancestors root-owned,
   traversable by the required accounts and never group- or world-writable.
3. Provision a fresh service directory directly beneath the volume using
   the [controller's path rules](../../crates/nahwa-launcher/src/control/files.rs).
   Keep the host-wide GPU lease directory private to root. Preserve its
   generations and quarantine records across restarts. Assign distinct
   non-root identities to unpack, Hyper and the OCI Guest. Install network
   and time policy separately. The prerelease masks network and login
   services and carries no provisioner to enable them.
4. Materialize the authenticated [tool inventory](../../crates/nahwa-launcher/src/inventory.rs)
   under the service's `tools` directory. Verify regular files against their
   approved digests after copying. Use the executable from the signed Runtime
   volume as `tools/actr`. Do not substitute the OS symlink. Include the
   supervisor, private ASP agent, collector, Bubblewrap, Syd, its private
   seccomp library, JIT guard, reviewed CDI inventory and attestation tool.
   The [collector](../../crates/nahwa-launcher/src/assessment/collector.rs)
   needs a dedicated library directory containing only the pinned
   `libnvat.so.2.1.0` and a relative `libnvat.so.2` link to it. Keep the
   authenticated driver libraries on the OS. Obtain Python, application
   libraries, JIT tools and weights from the signed package.
5. Provision fresh per-service credentials, verifier and operator trust
   anchors, approval records, network bindings, workload configuration
   and agent enrollment outside the image. Verify the signed archive in
   its local content-addressed spool. Require fresh admission, device
   authorization and model integrity before serving. Exercise revocation,
   unmounting and device reclamation before reusing the slot. Never transfer
   another guest's measurements, enrollment or live leases.
