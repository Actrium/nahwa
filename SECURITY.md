# Security policy

## Report privately

Contact a maintainer directly through an established restricted channel and ask for a private reporting route. Confirm that route before sending vulnerability details. Use GitHub private vulnerability reporting only if a maintainer confirms it is enabled for this repository. Keep vulnerability details, reproduction materials and supporting evidence out of issues, public pull requests and discussion threads.

Include the affected component and version, expected and observed behavior, potential impact, the minimum steps to reproduce with synthetic inputs, and a safe contact route. Share logs or artifacts only on request and use the agreed channel. Remove credentials, private keys, personal data, host or hardware identifiers and deployment details from the report.

For suspected credential or key exposure, notify the responsible operator through the restricted channel so they can revoke or rotate the material and assess reachable history and delivered artifacts. Coordinate public disclosure with the maintainers after triage and remediation.

## Scope and publication review

Report defects in signed artifact checks, launcher or Guest isolation, device grants and cleanup, attestation and evidence handling, Realm authorization, Runtime integrity and image publication. Verify the named release's documented validation scope before assuming a candidate has been qualified on a native CVM.

Use [the contribution checks](CONTRIBUTING.md#review-what-will-be-shared) to review changes locally before sharing. Keep binaries, private exclusions and rules, the experiment tree, measured evidence, test data, build secrets and operational state in their approved environments. The default local scan issues no GitHub Actions upload. It cannot establish distribution rights, replace inspection of the implementation or full Git history, or validate release assets that are delivered separately.
