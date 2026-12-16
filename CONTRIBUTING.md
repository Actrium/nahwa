# Contributing to Nahwa

Use the repository's restricted review channel. Keep work in the approved environment and confirm the intended destination with a maintainer before sharing outside that channel. Use a complete, non-shallow checkout for publication review. Keep Actrium and Nahwa as separate source trees. For build prerequisites and hardware-independent checks, see [Rust implementation and acceptance](docs/rust-progress.md#build-prerequisites).

## Prepare a change

Include reviewed source, documentation, build metadata and tests that generate synthetic inputs locally. Keep the entire `lab/` tree, the root planning document and all experiment material in the restricted environment. Renaming or relocating experimental material does not make it eligible for publication. Keep test data and output, measured evidence, raw receipts, deployment configuration, credentials and private rule files out of Git. Exclude binaries, archives, disk images, model weights, generated verification outputs, Git LFS pointers, submodules and symlinks. Use the approved artifact delivery process for separately reviewed release assets.

Check that contributed and generated code, vendored material, documentation and dependency notices can be distributed. Keep required license and attribution files. Use a host-issued GitHub no-reply address for Git author, committer and tagger metadata. Verify the display name, messages and ref names are also appropriate for the destination.

## Install the local publication checks

Run from the repository root with Python 3 and an independently obtained Gitleaks **8.30.1** executable. Verify the download and executable against trusted checksums before installing. Set `VERIFIED_GITLEAKS` to its absolute path. Set `PRIVATE_EXCLUSIONS` to a nonempty, owner-only regular file outside the worktree containing one sensitive literal per line. Obtain the applicable exclusions through the restricted review channel. Keep the file and its contents local.

```sh
chmod 600 "$PRIVATE_EXCLUSIONS"
python3 -I scripts/publication.py install "$VERIFIED_GITLEAKS" "$PRIVATE_EXCLUSIONS"
```

The command installs repository-local `pre-commit`, `commit-msg` and `pre-push` hooks and copies the scanner, its checksum and the exclusions into Git's common directory. If hooks or a hook manager are already present, preserve them and coordinate integration through the restricted review channel.

## Review what will be shared

Stage the intended files and review the staged diff. The staged check walks the complete resulting index tree and checks the current author and committer. The commit-message hook also checks the pending message. Before an authorized push, pass the destination base and proposed tip as full object IDs in that order. For a publication review, check all local refs and verify which refs and artifacts will reach the destination.

```sh
git diff --cached --check
git diff --cached
python3 -I scripts/publication.py staged
python3 -I scripts/publication.py range "$REMOTE_BASE_OID" "$LOCAL_TIP_OID"
python3 -I scripts/publication.py history
```

If the private list also matches your existing public GitHub login, first verify the exact numeric GitHub noreply address against the account and confirm it is suitable for publication. Run `python3 -IB scripts/publication.py pin-noreply` once to record its digest locally. This exception applies only to that email in a Git author, committer or tagger field. All detector input remains intact. Display names, commit messages, file contents and other identities retain the full local exclusions.

Run `python3 -IB scripts/test_publication.py` with `VERIFIED_GITLEAKS` exported to exercise the installed hook workflow in an isolated temporary repository, including rejection of intermediate commits.

The checks run locally. This workflow does not upload contents, private exclusions or reports to GitHub Actions. It reports finding categories instead of matched values. A finding, incomplete scan or conflicting hook blocks publication. Investigate within the restricted workspace and rerun the relevant checks.

A successful scan supplements manual review of the code, distribution rights and full history. Review every outgoing commit and tag, the reachable states of files, messages, ref names and separately delivered assets. An earlier commit can still contain excluded material after its deletion from the tip. Inspect the destination and any previously exposed history separately. See [the security reporting procedure](SECURITY.md) for suspected vulnerabilities or disclosure.
