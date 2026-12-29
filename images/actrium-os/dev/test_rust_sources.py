"""Synthetic source inventory and rejection cases. No network or real build records."""
import io
import json
import shutil
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path

import rust_sources as rs


def archive(items):
    out = io.BytesIO()
    with tarfile.open(mode="w:gz", fileobj=out) as tar:
        for name, raw in items:
            info = tarfile.TarInfo(name)
            if raw is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "outside"
                tar.addfile(info)
            else:
                info.size = len(raw)
                tar.addfile(info, io.BytesIO(raw))
    return out.getvalue()


class SourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.package = "example-0.1.0"
        self.files = [
            (self.package + "/Cargo.toml", b'[package]\nname="example"\nversion="0.1.0"\nlicense="MIT"\n'),
            (self.package + "/LICENSE", b"license text"),
            (self.package + "/docs/NOTICE.md", b"notice"),
            (self.package + "/src/lib.rs", b"pub fn example() {}"),
        ]
        self.data = archive(self.files)
        self.blob = self.root / (self.package + ".crate")
        self.blob.write_bytes(self.data)
        self.lock = f'''version=4
[[package]]
name="example"
version="0.1.0"
source="{rs.REGISTRY}"
checksum="{rs.sha(self.data)}"
[[package]]
name="tool"
version="1.0.0"
'''.encode()
        self.artifacts = [
            dict(reason="compiler-artifact", package_id=f"{rs.REGISTRY}#example@0.1.0",
                 target=dict(kind=["lib"], name="example"), features=["default"]),
            dict(reason="compiler-artifact", package_id="path+file:///builder/tool#1.0.0",
                 target=dict(kind=["bin"], name="tool"), features=["release"],
                 executable="/builder/target/release/tool"),
            dict(reason="build-finished", success=True),
        ]

    def trace(self, rows):
        trace = self.root / "build.jsonl"
        trace.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return rs.active(trace, rs.locked(self.lock), {"tool": "tool"})

    def test_selected_packages_only_and_no_local_paths(self):
        result = self.trace(self.artifacts)
        self.assertEqual(set(result), {"example-0.1.0", "tool-1.0.0"})
        self.assertNotIn("/builder", json.dumps(result))
        self.assertIn("default", result[self.package])

    def test_incomplete_and_unrecognized_graphs(self):
        first, tool, done = self.artifacts
        for rows in [
            [first, tool], [first, done], [tool, done], [first, tool, done, done],
            [first, tool, dict(done, success=False)],
            [dict(first, package_id="git+https://example.org/a#example@0.1.0"), tool, done],
            [dict(first, package_id="path+file:///builder/example#0.1.0"), tool, done],
            [dict(first, package_id=rs.REGISTRY + "#example@0.1.1"), tool, done],
            [first, dict(tool, executable=None), done],
            [first, tool, dict(tool, target=dict(kind=["bin"], name="actr-manager")), done],
        ]:
            with self.subTest(count=len(rows)), self.assertRaises(ValueError):
                self.trace(rows)

    def test_reject_non_registry_sources_and_missing_or_conflicting_checksums(self):
        for raw in [
            self.lock.replace(rs.REGISTRY.encode(), b"registry+https://other.example"),
            self.lock.replace(b"checksum=", b"missing="),
            self.lock + self.lock[self.lock.index(b"[[package]]"):],
        ]:
            with self.assertRaises(ValueError):
                rs.locked(raw)

    def test_git_artifacts_require_the_exact_approved_source(self):
        revision = "a" * 40
        repo = f"git+https://github.com/Actrium/actrium.git?rev={revision}"
        source = f"{repo}#{revision}"
        entry = f'\n[[package]]\nname="sdk-helper"\nversion="0.1.0"\nsource="{source}"\n'
        lock = self.lock + entry.encode()
        trace = self.root / "sdk.jsonl"
        first, tool, done = self.artifacts
        artifact = dict(first, package_id=f"{repo}#sdk-helper@0.1.0")

        def selected(logged_source):
            rows = [first, dict(artifact, package_id=f"{logged_source}#sdk-helper@0.1.0"), tool, done]
            trace.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return rs.active(trace, rs.locked(lock, source), {"tool": "tool"}, sdk_source=source)

        self.assertIn("sdk-helper-0.1.0", selected(repo))
        for wrong in (repo.replace(revision, "b" * 40), repo.replace("github.com", "example.org"),
                      "path+file:///builder/actrium/sdk-helper"):
            with self.subTest(source=wrong), self.assertRaises(ValueError):
                selected(wrong)
        with self.assertRaises(ValueError):
            rs.locked(lock.replace(revision.encode(), ("b" * 40).encode()), source)

    def test_crate_identity_notices_and_immutable_payload(self):
        output = self.root / "out"
        output.mkdir()
        meta = rs.package(self.root, self.package, rs.sha(self.data), output)
        self.assertEqual(meta["license"], "MIT")
        self.assertEqual(len(meta["notices"]), 2)
        self.assertEqual((output / "registry" / self.blob.name).read_bytes(), self.data)
        self.assertEqual((output / "notices" / self.package / "docs/NOTICE.md").read_bytes(),
                         b"notice")
        for raw in [
            self.data + b"changed",
            archive(self.files + [("outside/LICENSE", b"extra")]),
            archive(self.files + [(self.package + "/../key", b"x")]),
            archive(self.files + [(self.package + "/src/link", None)]),
            archive(self.files + [self.files[1]]),
            archive([(self.files[0][0], self.files[0][1].replace(b"example", b"different"))]),
        ]:
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                self.blob.write_bytes(raw)
                pin = rs.sha(self.data) if raw.startswith(self.data) else rs.sha(raw)
                rs.package(self.root, self.package, pin, None)

    def test_missing_notices_and_link_substitution(self):
        raw = archive(self.files[:1])
        self.blob.write_bytes(raw)
        self.assertEqual(rs.package(self.root, self.package, rs.sha(raw), None)["notices"], {})
        self.blob.rename(self.root / "real")
        self.blob.symlink_to("real")
        with self.assertRaises(ValueError):
            rs.package(self.root, self.package, rs.sha(raw), None)

    def test_dsc_requires_every_exact_source_part(self):
        files = {"libseccomp_2.6.0.orig.tar.gz": b"upstream",
                 "libseccomp_2.6.0-1.debian.tar.xz": b"packaging"}
        dsc = "Format: 3.0 (quilt)\nSource: libseccomp\nVersion: 2.6.0-1\nChecksums-Sha256:\n"
        for name, data in files.items():
            dsc += f" {rs.sha(data)} {len(data)} {name}\n"
        self.assertEqual(rs.source_parts(dsc.encode(), "2.6.0-1", files), set(files))
        for invalid in [dsc.replace("2.6.0-1", "2.6.0-2"), dsc.replace("libseccomp_", "../"),
                        dsc.replace(" 8 ", " 2 "), dsc.replace(rs.sha(b"upstream"), "a" * 64),
                        dsc.replace("Checksums-Sha256:", "Files:")]:
            with self.assertRaises(ValueError):
                rs.source_parts(invalid.encode(), "2.6.0-1", files)


    def test_requires_pinned_tar_commit_and_complete_project(self):
        revision = "a" * 40
        summary = {"actrium": revision, "locks": {"actrium": rs.sha(self.lock)}}
        def public_source(commit):
            out = io.BytesIO()
            with tarfile.open(mode="w:gz", fileobj=out, format=tarfile.PAX_FORMAT,
                              pax_headers={"comment": commit}) as tar:
                for p in ("Cargo.toml", "Cargo.lock", "LICENSE", "THIRD_PARTY_NOTICES.md",
                          "crates/actr-hyper/src/bin/actr_oci_supervisor.rs",
                          "crates/actr-cli/src/host.rs", "crates/actr-cli/src/host/parser.rs",
                          "crates/asp-agent/src/lib.rs"):
                    data = self.lock if p == "Cargo.lock" else b"example"
                    info = tarfile.TarInfo("actrium/" + p)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            return out.getvalue()
        source = public_source(revision)
        self.assertIn("LICENSE", rs.project_source(source, "actrium", summary))
        for invalid in [public_source("b" * 40), archive([("actrium/LICENSE", b"some")])]:
            with self.assertRaises(ValueError):
                rs.project_source(invalid, "actrium", summary)
        summary["locks"]["actrium"] = "b" * 64
        with self.assertRaises(ValueError):
            rs.project_source(source, "actrium", summary)

    def test_patched_sandbox_is_explicit_and_other_changes_fail(self):
        names = {"actr", "actr-agent", "actr-launcher", "nahwa-provision", "actr-oci-supervisor",
                 "nahwa-collector", "jit-guard", "libseccomp.so.2", "syd-oci"}
        digest = "1" * 64
        item = {"source_pins": {n: digest for n in names}, "runtime": digest,
                "os": {key: digest for key in ("opt/actr/bin/actr-oci-supervisor",
                       "opt/actr/agent/actr", "opt/actr/launcher/actr", "usr/local/libexec/jit-guard",
                       "usr/local/libexec/nahwa-provision",
                       "usr/local/libexec/nahwa-collector", "opt/actr/lib/libseccomp.so.2",
                       "opt/actr/bin/syd-oci")}}
        with self.assertRaisesRegex(ValueError, "distinct"):
            rs.verify_inputs(rs.canonical(item))
        for idx, role in enumerate(("agent", "launcher"), 3):
            item["source_pins"][f"actr-{role}"] = str(idx) * 64
            item["os"][f"opt/actr/{role}/actr"] = str(idx) * 64
        item["source_pins"]["nahwa-provision"] = item["os"]["usr/local/libexec/nahwa-provision"] = "6" * 64
        item["os"]["opt/actr/bin/syd-oci"] = "2" * 64
        self.assertEqual(rs.verify_inputs(rs.canonical(item))["installed"]["syd-oci"], "2" * 64)
        for name in ("actr-manager", "actr-cli", "runtime-update"):
            with self.subTest(name=name), patch.dict(item["source_pins"], {name: "a" * 64}):
                with self.assertRaises(ValueError):
                    rs.verify_inputs(rs.canonical(item))
        with patch.dict(item["os"], {"opt/actr/manager/actr": "a" * 64}):
            with self.assertRaisesRegex(ValueError, "unexpected installed"):
                rs.verify_inputs(rs.canonical(item))
        item["os"]["opt/actr/lib/libseccomp.so.2"] = "2" * 64
        with self.assertRaises(ValueError):
            rs.verify_inputs(rs.canonical(item))
        del item["source_pins"]["jit-guard"]
        with self.assertRaises(ValueError):
            rs.verify_inputs(rs.canonical(item))

    def dstack_fixture(self):
        root = Path(__file__).resolve().parents[3]
        image = root / "images/actrium-os"
        (self.root / "images/actrium-os").mkdir(parents=True)
        shutil.copyfile(image / "sources.toml", self.root / "images/actrium-os/sources.toml")
        shutil.copytree(root / "third_party/dstack", self.root / "third_party/dstack",
                        ignore=shutil.ignore_patterns("target", "Cargo.lock"), symlinks=True)
        return tomllib.loads((image / "runtime.toml").read_text())["dstack_revision"]

    def test_local_source_and_notices_are_pinned(self):
        revision = self.dstack_fixture()
        base = self.root / "third_party/dstack"
        (base / "target").mkdir()
        (base / "target/output").write_bytes(b"unused")
        (base / "Cargo.lock").write_bytes(b"unused")
        dest = self.root / "review"
        data = rs.vendored_dstack(self.root, revision, dest)
        self.assertNotIn("Cargo.lock", data["files"])
        self.assertNotIn("target/output", data["files"])
        for name in rs.DSTACK_NOTICES:
            self.assertEqual((dest / "notices/dstack" / name).read_bytes(), (base / name).read_bytes())
        for name in ("LICENSE", "Cargo.toml", "tdx-attest/src/linux.rs", "size-parser/src/lib.rs"):
            path = base / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.subTest(path=name), self.assertRaisesRegex(ValueError, "source mismatch"):
                rs.vendored_dstack(self.root, revision)
            path.write_bytes(original)
        (base / "alias").symlink_to("cc-eventlog")
        with self.assertRaises(ValueError):
            rs.vendored_dstack(self.root, revision)

    def test_all_image_jobs_select_only_pinned_sources(self):
        revision = self.dstack_fixture()
        (self.root / "images/actrium-os/runtime.toml").write_text(
            'actrium_revision="' + "a"*40 + '"\ndstack_revision="' + revision
            + '"\ntarget="x86_64-unknown-linux-gnu"\nos_version="1.0.0"\n'
            '[runtime_bundle]\nversion="1.0.0"\ndelivery="embedded"\nupgrade="replace-image"\n'
            'features=["runtime"]\ndefault_features=false\n[sandbox]\nsyd_version="1.0.0"\n')
        lock = self.lock
        for name in sorted({p for binaries in rs.BINS.values() for p in binaries.values()} | {"actr-cli", "nahwa-operator", "nahwa-appraiser"}):
            lock += f'\n[[package]]\nname="{name}"\nversion="1.0.0"\n'.encode()
        (self.root / "Cargo.lock").write_bytes(lock)
        (self.root / "crates/nahwa-collector").mkdir(parents=True)
        sdk = "git+https://github.com/Actrium/actrium.git?rev=" + "a" * 40
        protocol_version = "0.17.0"
        protocol = (f'[[package]]\nname="actr-protocol"\nversion="{protocol_version}"\n'
                    f'source="{sdk}#{"a"*40}"\n')
        version = rs.vendored_dstack(self.root, revision)["version"]
        local = "".join(f'[[package]]\nname="{name}"\nversion="{version}"\n'
                        for name in sorted(rs.DSTACK_CRATES))
        (self.root / "crates/nahwa-collector/Cargo.lock").write_bytes(lock + (protocol + local).encode())
        for role, binaries in rs.BINS.items():
            rows = [self.artifacts[0]]
            if role == "collector":
                rows.append(dict(rows[0], package_id=f"{sdk}#actr-protocol@{protocol_version}"))
                for name in sorted(rs.DSTACK_CRATES):
                    rows.append(dict(rows[0], package_id=f"path+file:///src/third_party/dstack/{name}#{version}"))
            if role in ("agent", "runtime", "launcher"):
                rows.append(dict(reason="compiler-artifact", package_id="path+file:///pkg#actr-cli@1.0.0",
                                 target=dict(kind=["lib"], name="actr_cli"), features=["host"]))
            for name, pkg in binaries.items():
                rows.append(dict(reason="compiler-artifact", package_id=f"path+file:///pkg#{pkg}@1.0.0",
                                 target=dict(kind=["bin"], name=name), executable="fixture",
                                 features=[role] if pkg == "nahwa-runtime" else [] if role == "provision" else ["oci", "log", "oci-engine"]))
            rows.append(self.artifacts[-1])
            (self.root / (role+".jsonl")).write_text("".join(json.dumps(r)+"\n" for r in rows))
        syd = archive([
            ("syd-1.0.0/Cargo.toml", b'[package]\nname="syd"\nversion="1.0.0"\nlicense="GPL-3.0-only"\n'),
            ("syd-1.0.0/Cargo.lock", lock),
            ("syd-1.0.0/COPYING", b"license"),
        ])
        (self.root / "syd-1.0.0.crate").write_bytes(syd)
        (self.root / "unselected.crate").write_bytes(b"unused")
        args = SimpleNamespace(nahwa=self.root, actrium=self.root, cache=self.root, records=self.root,
                               syd_sha256=rs.sha(syd), syd_deps=None)
        output = self.root / "inventory"
        report = rs.inventory(args, output)
        self.assertEqual(set(report["builds"]), set(rs.BINS))
        self.assertFalse(report["redistribution_approved"])
        self.assertEqual(report["needs_notices"], [])
        self.assertEqual(len(list((output/"registry").iterdir())), 2)
        self.assertNotIn("manager", report["builds"])
        self.assertIn(f"actr-protocol-{protocol_version}", report["builds"]["collector"]["packages"])
        self.assertNotIn(f"actr-protocol-{protocol_version}", report["registry"])
        self.assertNotIn("/src/third_party", json.dumps(report))
        for name, digest in report["vendored_dstack"]["files"].items():
            self.assertEqual(rs.sha((output / "projects/third_party/dstack" / name).read_bytes()), digest)
        trace = self.root / "collector.jsonl"
        original = trace.read_text()
        for invalid in (original.replace("third_party/dstack", "other"),
                        original.replace(sdk, "git+https://example.org/sdk"),
                        "".join(line for line in original.splitlines(True) if "/size-parser#" not in line),
                        "".join(line for line in original.splitlines(True) if "#actr-protocol@" not in line)):
            trace.write_text(invalid)
            with self.assertRaises(ValueError):
                rs.inventory(args)
        trace.write_text(original)
        config = self.root / "images/actrium-os/runtime.toml"
        valid = config.read_text()
        for invalid in (valid.replace("embedded", "download"), valid.replace("replace-image", "online"),
                        valid.replace('os_version="1.0.0"', 'os_version="1.0.1"'),
                        valid.replace('version="1.0.0"', 'version="1.0.1"', 2)):
            config.write_text(invalid)
            with self.assertRaises(ValueError):
                rs.inventory(args)
        config.write_text(valid)
        path = self.root / "runtime.jsonl"
        before = path.read_text()
        for name in ("nahwa-operator", "nahwa-appraiser"):
            row = dict(reason="compiler-artifact", package_id=f"path+file:///pkg#{name}@1.0.0",
                       target=dict(kind=["lib"], name=name.replace("-", "_")), features=[])
            path.write_text(json.dumps(row) + "\n" + before)
            with self.subTest(dependency=name), self.assertRaises(ValueError):
                rs.inventory(args)
        path.write_text(before)
        for role in ("agent", "launcher", "runtime"):
            path = self.root / (role + ".jsonl")
            before = path.read_text()
            for bad in (
                before.replace(f'["{role}"]', '["operator"]'),
                before.replace(f'["{role}"]', '["manager"]'),
                before.replace(f'["{role}"]', f'["{role}", "runtime-update"]'),
                before.replace(f'["{role}"]', f'["{role}", "default"]'),
                before.replace(f'["{role}"]', f'["{role}", "other"]'),
                before.replace('["host"]', '["host", "developer-tools"]'),
            ):
                path.write_text(bad)
                with self.subTest(role=role), self.assertRaises(ValueError):
                    rs.inventory(args)
            path.write_text(before)
        launcher = self.root / "launcher.jsonl"
        rows = [json.loads(line) for line in launcher.read_text().splitlines()]
        for name, excluded in (("guard", "actr"), ("launcher", "jit-guard")):
            messages = [row for row in rows if row.get("target", {}).get("name") != excluded]
            (self.root / f"{name}.jsonl").write_text("".join(json.dumps(r)+"\n" for r in messages))
        self.assertIn("guard", rs.inventory(args)["builds"])

    def test_atomic_staging_and_no_overwrite(self):
        approval = self.root / "approval.toml"
        inputs = self.root / "inputs.json"
        inputs.write_bytes(b"{}")
        approval.write_text('inputs_sha256="' + rs.sha(b"{}") + '"\n')
        args = SimpleNamespace(syd_deps=None, output=self.root / "review", materials=self.root,
                               approval_sha256=rs.sha(approval.read_bytes()), inputs=inputs)
        with patch.object(rs, "inventory", return_value={}), patch.object(rs, "verify_inputs", return_value={}):
            with patch.object(rs, "supplement", side_effect=ValueError("missing")):
                with self.assertRaises(ValueError):
                    rs.prepare(args)
                self.assertFalse(args.output.exists())
            with patch.object(rs, "supplement"):
                rs.prepare(args)
            self.assertTrue((args.output / "PRIVATE-REVIEW-ONLY").is_file())
            with self.assertRaises(ValueError):
                rs.prepare(args)

    def test_reject_path_or_secret_in_recipe(self):
        for value in [b"token=synthetic", b"/home/operator", b"password: synthetic",
                      b"https://user@demo.example/path", b"data\0"]:
            with self.assertRaises(ValueError):
                rs.checked_text(value)
        rs.checked_text(b"cargo build --release --locked")

if __name__ == "__main__":
    unittest.main()
