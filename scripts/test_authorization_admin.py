"""Tests for independent OS baseline version floors."""

import copy
import json
import multiprocessing
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import authorization_admin as admin


SERVICE = "5f5709f6-d71a-49ad-a624-279725bcf8c4"
OTHER_SERVICE = "47bf5e20-a50a-4e29-a2f5-fbbf9dc780c1"


def version(generation=1, digest=None, state="active"):
    return {
        "generation": generation,
        "sha256": digest or f"{generation:064x}",
        "state": state,
    }


def compete(root, service, name, document, ready, output):
    try:
        if not ready.wait(10):
            output.put(("error", "start timeout"))
            return
        admin.apply(Path(root), service, name, document)
        output.put(("accepted", document))
    except (OSError, ValueError) as error:
        output.put(("rejected", type(error).__name__))
    except Exception as error:  # Report unexpected failures back to the parent test process.
        output.put(("error", repr(error)))


class AuthorizationAdminTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        # Resolve platform aliases such as /var -> /private/var on macOS.
        self.root = Path(temp.name).resolve()
        self.root.chmod(0o700)
        self.folder = self.root / SERVICE
        self.folder.mkdir(mode=0o700)

    def apply(self, name, document, *, initialize=False):
        return admin.apply(self.root, SERVICE, name, document, initialize=initialize)

    def path(self, name):
        return self.folder / f"{name}.json"

    def saved(self, name):
        return json.loads(self.path(name).read_bytes())

    def reject_unchanged(self, name, document, *, initialize=False):
        path = self.path(name)
        before = path.read_bytes()
        with self.assertRaises((ValueError, OSError)):
            self.apply(name, document, initialize=initialize)
        self.assertEqual(path.read_bytes(), before)

    def test_reject_shared_rollback_domain(self):
        with tempfile.TemporaryDirectory(dir=self.root) as other:
            floor = Path(other)
            (floor / SERVICE).mkdir()
            with self.assertRaises(ValueError):
                admin.publish(self.root, floor, SERVICE, "baseline", version(), initialize=True)
            self.assertFalse(self.path("baseline").exists())

    @unittest.skipUnless(Path("/dev/shm").is_dir(), "requires independent test filesystems")
    def test_restoring_old_directory_cannot_reactivate_revoked_version(self):
        with tempfile.TemporaryDirectory(dir="/dev/shm") as other:
            floor = Path(other)
            (floor / SERVICE).mkdir()
            if floor.stat().st_dev == self.root.stat().st_dev:
                self.skipTest("shared test filesystems")
            name, original = "baseline", version()
            admin.publish(self.root, floor, SERVICE, name, original, initialize=True)
            target = self.path(name)
            old = target.read_bytes()
            revoked = copy.deepcopy(original)
            revoked["state"] = "revoked"
            admin.publish(self.root, floor, SERVICE, name, revoked)
            target.write_bytes(old)
            witness = floor / SERVICE / (name + ".json")
            self.assertNotEqual(target.read_bytes(), witness.read_bytes())
            with self.assertRaises(ValueError):
                admin.publish(self.root, floor, SERVICE, name, original)
            admin.publish(self.root, floor, SERVICE, name, revoked)
            self.assertEqual(target.read_bytes(), witness.read_bytes())

    def test_explicit_initialization_is_required(self):
        name, document = "baseline", version()
        with self.assertRaises((ValueError, OSError)):
            self.apply(name, document)
        self.assertFalse(self.path(name).exists())
        self.apply(name, document, initialize=True)
        self.assertEqual(self.saved(name), document)
        self.assertEqual(self.path(name).stat().st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(self.path(name).stat().st_mode) & 0o022, 0)
        self.reject_unchanged(name, document, initialize=True)
        self.apply(name, document)
        self.assertEqual(self.saved(name), document)

    def test_lost_state_fails_closed_and_cannot_be_initialized_again(self):
        name, document = "baseline", version()
        self.apply(name, document, initialize=True)
        self.path(name).unlink()
        for initialize in (False, True):
            with self.assertRaises((ValueError, OSError)):
                self.apply(name, document, initialize=initialize)
        self.assertFalse(self.path(name).exists())

    def test_interrupted_publication_does_not_replace_the_existing_floor(self):
        self.apply("baseline", version(), initialize=True)
        with patch.object(admin.os, "replace", side_effect=OSError("publication failed")):
            self.reject_unchanged("baseline", version(2))
        self.apply("baseline", version(2))
        self.assertEqual(self.saved("baseline"), version(2))

    def test_interrupted_initialization_cannot_be_silently_retried(self):
        with patch.object(admin.os, "replace", side_effect=OSError("publication failed")):
            with self.assertRaises(OSError):
                self.apply("baseline", version(), initialize=True)
        self.assertFalse(self.path("baseline").exists())
        for initialize in (False, True):
            with self.assertRaises((ValueError, OSError)):
                self.apply("baseline", version(), initialize=initialize)
        self.assertFalse(self.path("baseline").exists())

    def test_baseline_generation_and_revocation_are_monotonic(self):
        self.apply("baseline", version(2), initialize=True)
        for bad in (version(1), version(2, "a" * 64), version(1, state="revoked")):
            with self.subTest(bad=bad):
                self.reject_unchanged("baseline", bad)

        revoked = version(2, state="revoked")
        self.apply("baseline", revoked)
        self.assertEqual(self.saved("baseline"), revoked)
        self.apply("baseline", revoked)
        self.reject_unchanged("baseline", version(2))
        self.reject_unchanged("baseline", version(2, "b" * 64, "revoked"))
        self.apply("baseline", version(3))
        self.assertEqual(self.saved("baseline"), version(3))

    def test_only_service_baselines_can_be_published(self):
        with self.assertRaises(ValueError):
            self.apply("authority", version(), initialize=True)
        self.assertFalse(self.path("authority").exists())
        for bad in ("", "../outside", SERVICE.upper(), "00000000-0000-0000-0000-000000000000"):
            with self.subTest(service=bad), self.assertRaises((ValueError, OSError)):
                admin.apply(self.root, bad, "baseline", version(), initialize=True)
        for name in ("../baseline", "baseline.json", "other"):
            with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                self.apply(name, version(), initialize=True)

    def test_rejects_noncanonical_versions_states_and_schema(self):
        self.apply("baseline", version(), initialize=True)
        bad_records = [
            version(0), version(-1), version(1 << 53),
            {**version(), "generation": True},
            {**version(), "generation": "1"},
            {**version(), "generation": 1.0},
            {**version(), "sha256": "0" * 64},
            {**version(), "sha256": "A" * 64},
            {**version(), "sha256": "1" * 63},
            {**version(), "sha256": "g" * 64},
            {**version(), "state": "Active"},
            {**version(), "state": "unknown"},
            {**version(), "extra": "value"},
            {"generation": 2, "state": "active"},
        ]
        for bad in bad_records:
            with self.subTest(bad=bad):
                self.reject_unchanged("baseline", bad)
        self.apply("baseline", version((1 << 53) - 1))
        self.assertEqual(self.saved("baseline")["generation"], (1 << 53) - 1)

    def test_existing_state_must_be_canonical_and_well_formed(self):
        bad_states = (
            b"{",
            b'{"generation":1,"generation":2,"sha256":"' + b"1" * 64 + b'","state":"active"}\n',
            b'{"generation":1,"sha256":"' + b"1" * 64 + b'","state":"active"}',
        )
        self.apply("baseline", version(), initialize=True)
        path = self.path("baseline")
        for raw in bad_states:
            with self.subTest(raw=raw[:20]):
                path.write_bytes(raw)
                path.chmod(0o600)
                self.reject_unchanged("baseline", version(2))

    def test_rejects_symlinks_and_untrusted_write_permissions(self):
        document = version()
        self.apply("baseline", document, initialize=True)
        target = self.path("baseline")
        original = target.read_bytes()

        for path in (self.root, self.folder, target):
            old_mode = stat.S_IMODE(path.stat().st_mode)
            for unsafe in (0o020, 0o002):
                with self.subTest(path=path.name, unsafe=oct(unsafe)):
                    path.chmod(old_mode | unsafe)
                    with self.assertRaises((ValueError, OSError)):
                        self.apply("baseline", version(2))
                    path.chmod(old_mode)
                    self.assertEqual(target.read_bytes(), original)

        replacement = self.folder / "replacement"
        target.rename(replacement)
        target.symlink_to(replacement)
        with self.assertRaises((ValueError, OSError)):
            self.apply("baseline", version(2))
        self.assertEqual(replacement.read_bytes(), original)
        target.unlink()
        replacement.rename(target)

        hardlink = self.folder / "hardlink"
        os.link(target, hardlink)
        with self.assertRaises((ValueError, OSError)):
            self.apply("baseline", version(2))
        self.assertEqual(target.read_bytes(), original)
        hardlink.unlink()

        alias = self.root / OTHER_SERVICE
        alias.symlink_to(self.folder, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            admin.apply(self.root, OTHER_SERVICE, "baseline", version(2))
        self.assertEqual(target.read_bytes(), original)

    def test_concurrent_conflicting_updates_publish_one_version(self):
        self.apply("baseline", version(), initialize=True)
        ctx = multiprocessing.get_context("spawn")
        start = ctx.Event()
        output = ctx.Queue()
        documents = (version(2, "a" * 64), version(2, "b" * 64))
        processes = [ctx.Process(target=compete, args=(
            str(self.root), SERVICE, "baseline", doc, start, output
        )) for doc in documents]
        for process in processes:
            process.start()
        try:
            start.set()
            results = [output.get(timeout=20) for _ in processes]
            for process in processes:
                process.join(20)
                self.assertEqual(process.exitcode, 0)
            self.assertEqual(sorted(item[0] for item in results), ["accepted", "rejected"])
            self.assertEqual(self.saved("baseline"), next(item[1] for item in results if item[0] == "accepted"))
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                process.join(5)
            output.close()

    def test_concurrent_versions_leave_the_highest_generation(self):
        self.apply("baseline", version(), initialize=True)
        ctx = multiprocessing.get_context("spawn")
        start = ctx.Event()
        output = ctx.Queue()
        processes = [ctx.Process(target=compete, args=(
            str(self.root), SERVICE, "baseline", version(generation), start, output
        )) for generation in range(2, 7)]
        for process in processes:
            process.start()
        try:
            start.set()
            results = [output.get(timeout=20) for _ in processes]
            for process in processes:
                process.join(20)
                self.assertEqual(process.exitcode, 0)
            self.assertNotIn("error", [item[0] for item in results])
            self.assertEqual(self.saved("baseline"), version(6))
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                process.join(5)
            output.close()


if __name__ == "__main__":
    unittest.main()
