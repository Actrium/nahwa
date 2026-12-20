"""Exercise offline provisioning with ephemeral keys and fabricated inputs."""

import base64
import hashlib
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
import zlib
from copy import deepcopy
from pathlib import Path

import provision_media as media


def key(path):
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", path], check=True)
    path.chmod(0o600)


def write(path, payload):
    path.write_bytes(payload)
    path.chmod(0o600)
    return path


class MediaTests(unittest.TestCase):
    def test_volume_formats_require_distinct_exact_bindings(self):
        gpt = deepcopy(self.seed["volume"])
        media.volume_policy(gpt)
        whole = dict(gpt)
        whole["volume_uuid"] = whole.pop("partition_uuid")
        whole.update(kind="whole-disk-ext4-nvme-wwid-v1", wwid_sha256="ab" * 32)
        media.volume_policy(whole)
        for malformed in (
            dict(whole, kind="automatic"),
            dict(whole, partition_uuid=gpt["partition_uuid"]),
            dict(whole, volume_uuid=whole["filesystem_uuid"]),
            dict(whole, wwid_sha256="00" * 32),
            {key: value for key, value in whole.items() if key != "kind"},
        ):
            with self.assertRaises(ValueError):
                media.volume_policy(malformed)

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        root = Path(cls.tmp.name).resolve()
        cls.release, cls.operator = root / "first.pem", root / "second.pem"
        key(cls.release)
        key(cls.operator)
        cls.public = write(root / "trust.pem", subprocess.check_output([
            "openssl", "pkey", "-in", cls.release, "-pubout",
        ]))
        ca = subprocess.check_output([
            "openssl", "req", "-x509", "-new", "-key", cls.operator,
            "-subj", "/CN=synthetic", "-days", "1",
        ]).decode()
        now = time.time_ns() // 1_000_000
        cls.now = now
        cls.seed = {
            "format": "nahwa.provision/1", "rootfs": secrets.token_hex(32),
            "issued_ms": now, "expires_ms": now + 900000, "generation": 1,
            "mode": "prepare", "network": None,
            "volume": dict(filesystem_uuid=str(uuid.uuid4()), partition_uuid=str(uuid.uuid4()),
                           minimum_bytes=1 << 28, free_bytes=1 << 24),
            "enrollment": dict(
                service=str(uuid.uuid4()), operator=media.public_hex(cls.operator),
                invitation=secrets.token_hex(32), provider="pool.invalid", port=18443,
                ca_pem=ca, agent_ca_pem=None, cpu_millis=500, memory_bytes=1 << 27,
                storage_bytes=1 << 24, tools={n: secrets.token_hex(32) for n in media.TOOLS},
            ),
        }

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.disk = self.root / "media.raw"

    def cli(self, *arguments, ok=True):
        result = subprocess.run(
            [sys.executable, "-IB", media.__file__, *arguments], capture_output=True, timeout=20,
        )
        self.assertEqual(result.returncode == 0, ok)
        self.assertNotIn(self.seed["enrollment"]["invitation"].encode(), result.stdout + result.stderr)
        self.assertNotIn(str(self.root).encode(), result.stdout + result.stderr)
        self.assertNotIn(b"pool.invalid", result.stdout + result.stderr)
        self.assertNotIn(b"packages.invalid", result.stdout + result.stderr)
        self.assertNotIn(b"unwanted.invalid", result.stdout + result.stderr)
        self.assertNotIn(b"BEGIN CERTIFICATE", result.stdout + result.stderr)
        self.assertNotIn(b'"payload"', result.stdout + result.stderr)
        self.assertNotIn(base64.b64encode(media.MAGIC).rstrip(b"=")[:20], result.stdout + result.stderr)

    def test_user_data_uses_the_exact_signed_frame_with_auto_mac(self):
        seed = deepcopy(self.seed)
        gateway = ".".join(map(str, (10, 0, 0, 1)))
        seed.update(mode="enroll", network=dict(mac="auto", ntp=gateway, dns=gateway), volume=None)
        owner = seed["enrollment"]
        owner["storage_bytes"] = 0
        request = dict(format=media.DELEGATION, service=owner["service"], operator=owner["operator"],
                       rootfs=seed["rootfs"], mode="enroll", expires_ms=seed["expires_ms"])
        permit = media.delegate(media.canonical(request), self.release, self.now)
        # Force two Base64 padding characters regardless of the generated certificate size.
        length = 24 + len(permit) + len(media.canonical(seed)) + 64
        seed["generation"] = 10 ** ((1 - length) % 3)
        path = self.root / "user-data"
        issue = ("issue-json", "--delegation", write(self.root / "permit", permit),
                 "--seed", write(self.root / "seed", media.canonical(seed)),
                 "--operator-key", self.operator, "--release-public", self.public, "--output", path)
        self.cli(*issue)
        self.cli(*issue, ok=False)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        raw = path.read_bytes()
        self.assertTrue(raw.isascii() and not raw.endswith(b"\n"))
        obj = json.loads(raw)
        self.assertEqual(set(obj), {"format", "payload"})
        self.assertEqual(obj["format"], "actrium.bootstrap/1")
        data = base64.b64decode(obj["payload"], validate=True)
        self.assertTrue(data.startswith(media.MAGIC))
        first, second = struct.unpack_from("<II", data, 16)
        self.assertEqual(len(data), 24 + first + second + 128)
        public = bytes.fromhex(media.public_hex(self.release))
        media.issue(permit, media.canonical(seed), public, self.operator, self.disk, self.now)
        self.assertTrue(data == self.disk.read_bytes()[media.OFFSET:media.OFFSET + len(data)])
        check = ("verify-json", "--media", path, "--release-public", self.public,
                 "--rootfs", seed["rootfs"], "--service", owner["service"])
        self.cli(*check, "--mode", "enroll")
        self.cli(*check, "--mode", "prepare", ok=False)
        encoded = obj["payload"]
        self.assertTrue(encoded.endswith("=="))
        # A non-zero pad bit decodes to the same signed bytes in permissive decoders.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        alias = encoded[:-3] + alphabet[alphabet.index(encoded[-3]) + 1] + "=="
        self.assertTrue(base64.b64decode(alias, validate=True) == data)
        with self.assertRaises(ValueError):
            media.verify_json(raw.replace(encoded.encode(), alias.encode()), public, self.now)
        for when in (self.now - 1, seed["expires_ms"]):
            with self.assertRaises(ValueError):
                media.verify_json(raw, public, when)

    def test_user_data_rejects_aliases_padding_and_signature_changes(self):
        media.build_media(self.seed, self.release, self.operator, self.disk, now_ms=self.now)
        partition = self.disk.read_bytes()[media.OFFSET:2 * media.OFFSET]
        first, second = struct.unpack_from("<II", partition, 16)
        data = partition[:24 + first + second + 128]
        public = bytes.fromhex(media.public_hex(self.release))
        raw = media.user_data(data)
        media.verify_json(raw, public, self.now)
        bad = [
            raw + b"\n", b" " + raw, raw[:-1] + b',"extra":0}',
            b'{"format":"actrium.bootstrap/1",' + raw[1:],
            raw.replace(b"bootstrap/1", b"bootstrap/2"), raw.replace(b"bootstrap/", b"bootstrap\\/"),
            raw[:-2] + b'="}', raw[:-2] + b'!"}', media.user_data(data + b"\0"),
            media.user_data(data[:-1]), raw + bytes(32768),
        ]
        for position in (0, 16, 24 + first, len(data) - 1):
            modified = bytearray(data)
            modified[position] ^= 1
            bad.append(media.user_data(modified))
        for index, invalid in enumerate(bad):
            with self.subTest(case=index), self.assertRaises(ValueError):
                media.verify_json(invalid, public, self.now)

    def test_user_data_reserves_space_for_transport_encoding(self):
        overhead = len(media.user_data(b""))
        maximum = ((24576 - overhead) // 4) * 3
        self.assertLessEqual(len(base64.b64encode(media.user_data(bytes(maximum)))), 32768)
        for size in (maximum + 1, 32768):
            with self.assertRaises(ValueError):
                media.user_data(bytes(size))

    def test_separate_signers_and_unattended_recovery(self):
        seed = deepcopy(self.seed)
        seed["enrollment"]["invitation"] = None
        seed.update(mode="enroll", network=dict(
            mac=":".join(["02", *[secrets.token_hex(1) for _ in range(5)]]),
            ntp=".".join(map(str, (10, 0, 0, 2))), dns=".".join(map(str, (10, 0, 0, 3))),
        ))
        e = seed["enrollment"]
        request = dict(format="nahwa.provision.delegation/1", operator=e["operator"],
                       service=e["service"], rootfs=seed["rootfs"], mode=seed["mode"],
                       expires_ms=seed["expires_ms"])
        permit = self.root / "permit"
        self.cli("delegate", "--request", write(self.root / "request", media.canonical(request)),
                 "--release-key", self.release, "--output", permit)
        args = ("issue", "--delegation", permit, "--seed", write(self.root / "seed", media.canonical(seed)),
                "--release-public", self.public, "--output", self.disk)
        self.cli(*args, "--operator-key", self.release, ok=False)
        self.assertFalse(self.disk.exists())
        self.cli(*args, "--operator-key", self.operator)
        verify = ("verify", "--release-public", self.public, "--media", self.disk,
                  "--rootfs", seed["rootfs"], "--service", e["service"])
        self.cli(*verify, "--mode", "enroll")
        self.cli(*verify, "--mode", "prepare", ok=False)
        self.cli("verify", "--media", self.disk, "--release-public", self.public,
                 "--rootfs", secrets.token_hex(32), ok=False)

    def test_enrollment_can_have_zero_storage_and_no_volume(self):
        seed = deepcopy(self.seed)
        owner = seed["enrollment"]
        owner["storage_bytes"] = 0
        gateway = ".".join(map(str, (10, 0, 0, 1)))
        seed.update(mode="enroll", network=dict(mac=":".join(["02"] + ["00"] * 5),
                                                ntp=gateway, dns=gateway))
        request = dict(format=media.DELEGATION, service=owner["service"], operator=owner["operator"],
                       rootfs=seed["rootfs"], mode=seed["mode"], expires_ms=seed["expires_ms"])
        permit = media.delegate(media.canonical(request), self.release, self.now)
        public = bytes.fromhex(media.public_hex(self.release))
        # A policy may still describe a desired volume when local storage is unavailable.
        for variant in ("specified", "null", "omitted"):
            if variant == "null":
                seed["volume"] = None
            elif variant == "omitted":
                del seed["volume"]
            path = self.root / f"{variant}.raw"
            with self.subTest(volume=variant):
                media.issue(permit, media.canonical(seed), public, self.operator, path, self.now)
                media.verify(path.read_bytes(), public, self.now, rootfs=seed["rootfs"], mode="enroll")

    def test_package_origin_is_signed_and_cannot_be_substituted(self):
        seed = deepcopy(self.seed)
        e = seed["enrollment"]
        e.update(package_origin="https://packages.invalid:8443", package_ca_pem=e["ca_pem"])
        media.build_media(seed, self.release, self.operator, self.disk, now_ms=self.now)
        verify = ("verify", "--release-public", self.public, "--media", self.disk,
                  "--rootfs", seed["rootfs"], "--mode", "prepare")
        self.cli(*verify)
        original = self.disk.read_bytes()
        self.assertEqual(original.count(e["package_origin"].encode()), 1)
        replaced = original.replace(b"packages.invalid", b"unwanted.invalid")
        self.assertEqual(len(original), len(replaced))
        self.disk.write_bytes(replaced)
        self.cli(*verify, ok=False)

    def test_package_origin_and_single_anchor_are_optional_as_a_pair(self):
        owner = self.seed["enrollment"]
        permit = dict(owner, mode="prepare")
        endpoint = "https://packages.invalid"
        pair = dict(package_origin=endpoint, package_ca_pem=owner["ca_pem"])
        for port in ("", ":1", ":65535"):
            media.enrollment({**owner, **pair, "package_origin": endpoint + port}, permit)
        lines = owner["ca_pem"].splitlines()
        der = base64.b64decode("".join(lines[1:-1]))
        double = lines[0] + "\n" + base64.encodebytes(der * 2).decode("ascii") + lines[-1] + "\n"
        for partial in (
            {"package_origin": endpoint}, {"package_ca_pem": owner["ca_pem"]},
            {"package_origin": None, "package_ca_pem": None},
            dict(pair, package_ca_pem=None), dict(pair, package_origin=None),
            dict(pair, package_ca_pem=owner["ca_pem"] * 2), dict(pair, package_ca_pem="invalid"),
            dict(pair, package_ca_pem=double),
        ):
            with self.assertRaises(ValueError):
                media.enrollment(dict(owner, **partial), permit)
        for invalid in (
            "http://packages.invalid", "https://Packages.invalid", "https://name@packages.invalid",
            "https://single", "https://.invalid", "https://packages.invalid.", "https://[::1]",
            "https://" + ".".join(map(str, (127, 0, 0, 1))),
            *(endpoint + ending for ending in (
                "/", "/path", "?param", "#data", ":", ":0", ":443", ":65536", ":080",
                ":8443/", ":8443:8443", "\\", "%2f", "\n",
            )),
        ):
            with self.assertRaises(ValueError):
                media.enrollment({**owner, **pair, "package_origin": invalid}, permit)

    def test_geometry_redundancy_uniqueness_and_no_clobber(self):
        media.build_media(self.seed, self.release, self.operator, self.disk)
        raw = self.disk.read_bytes()
        self.assertEqual(len(raw), 4 << 20)
        self.assertEqual(self.disk.stat().st_mode & 0o777, 0o600)
        self.assertEqual(raw[510:512], b"\x55\xaa")
        self.assertEqual(raw[450], 0xee)
        self.assertEqual(struct.unpack_from("<QQ", raw, 1024 + 32), (2048, 4095))
        self.assertEqual(raw[1080:1152].decode("utf-16le").rstrip("\0"), "actrium-config")
        self.assertEqual(raw[1 << 20:(1 << 20) + 16], b"ACTRIUM-CONFIG1\0")
        for lba, peer, table in [(1, 8191, 2), (8191, 1, 8159)]:
            hdr = bytearray(raw[512 * lba:512 * lba + 92])
            self.assertEqual(hdr[:8], b"EFI PART")
            self.assertEqual(struct.unpack_from("<QQ", hdr, 24), (lba, peer))
            self.assertEqual(struct.unpack_from("<Q", hdr, 72)[0], table)
            entries = raw[table * 512:(table + 32) * 512]
            self.assertEqual(zlib.crc32(entries), struct.unpack_from("<I", hdr, 88)[0])
            crc = struct.unpack_from("<I", hdr, 16)[0]
            hdr[16:20] = bytes(4)
            self.assertEqual(zlib.crc32(hdr), crc)
        other = self.root / "other.raw"
        media.build_media(self.seed, self.release, self.operator, other)
        for pos in (512 + 56, 1024 + 16):
            self.assertNotEqual(raw[pos:pos + 16], other.read_bytes()[pos:pos + 16])
        with self.assertRaises((OSError, ValueError)):
            media.build_media(self.seed, self.release, self.operator, self.disk)
        self.assertEqual(raw, self.disk.read_bytes())

    def test_tampering_and_expiration(self):
        media.build_media(self.seed, self.release, self.operator, self.disk, now_ms=self.now)
        raw = bytearray(self.disk.read_bytes())
        start = 1 << 20
        first, second = struct.unpack_from("<II", raw, start + 16)
        release = start + 24 + first
        operator = release + 64 + second
        public = bytes.fromhex(media.public_hex(self.release))
        for position in (
            0, 512, 1024 + 56, 1024 + 128, start, start + 16, start + 25,
            release, release + 65, operator, operator + 64, (2 << 20) - 1, len(raw) - 1,
        ):
            raw[position] ^= 1
            with self.subTest(position=position), self.assertRaises(ValueError):
                media.verify(raw, public, self.now)
            raw[position] ^= 1
        for when in (self.now - 1, self.seed["expires_ms"]):
            with self.assertRaises(ValueError):
                media.verify(raw, public, when)

    def test_rejects_unapproved_shapes_and_invalid_times(self):
        for path, value in (
            ("issued_ms", True), ("generation", 0), ("rootfs", "a" * 63),
            ("expires_ms", self.now + 86400001), ("mode", "other"), ("network", {}),
            ("volume", {}), ("volume", False), ("volume", {"minimum_bytes": 1024}),
            ("volume.minimum_bytes", 0), ("volume.free_bytes", 0),
            ("volume.partition_uuid", str(uuid.UUID(int=0))),
            ("extra", 1), ("volume.extra", 1), ("volume.free_bytes", 1 << 29),
            ("volume.partition_uuid", self.seed["volume"]["filesystem_uuid"]),
            ("enrollment.invitation", None), ("enrollment.provider", "UPPER.invalid"),
            ("enrollment.cpu_millis", 0), ("enrollment.storage_bytes", 0.5),
            ("enrollment.storage_bytes", False), ("enrollment.storage_bytes", -1),
            ("enrollment.storage_bytes", 1 << 63), ("enrollment.memory_bytes", 0),
            ("enrollment.tools.actr", self.seed["enrollment"]["tools"]["bwrap"]),
            ("enrollment.operator", media.public_hex(self.release)), ("enrollment.ca_pem", "bad"),
        ):
            value_copy = deepcopy(self.seed)
            field = value_copy
            *keys, name = path.split(".")
            for k in keys:
                field = field[k]
            field[name] = value
            with self.subTest(field=path), self.assertRaises(ValueError):
                media.build_media(value_copy, self.release, self.operator, self.disk)
            self.assertFalse(self.disk.exists())

    def test_no_links_nonprivate_or_ambiguous_inputs(self):
        for link in (os.link, os.symlink):
            alias = self.root / "alias"
            link(self.operator, alias)
            with self.assertRaises(ValueError):
                media.public_hex(alias)
            alias.unlink()
        exposed = write(self.root / "copy", self.operator.read_bytes())
        exposed.chmod(0o640)
        with self.assertRaises(ValueError):
            media.public_hex(exposed)
        for data in (b'{"x":0,"x":1}\n', b'{"x":1.2}\n', b'{"x":1}', b'{"x": true}\n'):
            with self.assertRaises(ValueError):
                media.parse(data, 4096)
        duplicate = self.root / "duplicate"
        self.cli("delegate", "--request", write(duplicate, json.dumps(self.seed).encode()),
                 "--release-key", self.release, "--output", self.disk, ok=False)
        self.assertFalse(self.disk.exists())

    def test_network_requires_enrollment_and_unicast_endpoints(self):
        seed = deepcopy(self.seed)
        seed["mode"] = "enroll"
        permit = dict(seed["enrollment"], mode="enroll", rootfs=seed["rootfs"],
                      expires_ms=seed["expires_ms"])
        address = lambda octets: ".".join(map(str, octets))
        network = dict(mac=":".join(["02"] + ["00"] * 5),
                       dns=address((10, 0, 0, 2)), ntp=address((10, 0, 0, 3)))
        for name, invalid in [
            ("mac", "AUTO"), ("mac", "auto "), ("mac", ""), ("mac", None),
            ("mac", ":".join(["00"] * 6)), ("mac", ":".join(["ff"] * 6)),
            ("mac", network["mac"].replace("02", "AA")),
            ("ntp", "::1"), ("dns", address((127, 0, 0, 1))),
            ("dns", address((0, 0, 0, 1))), ("ntp", address((224, 0, 0, 1))),
            ("ntp", address((169, 254, 1, 1))), ("dns", address((255, 255, 255, 255))),
        ]:
            seed["network"] = dict(network, **{name: invalid})
            with self.subTest(field=name), self.assertRaises(ValueError):
                media.seed_policy(seed, permit, self.now)
        seed["network"] = network
        media.seed_policy(seed, permit, self.now)
        permit["expires_ms"] -= 1
        with self.assertRaises(ValueError):
            media.seed_policy(seed, permit, self.now)


class GrantV2Tests(unittest.TestCase):
    """Exercise signed grants and their delivery using independent keys and inputs."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        cls.operator = root / "operator.pem"
        cls.other = root / "other.pem"
        key(cls.operator)
        key(cls.other)
        cls.private = cls.operator.read_bytes()
        cls.public = media.public(cls.private, private=True)
        cls.other_public = media.public(cls.other.read_bytes(), private=True)
        cert = subprocess.check_output([
            "openssl", "req", "-x509", "-new", "-key", cls.operator,
            "-subj", "/CN=synthetic-pool", "-days", "1",
        ]).decode()
        cls.now = 1_700_000_000_000
        cls.profile = media.canonical(dict(
            format="actrium.pool-profile/1", provider="pool.invalid", port=18443,
            ca_pem=cert, agent_ca_pem=cert, cpu_millis=500, memory_bytes=1 << 27,
            network=dict(mac="auto", dns="10.0.0.2", ntp="10.0.0.3"),
        ))
        cls.pool = str(uuid.uuid4())
        cls.service = str(uuid.uuid4())
        cls.scope = str(uuid.uuid4())
        cls.archive = "ab" * 32
        cls.storage = dict(
            format="actrium.storage-grant/2", generation=1, issued_ms=cls.now,
            pool=cls.pool, service=cls.service, service_scope=cls.scope,
            agent_sha256="12" * 32, rootfs="34" * 32,
            profile_sha256=hashlib.sha256(cls.profile).hexdigest(), storage_bytes=1 << 24,
            volume=dict(filesystem_uuid=str(uuid.uuid4()), partition_uuid=str(uuid.uuid4()),
                        minimum_bytes=1 << 28, free_bytes=1 << 24),
        )
        cls.deployment = dict(
            pool=cls.pool, service=cls.service, generation=1,
            archive=list(bytes.fromhex(cls.archive)),
        )

    def issue(self, obj):
        return media.issue_authorization(media.canonical(obj), self.private, self.now)

    def sign_envelope(self, obj):
        body = media.canonical(obj).removesuffix(b"\n")
        return media.canonical(dict(
            format=obj["format"], payload=base64.b64encode(body).decode("ascii"),
            signature=media.proof(body, self.private).hex(),
        )).removesuffix(b"\n")

    def bundle(self, *, storage_changes=None, workload_changes=None, deployment_changes=None):
        storage = self.issue(dict(self.storage, **(storage_changes or {})))
        deployment = media.canonical(dict(self.deployment, **(deployment_changes or {})))
        workload = dict(
            format="actrium.workload-grant/2", generation=2, issued_ms=self.now,
            service=self.service, storage_bytes=1 << 24, archive_sha256=self.archive,
            storage_grant_sha256=hashlib.sha256(storage).hexdigest(),
            deployment_sha256=hashlib.sha256(deployment).hexdigest(),
        )
        workload.update(workload_changes or {})
        return storage, self.issue(workload), deployment

    def deliver(self, storage, workload, deployment, *, pool=None, sequence=3, now=None):
        return media.authorization_delivery(
            sequence, self.pool if pool is None else pool, storage, workload, deployment,
            self.public, self.now if now is None else now,
        )

    def test_v2_signature_verification_has_no_fixed_expiry(self):
        # This verifies signatures and shape only. Live status is checked separately.
        storage, workload, deployment = self.bundle()
        future = self.now + 100 * 366 * 24 * 60 * 60 * 1000
        for expected, raw, version in (
            (self.storage, storage, "actrium.storage-grant/2"),
            (None, workload, "actrium.workload-grant/2"),
        ):
            with self.subTest(version=version):
                grant = media.verify_authorization(raw, self.public, future)
                self.assertEqual(grant["format"], version)
                self.assertNotIn("expires_ms", grant)
                if expected is not None:
                    self.assertEqual(grant, expected)
                with self.assertRaises(ValueError):
                    media.verify_authorization(raw, self.public, self.now - 1)
        result = json.loads(self.deliver(storage, workload, deployment, now=future))
        self.assertEqual(result["sequence"], 3)
        for field, value in (("storage", storage), ("workload", workload),
                             ("deployment", deployment)):
            self.assertEqual(base64.b64decode(result[field], validate=True), value)
        only_storage = json.loads(self.deliver(storage, None, None, now=future))
        self.assertIsNone(only_storage["workload"])
        self.assertIsNone(only_storage["deployment"])

    def test_legacy_or_expiring_grant_shapes_and_invalid_generations_are_rejected(self):
        storage, workload, _ = self.bundle()
        grants = (self.storage, media.verify_authorization(workload, self.public, self.now))
        for grant in grants:
            for changes in (
                {"format": grant["format"].replace("/2", "/1")},
                {"expires_ms": self.now + 60_000}, {"generation": 0},
                {"generation": -1}, {"generation": 1 << 53}, {"generation": True},
                {"generation": 1.5}, {"issued_ms": 0}, {"issued_ms": self.now + 1},
            ):
                with self.subTest(version=grant["format"], changes=changes):
                    with self.assertRaises(ValueError):
                        self.issue(dict(grant, **changes))
            self.assertEqual(media.verify_authorization(
                self.issue(dict(grant, generation=(1 << 53) - 1)), self.public, self.now
            )["generation"], (1 << 53) - 1)
        self.assertEqual(media.verify_authorization(storage, self.public, self.now), self.storage)

    def test_verifier_rejects_signed_legacy_or_expiring_grants(self):
        _, workload, _ = self.bundle()
        grants = (self.storage, media.verify_authorization(workload, self.public, self.now))
        for grant in grants:
            for changes in (
                {"format": grant["format"].replace("/2", "/1")},
                {"expires_ms": self.now + 60_000},
                {"generation": 0},
                {"generation": 1 << 53},
                {"issued_ms": self.now + 1},
            ):
                with self.subTest(version=grant["format"], changes=changes):
                    signed = self.sign_envelope(dict(grant, **changes))
                    with self.assertRaises(ValueError):
                        media.verify_authorization(signed, self.public, self.now)

    def test_envelope_and_signed_payload_cannot_be_substituted(self):
        storage, _, _ = self.bundle()
        envelope = json.loads(storage)
        decoded = json.loads(base64.b64decode(envelope["payload"]))
        decoded["rootfs"] = "56" * 32
        changed_payload = dict(envelope, payload=base64.b64encode(
            media.canonical(decoded).removesuffix(b"\n")).decode())
        changed_signature = dict(envelope, signature=("0" if envelope["signature"][0] != "0" else "1")
                                 + envelope["signature"][1:])
        changed_version = dict(envelope, format="actrium.storage-grant/1")
        for invalid in (changed_payload, changed_signature, changed_version,
                        dict(envelope, extra="unexpected")):
            with self.subTest(invalid=set(invalid)), self.assertRaises(ValueError):
                media.verify_authorization(media.canonical(invalid).removesuffix(b"\n"),
                                           self.public, self.now)
        with self.assertRaises(ValueError):
            media.verify_authorization(storage, self.other_public, self.now)
        with self.assertRaises(ValueError):
            media.verify_authorization(storage + b"\n", self.public, self.now)

    def test_delivery_rejects_cross_pool_service_archive_and_storage_bindings(self):
        different_service = str(uuid.uuid4())
        different_pool = str(uuid.uuid4())
        different_hash = "cd" * 32
        cases = (
            ("storage service", {"storage_changes": {"service": different_service}}),
            ("workload service", {"workload_changes": {"service": different_service}}),
            ("storage digest", {"workload_changes": {"storage_grant_sha256": different_hash}}),
            ("deployment digest", {"workload_changes": {"deployment_sha256": different_hash}}),
            ("archive", {"workload_changes": {"archive_sha256": different_hash}}),
            ("storage limit", {"workload_changes": {"storage_bytes": self.storage["storage_bytes"] + 1}}),
            ("deployment pool", {"deployment_changes": {"pool": different_pool}}),
            ("deployment service", {"deployment_changes": {"service": different_service}}),
            ("deployment archive", {"deployment_changes": {"archive": list(bytes.fromhex(different_hash))}}),
        )
        for name, args in cases:
            with self.subTest(binding=name), self.assertRaises(ValueError):
                self.deliver(*self.bundle(**args))
        storage, workload, deployment = self.bundle()
        for args in ((storage, workload, None), (storage, None, deployment)):
            with self.subTest(pair=args[1] is None), self.assertRaises(ValueError):
                self.deliver(*args)
        with self.assertRaises(ValueError):
            self.deliver(storage, workload, deployment, pool=different_pool)
        with self.assertRaises(ValueError):
            self.deliver(storage, workload, deployment + b" ")

    def test_delivery_requires_current_generation_and_no_expiry_on_deployment(self):
        for changes in ({"generation": 0}, {"generation": 1 << 53}, {"generation": True},
                        {"generation": -1}, {"expires_ms": self.now + 60_000}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.deliver(*self.bundle(deployment_changes=changes))
        self.deliver(*self.bundle(deployment_changes={"generation": (1 << 53) - 1}))

    def test_delivery_sequence_fits_the_receiver_cursor(self):
        storage, workload, deployment = self.bundle()
        self.deliver(storage, workload, deployment, sequence=(1 << 63) - 1)
        for sequence in (0, -1, True, 1 << 63):
            with self.subTest(sequence=sequence), self.assertRaises(ValueError):
                self.deliver(storage, workload, deployment, sequence=sequence)

    def test_pool_registration_retains_its_short_signed_window(self):
        rootfs = self.storage["rootfs"]
        invitation = "56" * 32
        expiry = self.now + 600_000
        changed_profile = json.loads(self.profile)
        changed_profile["provider"] = "other.invalid"
        changed_profile = media.canonical(changed_profile)
        for inline in (False, True):
            raw = media.issue_registration(self.profile, self.private, rootfs, invitation,
                                           1, expiry, self.now, inline=inline)
            for when in (self.now, expiry - 1):
                media.verify_registration(raw, self.profile, self.public, rootfs, when)
            for when in (self.now - 1, expiry, expiry + 1):
                with self.subTest(inline=inline, when=when), self.assertRaises(ValueError):
                    media.verify_registration(raw, self.profile, self.public, rootfs, when)
            for wrong_key, wrong_root in ((self.other_public, rootfs), (self.public, "78" * 32)):
                with self.assertRaises(ValueError):
                    media.verify_registration(raw, self.profile, wrong_key, wrong_root, self.now)
            with self.assertRaises(ValueError):
                media.verify_registration(raw, changed_profile, self.public, rootfs, self.now)
            envelope = json.loads(raw)
            envelope["signature"] = (
                ("0" if envelope["signature"][0] != "0" else "1")
                + envelope["signature"][1:]
            )
            with self.assertRaises(ValueError):
                media.verify_registration(media.canonical(envelope).removesuffix(b"\n"),
                                          self.profile, self.public, rootfs, self.now)
        for generation, expires in ((0, expiry), (1, self.now), (1, expiry + 1)):
            with self.subTest(generation=generation, expires=expires), self.assertRaises(ValueError):
                media.issue_registration(self.profile, self.private, rootfs, invitation,
                                         generation, expires, self.now)
        excessive = dict(format=media.POOL_REGISTRATION, rootfs=rootfs,
                         invitation=invitation, generation=1, issued_ms=self.now,
                         expires_ms=expiry + 1, profile=hashlib.sha256(self.profile).hexdigest())
        with self.assertRaises(ValueError):
            media.verify_registration(self.sign_envelope(excessive), self.profile,
                                      self.public, rootfs, self.now)


if __name__ == "__main__":
    unittest.main()
