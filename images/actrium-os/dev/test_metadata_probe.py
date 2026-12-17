"""Synthetic tests for restricted metadata provisioning. No real network."""
import io
import ipaddress
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import metadata_probe as mock
import provision_media as media


def settings(case):
    # A documentation-only network. No interface or TCP listener is created.
    ip = str(ipaddress.IPv4Address(bytes([192, 0, 2, 42])))
    return SimpleNamespace(case=case, ip=ip, ttl_header="X-Session-Ttl", token_header="X-Session")


class MetadataTests(unittest.TestCase):
    def test_exact_compact_frame_uses_no_signer(self):
        left, right = b"delegation\n", b"statement\n"
        frame = (media.MAGIC + struct.pack("<II", len(left), len(right))
                 + left + bytes(64) + right + bytes(64))
        raw = bytearray(4 * mock.MIB)
        raw[mock.MIB:mock.MIB + len(frame)] = frame
        with patch.object(media, "proof", side_effect=AssertionError):
            self.assertEqual(mock.compact(raw), media.user_data(frame))
        for n in (mock.MIB, 2 * mock.MIB - 1):
            modified = raw.copy()
            modified[n] ^= 1
            with self.assertRaises(mock.ProbeError):
                mock.compact(modified)
        struct.pack_into("<I", raw, mock.MIB + 20, 65536)
        with self.assertRaises(mock.ProbeError):
            mock.compact(raw)

    def test_unprivileged_only_and_safe_network(self):
        with patch.object(mock, "isolated", return_value=False), \
                patch.object(mock.subprocess, "Popen") as start:
            with self.assertRaises(mock.ProbeError):
                mock.exercise(settings("prepare"))
            start.assert_not_called()
            self.assertEqual(mock.relay(), 1)
        for case in mock.CASES:
            ip = settings(case).ip
            with patch.object(mock.probe.boot, "prepare", return_value=["qemu", "-nic", "none"]) as boot:
                cmd = mock.command(case, Path("/state/run"), ip)
            args = boot.call_args.args[0]
            self.assertTrue(args.prerelease and args.qcow2 and args.secure_vars is None)
            self.assertEqual(cmd.count("-netdev"), 1)
            self.assertEqual(cmd.count("virtio-net-pci,netdev=metadata,romfile="), 1)
            opts = cmd[cmd.index("-netdev") + 1]
            self.assertIn("restrict=on,ipv6=off", opts)
            self.assertNotIn("hostfwd", opts)
            self.assertEqual(opts.count("guestfwd="), 1)
            self.assertTrue(opts.endswith(f"guestfwd=tcp:{ip}:80-cmd:/usr/bin/python3 -IB {mock.SCRIPT} relay"))
            self.assertEqual("drive=data" in " ".join(cmd), case == "prepare")
            self.assertEqual("drive=config" in " ".join(cmd), case == "conflict")
            if case == "conflict":
                self.assertIn("readonly=on", " ".join(cmd))
        with patch.object(mock.probe.boot, "prepare", return_value=["qemu", "-net", "user", "-nic", "none"]):
            with self.assertRaises(mock.ProbeError):
                mock.command("prepare", Path("/state/run"), settings("prepare").ip)
        with self.assertRaises(ValueError):
            mock.network(settings("prepare").ip + ",restrict=off")

    def test_faults_need_the_correct_exchange_and_the_correct_phase(self):
        for case, (_, state, phase) in mock.CASES.items():
            endpoint = mock.Endpoint(settings(case), b"sample")
            lines = ["secureboot: Secure boot enabled", "ACTRIUM_VERITY_OK", "ACTRIUM_NO_TDX",
                     "ACTRIUM_OS_READY prerelease admission=none", "multi-user.target"]
            if phase:
                lines.append(f"ACTRIUM_PROVISION_REJECTED step={phase}")
            lines.append(f"ACTRIUM_PROVISIONED state={state} network=off")
            serial = "\r\n".join(lines) + "\r\n"
            with self.assertRaises(mock.ProbeError):
                mock.verdict(serial, case, endpoint)
            with self.assertRaises(mock.ProbeError):
                endpoint.reply(endpoint.get)
            response = endpoint.reply(endpoint.put)
            if case == "no-token":
                self.assertIn(b"401 Unauthorized", response)
                with self.assertRaises(mock.ProbeError):
                    endpoint.reply(endpoint.get)
            else:
                self.assertTrue(response.endswith(endpoint.token))
                with self.assertRaises(mock.ProbeError):
                    endpoint.reply(endpoint.get.replace(endpoint.token, b"wrong"))
                self.assertTrue(endpoint.reply(endpoint.get).endswith(b"sample"))
            self.assertTrue(mock.verdict(serial, case, endpoint))
            with self.assertRaises(mock.ProbeError):
                endpoint.reply(endpoint.put)
            if phase:
                with self.assertRaises(mock.ProbeError):
                    mock.verdict(serial.replace("step=" + phase, "step=other"), case, endpoint)
            with self.assertRaises(mock.ProbeError):
                mock.verdict(serial.replace("network=off", "network=on"), case, endpoint)

    def test_uds_relay_carries_only_the_single_http_exchange(self):
        endpoint = mock.Endpoint(settings("prepare"), b"sample")
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
            path = str(Path(tmp) / "test.sock")
            server.bind(path)
            server.listen(1)
            server.settimeout(2)
            for data, body in [(endpoint.put, endpoint.token), (endpoint.get, b"sample")]:
                destination = io.BytesIO()
                with patch.object(mock, "SOCKET", path), patch.object(mock, "isolated", return_value=True), \
                        patch.object(mock.signal, "alarm"), patch.object(mock.sys, "stdout",
                            SimpleNamespace(buffer=destination)), \
                        patch.object(mock.os, "read", side_effect=[data[:-2], data[-2:]]):
                    worker = threading.Thread(target=endpoint.service, args=(server,), daemon=True)
                    worker.start()
                    self.assertEqual(mock.relay(), 0)
                    worker.join(2)
                    self.assertFalse(worker.is_alive())
                self.assertEqual(destination.getvalue().split(b"\r\n\r\n")[1], body)
            endpoint.complete()


if __name__ == "__main__":
    unittest.main()
