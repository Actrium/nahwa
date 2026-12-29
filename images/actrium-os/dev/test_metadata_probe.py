"""Synthetic tests for restricted metadata provisioning. No real network."""
import io
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import metadata_probe as mock


def settings(case, provider="alibaba"):
    return SimpleNamespace(case=case, provider=provider)


class MetadataTests(unittest.TestCase):
    def test_unprivileged_only_and_safe_network(self):
        with patch.object(mock, "isolated", return_value=False), \
                patch.object(mock.subprocess, "Popen") as start:
            with self.assertRaises(mock.ProbeError):
                mock.exercise(settings("invalid-fresh"))
            start.assert_not_called()
            self.assertEqual(mock.relay(), 1)
        for provider, case in mock.MATRIX:
            vendor, product, ip, _ = mock.PROVIDERS.get(provider, mock.PROVIDERS["alibaba"])
            if provider in mock.OFFLINE:
                vendor, product, _, _ = mock.OFFLINE[provider]
            with patch.object(mock.boot, "prepare", return_value=["qemu", "-nic", "none"]) as boot:
                cmd = mock.command(case, Path("/state/run"), provider)
            self.assertEqual(cmd[cmd.index("-smbios") + 1],
                             f"type=1,manufacturer={vendor},product={product}")
            args = boot.call_args.args[0]
            self.assertTrue(args.prerelease and args.qcow2 and args.secure_vars is None)
            self.assertEqual(cmd.count("-netdev"), 1)
            self.assertEqual(cmd.count("virtio-net-pci,netdev=metadata,romfile="), 1)
            opts = cmd[cmd.index("-netdev") + 1]
            self.assertIn("restrict=on,ipv6=off", opts)
            self.assertNotIn("hostfwd", opts)
            self.assertEqual(opts.count("guestfwd="), 1)
            self.assertTrue(opts.endswith(f"guestfwd=tcp:{ip}:80-cmd:/usr/bin/python3 -IB {mock.SCRIPT} relay"))
            self.assertNotIn("drive=data", " ".join(cmd))
            self.assertNotIn("drive=config", " ".join(cmd))
        with patch.object(mock.boot, "prepare", return_value=["qemu", "-net", "user", "-nic", "none"]):
            with self.assertRaises(mock.ProbeError):
                mock.command("invalid-fresh", Path("/state/run"), "aws")
        with self.assertRaises(ValueError):
            mock.network("192.0.2.42,restrict=off")

    def test_faults_need_the_correct_exchange_and_the_correct_phase(self):
        for provider, case in mock.MATRIX:
            if provider in mock.OFFLINE:
                continue
            _, state, phase = mock.CASES[case]
            endpoint = mock.Endpoint(settings(case, provider), b"sample")
            prefix = b"X-aliyun-ecs" if provider == "alibaba" else b"X-aws-ec2"
            self.assertIn(prefix + b"-metadata-token-ttl-seconds: 60", endpoint.put)
            self.assertIn(prefix + b"-metadata-token: " + endpoint.token, endpoint.get)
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
                response = endpoint.reply(endpoint.get)
                if case == "missing":
                    self.assertIn(b"404 Not Found", response)
                else:
                    self.assertTrue(response.endswith(b"sample"))
            self.assertTrue(mock.verdict(serial, case, endpoint))
            with self.assertRaises(mock.ProbeError):
                endpoint.reply(endpoint.put)
            if phase:
                with self.assertRaises(mock.ProbeError):
                    mock.verdict(serial.replace("step=" + phase, "step=other"), case, endpoint)
            with self.assertRaises(mock.ProbeError):
                mock.verdict(serial.replace("network=off", "network=on"), case, endpoint)

    def test_unknown_and_conflicting_dmi_must_not_open_a_session(self):
        for provider, (_, _, state, phase) in mock.OFFLINE.items():
            endpoint = mock.Endpoint(settings("offline", provider), b"")
            serial = ("ACTRIUM_VERITY_OK\nACTRIUM_NO_TDX\nACTRIUM_OS_READY prerelease admission=none\n"
                      f"ACTRIUM_USER_DATA stage=dmi result={provider}\n"
                      f"ACTRIUM_PROVISIONED state={state} network=off\nmulti-user.target\n")
            if phase:
                serial += f"ACTRIUM_PROVISION_REJECTED step={phase}\n"
            self.assertTrue(mock.verdict(serial, "offline", endpoint))
            with self.assertRaises(mock.ProbeError):
                endpoint.reply(endpoint.put)
            with self.assertRaises(mock.ProbeError):
                mock.verdict(serial + "ACTRIUM_USER_DATA stage=token\n", "offline", endpoint)
            with self.assertRaises(mock.ProbeError):
                mock.verdict(serial.replace("stage=dmi", "stage=other"), "offline", endpoint)

    def test_uds_relay_carries_only_the_single_http_exchange(self):
        endpoint = mock.Endpoint(settings("invalid-fresh"), b"sample")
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
