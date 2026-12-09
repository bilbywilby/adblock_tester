import importlib.util
import io
import json
import socket
import sys
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import netprobe  # noqa: E402


def _load_adblock_tester():
    target = REPO_ROOT / "adblock_tester.py"
    spec = importlib.util.spec_from_file_location("adblock_tester", str(target))
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestAdblockWorkspace(unittest.TestCase):
    def test_netprobe_helpers_and_fetch(self):
        self.assertEqual(netprobe.vlen("abc"), 3)
        self.assertEqual(netprobe.pad_right("hi", 5), "hi   ")
        self.assertEqual(netprobe.pad_left("hi", 5), "   hi")
        self.assertEqual(netprobe.vlen(netprobe.bar(50, width=10)), 10)
        self.assertEqual(len(netprobe.sparkline([0.0, 50.0, 100.0])), 3)

        raw = json.dumps({"ip": "192.0.2.1"}).encode("utf-8")
        cm = mock.MagicMock()
        cm.__enter__.return_value.read.return_value = raw
        cm.__exit__.return_value = False
        with mock.patch("netprobe.urllib.request.urlopen", return_value=cm):
            self.assertEqual(netprobe.fetch("https://example.invalid/ip", timeout=1), {"ip": "192.0.2.1"})

        with mock.patch("netprobe.urllib.request.urlopen", side_effect=OSError("offline")):
            self.assertIsNone(netprobe.fetch("https://example.invalid/ip", timeout=1))

    def test_test_adblock_and_domain_probe_mocked(self):
        buf = io.StringIO()
        with mock.patch("netprobe.socket.getaddrinfo", side_effect=socket.gaierror("nxdomain")), \
             mock.patch("netprobe.clear"), \
             mock.patch("netprobe.pause"), \
             redirect_stdout(buf):
            netprobe.test_adblock()
        self.assertTrue(len(buf.getvalue()) > 0)

        abt = _load_adblock_tester()
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("blocked")):
            res = abt.check_domain_resolution(domains=("ads.example.invalid",), timeout=0.5)
        self.assertEqual(res[0]["domain"], "ads.example.invalid")
        self.assertTrue(res[0]["blocked"])
        self.assertFalse(res[0]["ipv4"]["resolved"])
        self.assertFalse(res[0]["ipv6"]["resolved"])

    def test_ipv4_ipv6_and_http_reachability_checks(self):
        abt = _load_adblock_tester()

        def fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            if family == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))]
            if family == socket.AF_INET6:
                raise socket.gaierror("no AAAA")
            raise AssertionError(f"unexpected family {family}")

        cm = mock.MagicMock()
        cm.status = 204
        cm.getcode.return_value = 204
        cm.__enter__.return_value = cm
        cm.__exit__.return_value = False

        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), \
             mock.patch("urllib.request.urlopen", return_value=cm):
            res = abt.check_domain_resolution(
                domains=("probe.example.invalid",),
                timeout=0.5,
                probe_http=True,
            )

        self.assertFalse(res[0]["blocked"])
        self.assertEqual(res[0]["addresses"], ["203.0.113.10"])
        self.assertTrue(res[0]["ipv4"]["resolved"])
        self.assertFalse(res[0]["ipv6"]["resolved"])
        self.assertEqual(res[0]["http"]["status"], 204)
        self.assertTrue(res[0]["http"]["reachable"])

        http_err = urllib.error.HTTPError(
            url="https://probe.example.invalid",
            code=403,
            msg="Forbidden",
            hdrs=None,
            fp=None,
        )
        with mock.patch("urllib.request.urlopen", side_effect=http_err):
            err_res = abt.check_http_reachability("https://probe.example.invalid", timeout=0.5)
        self.assertEqual(err_res["status"], 403)
        self.assertTrue(err_res["reachable"])

        with mock.patch("urllib.request.urlopen", side_effect=OSError("timed out")):
            down_res = abt.check_http_reachability("https://probe.example.invalid", timeout=0.5)
        self.assertIsNone(down_res["status"])
        self.assertFalse(down_res["reachable"])


if __name__ == "__main__":
    unittest.main()
