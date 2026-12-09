import io
import json
import socket
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import netprobe  # noqa: E402


class TestNetprobe(unittest.TestCase):
    def test_text_and_gauge_helpers(self):
        self.assertEqual(netprobe.vlen("abc"), 3)
        self.assertEqual(netprobe.pad_right("hi", 5), "hi   ")
        self.assertEqual(netprobe.pad_left("hi", 5), "   hi")
        self.assertEqual(len(netprobe.bar(50, width=10)), 10)
        self.assertEqual(len(netprobe.sparkline([0.0, 50.0, 100.0])), 3)

    def test_with_spinner_success_and_error(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(netprobe.with_spinner("ok", lambda x: x + 1, 41), 42)
            with self.assertRaises(RuntimeError):
                netprobe.with_spinner("fail", lambda: (_ for _ in ()).throw(RuntimeError("boom")))

    def test_fetch_json_and_failure(self):
        raw = json.dumps({"ok": True}).encode("utf-8")
        cm = mock.MagicMock()
        cm.__enter__.return_value.read.return_value = raw
        cm.__exit__.return_value = False

        with mock.patch("netprobe.urllib.request.urlopen", return_value=cm):
            self.assertEqual(netprobe.fetch("https://example.invalid/test", timeout=1), {"ok": True})

        with mock.patch("netprobe.urllib.request.urlopen", side_effect=OSError("network down")):
            self.assertIsNone(netprobe.fetch("https://example.invalid/test", timeout=1))

    def test_test_adblock_mocked(self):
        buf = io.StringIO()
        with mock.patch("netprobe.socket.getaddrinfo", side_effect=socket.gaierror("blocked")), \
             mock.patch("netprobe.clear"), \
             mock.patch("netprobe.pause"), \
             redirect_stdout(buf):
            netprobe.test_adblock()
        self.assertTrue(len(buf.getvalue()) > 0)


if __name__ == "__main__":
    unittest.main()
