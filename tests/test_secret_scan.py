import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_secret_scan():
    target = REPO_ROOT / "secret_scan.py"
    spec = importlib.util.spec_from_file_location("secret_scan", str(target))
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestSecretScan(unittest.TestCase):
    def setUp(self) -> None:
        self.ss = _load_secret_scan()

    def test_detects_known_secret_patterns(self) -> None:
        aws_key = "AKIA" + ("1234567890ABCDEF"[:16])
        gh_pat = "ghp_" + ("a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"[:36])
        text = "\n".join([
            f'aws_access_key = "{aws_key}"',
            f'token_val = "{gh_pat}"',
            "-----BEGIN PRIVATE KEY-----",
        ])
        findings = self.ss.scan_text("config.py", text)
        self.assertTrue(any("SECRET_PATTERN:AWS_ACCESS_KEY:config.py:1" in f for f in findings))
        self.assertTrue(any("SECRET_PATTERN:GITHUB_TOKEN:config.py:2" in f for f in findings))
        self.assertTrue(any("SECRET_PATTERN:PRIVATE_KEY_HEADER:config.py:3" in f for f in findings))

    def test_detects_high_entropy_token(self) -> None:
        high_ent_token = "q9L2xW7mP4zR8vK3nY6tB1jH5cD0gF"
        self.assertGreaterEqual(self.ss.shannon_entropy(high_ent_token), 4.5)
        findings = self.ss.scan_text("app.py", f'secret_blob = "{high_ent_token}"\n', entropy_threshold=4.5)
        self.assertTrue(any("HIGH_ENTROPY:" in f and "app.py:1:" in f for f in findings))

    def test_filters_placeholders_and_low_entropy_strings(self) -> None:
        text = "\n".join([
            'api_key = "example_api_key_for_testing_only"',
            'client_secret = "dummy_secret_placeholder_value_123"',
            'repeated_low = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
        ])
        findings = self.ss.scan_text("sample.py", text, entropy_threshold=4.5)
        self.assertEqual(findings, [])

    def test_scan_tracked_files_reads_git_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            clean_file = repo / "clean.py"
            clean_file.write_text('EXAMPLE_TOKEN = "dummy_placeholder_token_value"\n', encoding="utf-8")
            untracked_file = repo / "untracked_secret.py"
            untracked_file.write_text(
                'secret_blob = "q9L2xW7mP4zR8vK3nY6tB1jH5cD0gF"\n',
                encoding="utf-8",
            )

            proc = subprocess.CompletedProcess(
                args=["git", "-C", str(repo), "ls-files", "-z"],
                returncode=0,
                stdout=b"clean.py\x00",
                stderr=b"",
            )
            with mock.patch.object(self.ss.subprocess, "run", return_value=proc):
                ok, findings = self.ss.scan_tracked_files(repo)

            self.assertTrue(ok)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
