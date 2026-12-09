import hashlib
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_verify_manifest():
    target = REPO_ROOT / "verify_manifest.py"
    spec = importlib.util.spec_from_file_location("verify_manifest", str(target))
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _write_file(path: Path, content: bytes, mode: int = 0o600) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    os.chmod(path, mode)
    return hashlib.sha256(content.replace(b"\r\n", b"\n")).hexdigest()


def _write_manifest(repo: Path, lines: list[str], mode: int = 0o600) -> Path:
    manifest = repo / "MANIFEST.sha256"
    payload = ("\n".join(lines) + "\n") if lines else ""
    manifest.write_text(payload, encoding="utf-8", newline="\n")
    os.chmod(manifest, mode)
    return manifest


class TestVerifyManifest(unittest.TestCase):
    def setUp(self) -> None:
        self.vm = _load_verify_manifest()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.repo = Path(self._tmp.name) / "repo"
        self.repo.mkdir(mode=0o700)
        os.chmod(self.repo, 0o700)

        self.digest_a = _write_file(self.repo / "alpha.py", b"print('a')\n", mode=0o600)
        self.digest_b = _write_file(self.repo / "sub" / "beta.py", b"print('b')\n", mode=0o700)
        os.chmod(self.repo / "sub", 0o700)
        _write_manifest(
            self.repo,
            sorted([
                f"{self.digest_a}  alpha.py",
                f"{self.digest_b}  sub/beta.py",
            ]),
            mode=0o600,
        )

    def test_valid_manifest_and_permissions_pass(self) -> None:
        ok, errors = self.vm.verify_manifest(self.repo)
        self.assertTrue(ok)
        self.assertEqual(errors, [])

    def test_rejects_path_traversal(self) -> None:
        outside_file = Path(self._tmp.name) / "secret.txt"
        outside_digest = _write_file(outside_file, b"outside\n", mode=0o600)
        _write_manifest(
            self.repo,
            sorted([
                f"{self.digest_a}  alpha.py",
                f"{self.digest_b}  sub/beta.py",
                f"{outside_digest}  ../secret.txt",
            ]),
            mode=0o600,
        )
        ok, errors = self.vm.verify_manifest(self.repo)
        self.assertFalse(ok)
        self.assertTrue(any("UNSAFE_PATH:" in err for err in errors))

    def test_detects_0600_0700_permission_failures(self) -> None:
        os.chmod(self.repo / "alpha.py", 0o644)
        ok_file, errors_file = self.vm.verify_manifest(self.repo)
        self.assertFalse(ok_file)
        self.assertTrue(any("FILE_PERM:" in err and "alpha.py" in err for err in errors_file))

        os.chmod(self.repo / "alpha.py", 0o600)
        os.chmod(self.repo / "sub", 0o755)
        ok_dir, errors_dir = self.vm.verify_manifest(self.repo)
        self.assertFalse(ok_dir)
        self.assertTrue(any("DIR_PERM:" in err and "sub" in err for err in errors_dir))

    def test_detects_unmanifested_file(self) -> None:
        _write_file(self.repo / "extra.py", b"print('extra')\n", mode=0o600)
        ok, errors = self.vm.verify_manifest(self.repo)
        self.assertFalse(ok)
        self.assertTrue(any("UNMANIFESTED_FILE:extra.py" in err for err in errors))

    def test_detects_sha256_digest_mismatch(self) -> None:
        _write_file(self.repo / "alpha.py", b"print('tampered')\n", mode=0o600)
        ok, errors = self.vm.verify_manifest(self.repo)
        self.assertFalse(ok)
        self.assertTrue(any("DIGEST_MISMATCH:" in err and "alpha.py" in err for err in errors))


if __name__ == "__main__":
    unittest.main()
