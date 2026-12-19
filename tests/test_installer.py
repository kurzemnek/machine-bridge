"""Public offline bundle, isolated execution and non-destructive installation."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

REPO = Path(__file__).resolve().parents[1]
NAME = "machine-bridge-0.8.0-linux"
CANARY = b"synthetic-private-installer-canary"


def load_builder(root):
    spec = importlib.util.spec_from_file_location("bridge_installer_builder", root / "tools" / "build_installer.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bridge-installer-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "public source"
        (self.source / "tools").mkdir(parents=True)
        (self.source / "installer").mkdir()
        shutil.copytree(REPO / "src" / "machine_bridge", self.source / "src" / "machine_bridge",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name in ("install.py", "README.txt"):
            shutil.copyfile(REPO / "installer" / name, self.source / "installer" / name)
        shutil.copyfile(REPO / "tools" / "build_installer.py", self.source / "tools" / "build_installer.py")
        shutil.copyfile(REPO / "requirements-mcp.lock", self.source / "requirements-mcp.lock")
        for name in ["state/private/tokens.json", "invitation.json", ".env", ".venv/private.json", ".git/private"]:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(CANARY)
        self.builder = load_builder(self.source)
        self.output = self.root / "output"
        self.artifact = Path(self.builder.build(self.output, source_root=self.source)["artifact"])
        self.bundle = self.extract(self.artifact, "extracted")
        self.prefix = self.root / "private install ' demo"
        self.outside = self.root / "outside checkout"
        self.outside.mkdir()

    def extract(self, artifact, folder):
        destination = self.root / folder
        destination.mkdir()
        # We just created this archive from our own fixture, and still validate
        # the expected flat public member names before extraction.
        with tarfile.open(artifact, "r:gz") as archive:
            for member in archive.getmembers():
                self.assertTrue(member.isfile())
                self.assertEqual(Path(member.name).parent.as_posix(), NAME)
            archive.extractall(destination, filter="data")
        return destination / NAME

    def run_install(self, *, bundle=None, prefix=None):
        return subprocess.run([sys.executable, "-I", str((bundle or self.bundle) / "install.py"),
                               "--prefix", str(prefix or self.prefix)],
                              cwd=self.outside, capture_output=True, text=True, timeout=10)

    def test_build_allowlist_assets_and_no_private_source_data(self):
        with tarfile.open(self.artifact, "r:gz") as archive:
            names = set(archive.getnames())
            self.assertEqual(names, {NAME + "/" + name for name in [
                "install.py", "machine-bridge.pyz", "SHA256SUMS", "README.txt", "requirements-mcp.lock"]})
            payloads = [archive.extractfile(name).read() for name in names]
            self.assertTrue(all(CANARY not in payload for payload in payloads))
            pyz = archive.extractfile(NAME + "/machine-bridge.pyz").read()
        with zipfile.ZipFile(io.BytesIO(pyz)) as archive:
            files = archive.namelist()
            for asset in ["setup.html", "setup.css", "setup.js", "amocrm.synthetic.json"]:
                self.assertIn("machine_bridge/data/" + asset, files)
            self.assertIn("__main__.py", files)
            self.assertTrue(all(not any(part in name for part in ["private/", ".env", ".git/", ".venv/", "invitation"])
                                for name in files))
            self.assertTrue(all(CANARY not in archive.read(name) for name in files))
        result = subprocess.run([sys.executable, "-I", str(self.source / "tools" / "build_installer.py"),
                                 "--output", str(self.root / "cli output")],
                                cwd=self.outside, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(Path(json.loads(result.stdout)["artifact"]).exists())

    def test_install_offline_paths_with_spaces_isolated_demo_and_idempotence(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(json.loads(result.stdout)["unchanged"])
        self.assertEqual(self.prefix.stat().st_mode & 0o777, 0o700)
        for name in ["app/machine-bridge.pyz", ".machine-bridge-install.json", "README.txt", "requirements-mcp.lock"]:
            self.assertEqual((self.prefix / name).stat().st_mode & 0o777, 0o600)
        for name in ["bin/machine-bridge", "bin/start-demo", "bin/start-manual"]:
            self.assertEqual((self.prefix / name).stat().st_mode & 0o777, 0o700)
        # Make source imports fail loudly if -I/zipapp isolation is missing.
        (self.outside / "machine_bridge.py").write_text("raise RuntimeError('ambient import must not execute')")
        environment = dict(os.environ, PYTHONPATH=str(self.outside))
        demo_state = self.root / "demo data"
        run = subprocess.run([str(self.prefix / "bin" / "machine-bridge"), "demo", "--state", str(demo_state)],
                             cwd=self.outside, env=environment, capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        demo = json.loads(run.stdout)
        self.assertTrue(demo["passed"])
        self.assertEqual(demo["publication"]["deal_count"], 8)
        self.assertEqual(len(demo["questions"]), 3)
        installed_before = {path: path.read_bytes() for path in self.prefix.rglob("*") if path.is_file()}
        again = self.run_install()
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertTrue(json.loads(again.stdout)["unchanged"])
        self.assertTrue(all(path.read_bytes() == payload for path, payload in installed_before.items()))
        launcher = (self.prefix / "bin" / "start-demo").read_text()
        self.assertIn("setup --state", launcher)
        self.assertIn("--tenant demo --mode demo --open-browser", launcher)
        self.assertNotIn("pip", launcher)

    def test_bad_checksum_refuses_before_creating_prefix(self):
        with (self.bundle / "machine-bridge.pyz").open("ab") as stream:
            stream.write(b"modified")
        result = self.run_install()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["error"], "installer_checksum_invalid")
        self.assertFalse(self.prefix.exists())

    def test_foreign_loose_and_symlink_prefix_never_clobbered_or_chmod(self):
        self.prefix.mkdir(mode=0o700)
        foreign = self.prefix / "foreign.json"
        foreign.write_bytes(CANARY)
        self.assertEqual(self.run_install().returncode, 2)
        self.assertEqual(foreign.read_bytes(), CANARY)
        self.prefix.chmod(0o755)
        self.assertEqual(self.run_install().returncode, 2)
        self.assertEqual(self.prefix.stat().st_mode & 0o777, 0o755)
        linked = self.root / "linked"
        linked.symlink_to(self.prefix, target_is_directory=True)
        self.assertEqual(self.run_install(prefix=linked).returncode, 2)
        parent_link = self.root / "parent alias"
        parent_link.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.run_install(prefix=parent_link / "new installation").returncode, 2)
        self.assertFalse((self.root / "new installation").exists())
        self.assertEqual(foreign.read_bytes(), CANARY)

    def test_changed_artifact_refused_without_touching_installed_files_or_state(self):
        self.assertEqual(self.run_install().returncode, 0)
        state = self.prefix / "state" / "private-canary.json"
        state.write_bytes(CANARY)
        before = {path: path.read_bytes() for path in self.prefix.rglob("*") if path.is_file()}
        source = self.source / "src" / "machine_bridge" / "__init__.py"
        with source.open("a") as stream:
            stream.write("\n# next artifact\n")
        new_artifact = Path(self.builder.build(self.root / "different output", source_root=self.source)["artifact"])
        new_bundle = self.extract(new_artifact, "next extracted")
        result = self.run_install(bundle=new_bundle)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["error"], "installer_existing_prefix_refused")
        self.assertTrue(all(path.read_bytes() == payload for path, payload in before.items()))

    def test_source_symlink_and_installed_symlink_refused(self):
        module = self.source / "src" / "machine_bridge" / "extra.py"
        secret = self.root / "secret.py"
        secret.write_bytes(CANARY)
        module.symlink_to(secret)
        with self.assertRaises(self.builder.BuildError):
            self.builder.build(self.root / "unsafe output", source_root=self.source)
        self.assertFalse((self.root / "unsafe output").exists())
        module.unlink()
        self.assertEqual(self.run_install().returncode, 0)
        installed = self.prefix / "app" / "machine-bridge.pyz"
        installed.unlink()
        installed.symlink_to(self.bundle / "machine-bridge.pyz")
        self.assertEqual(self.run_install().returncode, 2)
        self.assertTrue(installed.is_symlink())


if __name__ == '__main__':
    unittest.main()
