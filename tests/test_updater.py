"""Updates a copy of the app from a pretend GitHub, then starts it."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPDATE = """
import sys
from vantivirus import updater
updater.SOURCE = sys.argv[1]
print(updater.install_newest())
"""


class UpdaterTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.app = Path(temp.name, "my app")
        self.site = Path(temp.name, "site")
        (self.site / "releases").mkdir(parents=True)
        self.app.mkdir()
        shutil.copy(ROOT / "V Antivirus.pyw", self.app)
        shutil.copytree(
            ROOT / "vantivirus",
            self.app / "vantivirus",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        self.env = os.environ | {
            "VANTIVIRUS_DATA": str(Path(temp.name, "data")),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def publish(self, version, app_code, extra=None, digest=None):
        memory = io.BytesIO()
        with zipfile.ZipFile(memory, "w") as package:
            package.writestr("vantivirus/__init__.py", f'__version__ = "{version}"\n')
            package.writestr("vantivirus/app.py", app_code)
            for name, text in (extra or {}).items():
                package.writestr(name, text)
        data = memory.getvalue()
        (self.site / "releases" / f"V-Antivirus-{version}.zip").write_bytes(data)
        digest = digest or hashlib.sha256(data).hexdigest()
        (self.site / "latest.json").write_text(
            json.dumps({"version": version, "sha256": digest})
        )

    def run_python(self, *arguments):
        return subprocess.run(
            [sys.executable, *arguments],
            cwd=self.app,
            env=self.env,
            capture_output=True,
            text=True,
        )

    def update(self):
        return self.run_python("-c", UPDATE, self.site.as_uri() + "/")

    def version(self):
        return (self.app / "vantivirus" / "__init__.py").read_text()

    def test_installs_and_starts_the_new_version(self):
        self.publish("99.0.0", "def main():\n    print('new version')\n")
        self.assertEqual(self.update().stdout.strip(), "99.0.0")
        self.assertIn("99.0.0", self.version())
        self.assertIn("new version", self.run_python("V Antivirus.pyw").stdout)

    def test_goes_back_when_the_new_version_cannot_start(self):
        before = self.version()
        self.publish("99.0.0", "def main():\n    raise RuntimeError('broken')\n")
        self.update()
        # --update with a fresh stamp makes the real app start and exit.
        data = Path(self.env["VANTIVIRUS_DATA"])
        (data / "definitions").mkdir(parents=True, exist_ok=True)
        for name in ("main.cvd", "daily.cvd"):
            (data / "definitions" / name).touch()
        (data / "last-update").touch()
        started = self.run_python("V Antivirus.pyw", "--update")
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertEqual(self.version(), before)
        self.assertEqual(self.update().stdout.strip(), "None")

    def test_refuses_bad_packages(self):
        before = self.version()
        good = "def main():\n    pass\n"
        self.publish("99.0.0", good, digest="0" * 64)
        self.assertIn("damaged", self.update().stderr)
        self.publish("99.0.0", "def main(:\n")
        self.assertNotEqual(self.update().returncode, 0)
        self.publish("../9.0.0".replace("/", "-"), good)
        self.assertIn("not valid", self.update().stderr)
        self.assertEqual(self.version(), before)

    def test_never_writes_outside_its_folder(self):
        extra = {"../evil.py": "x", "vantivirus/../evil.py": "x", "evil.py": "x"}
        self.publish("99.0.0", "def main():\n    pass\n", extra)
        self.assertEqual(self.update().stdout.strip(), "99.0.0")
        self.assertEqual(list(self.app.parent.rglob("evil.py")), [])

    def test_ignores_older_versions_and_respects_no_updates(self):
        self.publish("0.0.1", "")
        self.assertEqual(self.update().stdout.strip(), "None")
        self.publish("99.0.0", "")
        (self.app / "no-updates.txt").touch()
        self.assertEqual(self.update().stdout.strip(), "None")


if __name__ == "__main__":
    unittest.main()
