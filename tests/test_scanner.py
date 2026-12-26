"""Run with: python -m unittest. Needs ClamAV installed."""

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from vantivirus import config, engine, quarantine

TEST_BYTES = engine.TEST_TEXT.encode()


@unittest.skipUnless(config.find_program("clamscan"), "ClamAV is not installed")
class ScannerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.files = Path(temp.name, "files")
        self.files.mkdir()
        data = str(Path(temp.name, "data"))
        for patch in (
            mock.patch.dict(os.environ, {"VANTIVIRUS_DATA": data}),
            # Only our own test definition is loaded, so tests are fast.
            mock.patch.object(engine, "definitions_ready", return_value=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def scan(self, cancel=None):
        return engine.scan(
            [self.files], lambda *_: None, cancel or threading.Event()
        )

    def test_finds_only_the_test_file(self):
        (self.files / "clean.txt").write_text("hello")
        (self.files / "empty.txt").touch()
        bad = self.files / "sub folder" / "தமிழ்: file.txt"
        if config.IS_WINDOWS:
            bad = bad.with_name("தமிழ் file.txt")
        bad.parent.mkdir()
        bad.write_bytes(TEST_BYTES)
        result = self.scan()
        self.assertEqual([t.path for t in result.threats], [bad])
        self.assertEqual(result.threats[0].name, "VAntivirus.TestFile")
        self.assertEqual((result.checked, result.not_checked), (3, 0))

    def test_too_large_is_not_called_clean(self):
        with (self.files / "big.bin").open("wb") as file:
            file.write(os.urandom(3_000_000))
        with mock.patch.object(engine, "MAX_SIZE", "1M"):
            result = self.scan()
        self.assertEqual(result.threats, [])
        self.assertEqual((result.checked, result.not_checked), (0, 1))

    def test_cancel(self):
        (self.files / "clean.txt").write_text("hello")
        cancel = threading.Event()
        cancel.set()
        self.assertTrue(self.scan(cancel).cancelled)

    def test_broken_definitions_are_an_error(self):
        (self.files / "clean.txt").write_text("hello")
        config.definitions_dir().mkdir(parents=True)
        (config.definitions_dir() / "bad.ndb").write_text("nonsense\n")
        with self.assertRaises(engine.EngineError):
            self.scan()

    def test_quarantine_and_restore(self):
        bad = self.files / "bad.txt"
        bad.write_bytes(TEST_BYTES)
        item = quarantine.add(bad, "Test")
        self.assertFalse(bad.exists())
        locked = next(config.quarantine_dir().glob("*.locked"))
        self.assertNotIn(TEST_BYTES, locked.read_bytes())
        self.assertEqual(quarantine.items(), [item])

        bad.write_text("newer file")
        with self.assertRaises(quarantine.QuarantineError):
            quarantine.restore(item)
        self.assertEqual(bad.read_text(), "newer file")

        bad.unlink()
        quarantine.restore(item)
        self.assertEqual(bad.read_bytes(), TEST_BYTES)
        self.assertEqual(quarantine.items(), [])

    def test_windows_files_stay_in_place(self):
        file = self.files / "system.dll"
        file.write_bytes(b"x")
        with mock.patch.dict(os.environ, {"SystemRoot": str(self.files)}):
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.add(file, "Test")
        self.assertTrue(file.exists())


if __name__ == "__main__":
    unittest.main()
