"""Checks when updates happen, without downloading anything."""

import os
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from unittest import mock

from vantivirus import app, config, engine, schedule


class UpdateTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for patch in (
            mock.patch.dict(os.environ, {"VANTIVIRUS_DATA": temp.name}),
            mock.patch.object(engine, "definitions_ready", return_value=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.stamp = Path(temp.name, "last-update")

    def test_due_when_never_updated_or_old(self):
        self.assertTrue(engine.update_due())
        self.stamp.touch()
        self.assertFalse(engine.update_due())
        old = time.time() - engine.UPDATE_EVERY - 1
        os.utime(self.stamp, (old, old))
        self.assertTrue(engine.update_due())

    def test_due_when_the_clock_was_wrong(self):
        future = time.time() + 1_000_000
        self.stamp.touch()
        os.utime(self.stamp, (future, future))
        self.assertTrue(engine.update_due())

    def test_scan_waits_for_an_update_and_can_be_stopped(self):
        cancel = threading.Event()
        with engine.definitions_lock:
            threading.Timer(0.3, cancel.set).start()
            result = engine.scan([], lambda *_: None, cancel)
        self.assertTrue(result.cancelled)

    def test_background_update_reports_failure(self):
        failure = engine.EngineError("offline")
        with mock.patch.object(engine, "update_definitions", side_effect=failure):
            with self.assertRaises(SystemExit):
                app.background_update()
        self.stamp.touch()
        with mock.patch.object(engine, "update_definitions") as update:
            app.background_update()
        update.assert_not_called()

    def test_task_handles_spaces_and_symbols_in_paths(self):
        with mock.patch.object(sys, "executable", "/Users/A & B/python.exe"):
            root = ElementTree.fromstring(schedule.task_xml().split("\n", 1)[1])
        space = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
        self.assertEqual(root.find(f".//{space}Command").text, "/Users/A & B/python.exe")
        arguments = root.find(f".//{space}Arguments").text
        self.assertTrue(arguments.endswith('V Antivirus.pyw" --update'))


if __name__ == "__main__":
    unittest.main()
