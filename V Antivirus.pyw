"""Starts V Antivirus. If a new version cannot start, goes back to the old one."""

import shutil
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent
CODE = FOLDER / "vantivirus"
OLD = FOLDER / "vantivirus-old"


def start() -> None:
    from vantivirus.app import main

    main()


def go_back() -> None:
    shutil.rmtree(CODE, ignore_errors=True)
    OLD.rename(CODE)
    for name in list(sys.modules):
        if name.split(".")[0] == "vantivirus":
            del sys.modules[name]


if OLD.is_dir() and not CODE.is_dir():
    OLD.rename(CODE)  # The laptop was switched off in the middle of an update.
try:
    start()
except Exception:
    if not OLD.is_dir():
        raise
    go_back()
    start()
