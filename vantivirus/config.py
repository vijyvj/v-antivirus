"""Where things live: our own data folders and the ClamAV programs."""

import os
import shutil
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"


def data_dir() -> Path:
    """Folder where V Antivirus keeps its own files."""
    override = os.environ.get("VANTIVIRUS_DATA")
    if override:
        return Path(override)
    if IS_WINDOWS:
        return Path(os.environ["LOCALAPPDATA"]) / "VAntivirus"
    return Path.home() / ".local" / "share" / "vantivirus"


def definitions_dir() -> Path:
    return data_dir() / "definitions"


def quarantine_dir() -> Path:
    return data_dir() / "quarantine"


def find_program(name: str) -> str | None:
    """Find a ClamAV program such as 'clamscan', or return None."""
    if IS_WINDOWS:
        for variable in ("ProgramFiles", "ProgramW6432"):
            base = os.environ.get(variable)
            if base:
                candidate = Path(base) / "ClamAV" / f"{name}.exe"
                if candidate.is_file():
                    return str(candidate)
    return shutil.which(name)


def quick_scan_folders() -> list[Path]:
    """Places where new and unwanted files usually arrive."""
    home = Path.home()
    folders = [home / "Downloads", home / "Desktop", home / "Documents"]
    if IS_WINDOWS:
        startup = Path("Microsoft/Windows/Start Menu/Programs/Startup")
        for variable in ("APPDATA", "PROGRAMDATA"):
            base = os.environ.get(variable)
            if base:
                folders.append(Path(base) / startup)
        # Desktop and Documents move here when OneDrive backs them up.
        onedrive = os.environ.get("OneDrive")
        if onedrive:
            folders += [Path(onedrive) / "Desktop", Path(onedrive) / "Documents"]
    folders.append(Path(os.environ.get("TEMP", "/tmp")))
    return [folder for folder in folders if folder.is_dir()]


def full_scan_folders() -> list[Path]:
    """Every fixed drive on Windows. USB and network drives are left out."""
    if not IS_WINDOWS:
        return [Path.home()]
    import ctypes

    fixed_drive = 3
    get_type = ctypes.windll.kernel32.GetDriveTypeW
    roots = [f"{letter}:\\" for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"]
    return [Path(root) for root in roots if get_type(root) == fixed_drive]
