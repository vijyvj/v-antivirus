"""Installs new versions of V Antivirus from its GitHub page."""

import hashlib
import io
import json
import re
import shutil
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

from . import __version__, config

SOURCE = "https://raw.githubusercontent.com/vijyvj/v-antivirus/main/"
MAX_BYTES = 20 * 1024 * 1024

CODE = Path(__file__).resolve().parent
NEW = CODE.with_name("vantivirus-new")
OLD = CODE.with_name("vantivirus-old")


class UpdateError(Exception):
    """A problem to show to the user in plain words."""


def _download(name: str) -> bytes:
    with urllib.request.urlopen(SOURCE + name, timeout=30) as reply:
        data = reply.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise UpdateError("The new version is larger than expected.")
    return data


def _numbers(version: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise UpdateError("The version number on GitHub is not valid.")
    return tuple(int(part) for part in version.split("."))


def _unpack(data: bytes, version: str) -> None:
    """Put the new code in its own folder, next to the running code."""
    shutil.rmtree(NEW, ignore_errors=True)
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        for name in package.namelist():
            path = PurePosixPath(name)
            # Only plain files directly inside vantivirus/ are accepted, so a
            # package can never write anywhere else.
            if not re.fullmatch(r"vantivirus/\w+\.py", name):
                continue
            NEW.mkdir(exist_ok=True)
            source = package.read(name)
            compile(source, name, "exec")  # Refuse a damaged file.
            (NEW / path.name).write_bytes(source)
    start = NEW / "__init__.py"
    if not start.is_file() or f'"{version}"' not in start.read_text(encoding="utf-8"):
        raise UpdateError("The new version is not complete.")


def _swap() -> None:
    """Replace the code. The launcher can put the old code back."""
    shutil.rmtree(OLD, ignore_errors=True)
    CODE.rename(OLD)
    try:
        NEW.rename(CODE)
    except OSError:
        OLD.rename(CODE)
        raise


def install_newest() -> str | None:
    """Install a newer version if there is one, and return its number."""
    if CODE.with_name("no-updates.txt").exists() or CODE.with_name(".git").exists():
        return None
    try:
        latest = json.loads(_download("latest.json"))
        version, digest = str(latest["version"]), latest["sha256"]
        if _numbers(version) <= _numbers(__version__):
            return None
        # If we tried this version before and still run older code, the
        # launcher took it back because it did not start.
        tried = config.data_dir() / "tried-version"
        if tried.is_file() and tried.read_text(encoding="utf-8") == version:
            return None
        data = _download(f"releases/V-Antivirus-{version}.zip")
        if hashlib.sha256(data).hexdigest() != digest:
            raise UpdateError("The download was damaged.")
        _unpack(data, version)
        config.data_dir().mkdir(parents=True, exist_ok=True)
        _swap()
        tried.write_text(version, encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, SyntaxError) as error:
        raise UpdateError(str(error)) from error
    except zipfile.BadZipFile as error:
        raise UpdateError("The download was damaged.") from error
    return version


def keep_this_version() -> None:
    """The window opened properly, so the old code is no longer needed."""
    shutil.rmtree(OLD, ignore_errors=True)
