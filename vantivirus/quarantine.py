"""Locks suspicious files away so they cannot run, and can bring them back."""

import json
import os
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from . import config

# Every byte is flipped with this value. The stored copy cannot run, and
# flipping it a second time gives the original file back.
FLIP = bytes(value ^ 0xA5 for value in range(256))
CHUNK = 1024 * 1024


class QuarantineError(Exception):
    """A problem to show to the user in plain words."""


@dataclass
class Item:
    id: str
    original: str
    threat: str
    date: str


def _data_file(item_id: str) -> Path:
    return config.quarantine_dir() / f"{item_id}.locked"


def _info_file(item_id: str) -> Path:
    return config.quarantine_dir() / f"{item_id}.json"


def _flip_copy(source: Path, target: Path) -> None:
    """Copy source to a new file, flipping every byte."""
    with source.open("rb") as reader, target.open("xb") as writer:
        while chunk := reader.read(CHUNK):
            writer.write(chunk.translate(FLIP))
        writer.flush()
        os.fsync(writer.fileno())


def _is_windows_file(path: Path) -> bool:
    root = os.environ.get("SystemRoot")
    return bool(root) and path.resolve().is_relative_to(Path(root).resolve())


def add(path: Path, threat: str) -> Item:
    """Move a file into quarantine."""
    if _is_windows_file(path):
        raise QuarantineError(
            f"{path} belongs to Windows, and moving it could stop the laptop "
            "from starting. Check it with Microsoft Defender instead."
        )
    config.quarantine_dir().mkdir(parents=True, exist_ok=True)
    item = Item(
        id=uuid.uuid4().hex,
        original=str(path),
        threat=threat,
        date=datetime.now().isoformat(sep=" ", timespec="minutes"),
    )
    try:
        _flip_copy(path, _data_file(item.id))
        _info_file(item.id).write_text(json.dumps(asdict(item)), encoding="utf-8")
        path.unlink()  # Only after the locked copy is safely on disk.
    except OSError as error:
        _data_file(item.id).unlink(missing_ok=True)
        _info_file(item.id).unlink(missing_ok=True)
        raise QuarantineError(f"Could not move {path}: {error.strerror}") from error
    return item


def items() -> list[Item]:
    """Everything in quarantine, newest first."""
    found = []
    for info in config.quarantine_dir().glob("*.json"):
        try:
            found.append(Item(**json.loads(info.read_text(encoding="utf-8"))))
        except (OSError, ValueError, TypeError):
            continue
    return sorted(found, key=lambda item: item.date, reverse=True)


def restore(item: Item) -> None:
    """Put a file back where it was. Never replaces an existing file."""
    target = Path(item.original)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        _flip_copy(_data_file(item.id), target)
    except FileExistsError:
        raise QuarantineError(f"There is already a file at {target}.") from None
    except OSError as error:
        raise QuarantineError(f"Could not restore: {error.strerror}") from error
    delete(item)


def delete(item: Item) -> None:
    """Remove a quarantined file for good."""
    try:
        _data_file(item.id).unlink(missing_ok=True)
        _info_file(item.id).unlink(missing_ok=True)
    except OSError as error:
        raise QuarantineError(f"Could not delete: {error.strerror}") from error
