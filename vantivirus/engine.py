"""Finds files and asks ClamAV to check them."""

import os
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from . import config

# Files bigger than this are reported as "not checked". ClamAV's own default
# is smaller, and it would call those files OK without saying it skipped them.
MAX_SIZE = "500M"
LIMIT_PREFIX = "Heuristics.Limits.Exceeded"

# Windows marks cloud files that are not downloaded. Reading one would
# download it, so a scan leaves them alone.
CLOUD_ONLY = 0x1000 | 0x40000 | 0x400000

# The text in our harmless test file. It is stored in two halves so that the
# scanner does not flag this source file.
TEST_TEXT = "V-ANTIVIRUS-HARMLESS-" + "TEST-FILE-7F3A91"

UPDATE_EVERY = 6 * 60 * 60  # Seconds between automatic updates.

# Held while ClamAV reads or replaces the definitions, so a scan never loads
# half-updated files.
definitions_lock = threading.Lock()

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class EngineError(Exception):
    """A problem to show to the user in plain words."""


@dataclass
class Threat:
    path: Path
    name: str


@dataclass
class ScanResult:
    checked: int = 0
    threats: list[Threat] = field(default_factory=list)
    not_checked: int = 0
    cancelled: bool = False


def definitions_ready() -> bool:
    """True when the main and daily virus definitions are both downloaded."""
    folder = config.definitions_dir()
    return all(
        any((folder / f"{name}{ext}").is_file() for ext in (".cvd", ".cld"))
        for name in ("main", "daily")
    )


def write_test_definition() -> None:
    """Teach ClamAV to recognise our own harmless test file."""
    folder = config.definitions_dir()
    folder.mkdir(parents=True, exist_ok=True)
    line = f"VAntivirus.TestFile:0:*:{TEST_TEXT.encode().hex()}\n"
    (folder / "vantivirus-test.ndb").write_text(line, encoding="ascii")


@contextmanager
def _definitions(cancel: threading.Event) -> Iterator[bool]:
    """Wait for our turn with the definitions. Gives False if cancelled."""
    while not (mine := definitions_lock.acquire(timeout=0.2)):
        if cancel.is_set():
            break
    try:
        yield mine
    finally:
        if mine:
            definitions_lock.release()


def last_update() -> float | None:
    """When definitions were last checked successfully, in seconds."""
    try:
        return (config.data_dir() / "last-update").stat().st_mtime
    except OSError:
        return None


def update_due() -> bool:
    last = last_update()
    return (
        last is None
        or not definitions_ready()
        or not 0 <= time.time() - last < UPDATE_EVERY
    )


@contextmanager
def _killed_on_cancel(
    process: subprocess.Popen, cancel: threading.Event
) -> Iterator[None]:
    """While the block runs, end the process as soon as cancel is set."""
    finished = threading.Event()

    def watch() -> None:
        while not finished.wait(0.2):
            if cancel.is_set():
                process.kill()
                return

    threading.Thread(target=watch, daemon=True).start()
    try:
        yield
    finally:
        finished.set()


def update_definitions(
    on_line: Callable[[str], None], cancel: threading.Event
) -> None:
    """Download the newest virus definitions with ClamAV's freshclam."""
    with _definitions(cancel) as mine:
        if not mine:
            raise EngineError("The update was stopped.")
        _run_freshclam(on_line, cancel)


def _run_freshclam(on_line: Callable[[str], None], cancel: threading.Event) -> None:
    program = config.find_program("freshclam")
    if not program:
        raise EngineError("ClamAV is not installed. See the setup guide.")
    folder = config.definitions_dir()
    folder.mkdir(parents=True, exist_ok=True)
    settings = config.data_dir() / "freshclam.conf"
    settings.write_text("DatabaseMirror database.clamav.net\n", encoding="utf-8")
    process = subprocess.Popen(
        [program, f"--config-file={settings}", f"--datadir={folder}", "--stdout"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=NO_WINDOW,
    )
    last = ""
    with process, _killed_on_cancel(process, cancel):
        for line in process.stdout:
            if line.strip():
                last = line.strip()
                on_line(last)
        code = process.wait()
    if cancel.is_set():
        raise EngineError("The update was stopped.")
    if code != 0 or not definitions_ready():
        raise EngineError(f"The update did not finish. ClamAV said: {last}")
    (config.data_dir() / "last-update").touch()


def find_files(
    folders: Iterable[Path], result: ScanResult, cancel: threading.Event
) -> Iterator[Path]:
    """Walk through folders. Counts what it cannot read in result."""

    def unreadable(_error: OSError) -> None:
        result.not_checked += 1

    skip = os.path.normcase(config.data_dir().resolve())
    seen = set()
    for top in folders:
        if top.is_file():
            yield top
            continue
        for folder, subfolders, names in os.walk(top, onerror=unreadable):
            if cancel.is_set():
                return
            here = os.path.normcase(os.path.realpath(folder))
            if here == skip or here in seen:
                subfolders.clear()
                continue
            seen.add(here)
            for name in names:
                path = Path(folder, name)
                try:
                    info = path.lstat()
                except OSError:
                    result.not_checked += 1
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if getattr(info, "st_file_attributes", 0) & CLOUD_ONLY:
                    result.not_checked += 1
                    continue
                yield path


def scan(
    folders: Iterable[Path],
    on_progress: Callable[[int, int, str], None],
    cancel: threading.Event,
) -> ScanResult:
    """Check every file in folders. Calls on_progress(done, total, path)."""
    on_progress(0, 0, "Getting ready")
    with _definitions(cancel) as mine:
        if not mine:
            return ScanResult(cancelled=True)
        return _run_clamscan(folders, on_progress, cancel)


def _run_clamscan(
    folders: Iterable[Path],
    on_progress: Callable[[int, int, str], None],
    cancel: threading.Event,
) -> ScanResult:
    program = config.find_program("clamscan")
    if not program:
        raise EngineError("ClamAV is not installed. See the setup guide.")
    if not definitions_ready():
        raise EngineError("Download the virus definitions first.")
    write_test_definition()

    result = ScanResult()
    with tempfile.TemporaryDirectory(prefix="scan-", dir=config.data_dir()) as work:
        file_list = Path(work, "files.txt")
        total = 0
        with file_list.open("w", encoding="utf-8", errors="surrogateescape") as out:
            for path in find_files(folders, result, cancel):
                if "\n" in str(path):
                    result.not_checked += 1
                    continue
                out.write(f"{path}\n")
                total += 1
                if total % 500 == 0:
                    on_progress(0, 0, f"Finding files: {total}")
        if cancel.is_set():
            result.cancelled = True
            return result
        if total == 0:
            return result

        on_progress(0, total, "Loading virus definitions")
        errors = Path(work, "errors.txt")
        # Errors go to their own file, so they cannot land in the middle of a
        # result line and hide a threat.
        with errors.open("wb") as error_file:
            process = subprocess.Popen(
                [
                    program,
                    f"--database={config.definitions_dir()}",
                    f"--file-list={file_list}",
                    f"--max-filesize={MAX_SIZE}",
                    f"--max-scansize={MAX_SIZE}",
                    "--alert-exceeds-max=yes",
                    "--no-summary",
                ],
                stdout=subprocess.PIPE,
                stderr=error_file,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="surrogateescape",
                creationflags=NO_WINDOW,
            )
            done = 0
            with process, _killed_on_cancel(process, cancel):
                for line in process.stdout:
                    path, separator, verdict = line.rstrip("\r\n").rpartition(": ")
                    if not separator:
                        continue
                    done += 1
                    on_progress(min(done, total), total, path)
                    if verdict.endswith(" FOUND"):
                        name = verdict.removesuffix(" FOUND")
                        if name.startswith(LIMIT_PREFIX):
                            continue
                        result.checked += 1
                        name = name.removesuffix(".UNOFFICIAL")
                        result.threats.append(Threat(Path(path), name))
                    elif verdict in ("OK", "Empty file"):
                        result.checked += 1
                code = process.wait()

        if cancel.is_set():
            result.cancelled = True
            return result
        # 0 is clean, 1 is threats found, 2 is "some files had errors".
        if code not in (0, 1) and done == 0:
            text = errors.read_text(encoding="utf-8", errors="replace").strip()
            detail = text.splitlines()[-1] if text else f"exit code {code}"
            raise EngineError(f"ClamAV could not scan: {detail}")
        if code not in (0, 1, 2):
            raise EngineError("ClamAV stopped before the scan finished. Scan again.")
        result.not_checked += total - result.checked
    return result
