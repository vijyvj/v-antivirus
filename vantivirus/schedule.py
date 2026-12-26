"""Asks Windows to update the definitions daily, even with the app closed."""

import subprocess
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

from . import config

TASK_NAME = "V Antivirus daily update"

# StartWhenAvailable runs a missed update as soon as the laptop is on again.
TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T13:00:00</StartBoundary>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
  </Settings>
  <Actions>
    <Exec>
      <Command>{program}</Command>
      <Arguments>"{script}" --update</Arguments>
    </Exec>
  </Actions>
</Task>
"""


class ScheduleError(Exception):
    """A problem to show to the user in plain words."""


def _schtasks(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["schtasks", *arguments],
        capture_output=True,
        text=True,
        errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def task_xml() -> str:
    # pythonw is Python without the black window.
    program = Path(sys.executable).with_name("pythonw.exe")
    if not program.is_file():
        program = Path(sys.executable)
    script = Path(__file__).resolve().parent.parent / "V Antivirus.pyw"
    return TASK_XML.format(program=escape(str(program)), script=escape(str(script)))


def is_on() -> bool:
    return config.IS_WINDOWS and _schtasks("/Query", "/TN", TASK_NAME).returncode == 0


def turn_on() -> None:
    """Create the daily task, or replace it if it is already there."""
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "task.xml")
        file.write_text(task_xml(), encoding="utf-16")
        done = _schtasks("/Create", "/F", "/TN", TASK_NAME, "/XML", str(file))
    if done.returncode != 0:
        raise ScheduleError(f"Windows said: {(done.stderr or done.stdout).strip()}")


def turn_off() -> None:
    done = _schtasks("/Delete", "/F", "/TN", TASK_NAME)
    if done.returncode != 0:
        raise ScheduleError(f"Windows said: {(done.stderr or done.stdout).strip()}")
