"""The window: buttons, progress and lists."""

import queue
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__, config, engine, quarantine, schedule, updater

CHECK_EVERY = 10 * 60 * 1000  # Milliseconds between "is an update due?"
OLD = 7 * 24 * 60 * 60  # Definitions older than this get a warning.


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"V Antivirus {__version__}")
        self.geometry("860x560")
        self.minsize(720, 460)
        self.events: queue.Queue = queue.Queue()
        self.cancel = threading.Event()
        self.busy = False
        self.scanned = False
        self.auto_cancel = threading.Event()
        self.auto_running = False
        self.auto_problem = ""
        self.app_note = ""
        self.threats: dict[str, engine.Threat] = {}
        self.items: dict[str, quarantine.Item] = {}
        self._build()
        self.refresh_quarantine()
        self._show_ready()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(100, self._read_events)
        self.after(500, self._auto_update)
        # Still running after ten seconds: this version works. Look for a newer
        # one only after that, because an update keeps this one as its backup.
        self.after(10_000, updater.keep_this_version)
        self.after(15_000, self._check_app_version)

    # ----- Layout -----

    def _build(self) -> None:
        footer = ttk.Frame(self, padding=(12, 0, 12, 12))
        footer.pack(side="bottom", fill="x")
        self.age = tk.StringVar()
        ttk.Label(footer, textvariable=self.age).pack(side="left")
        self.daily = tk.BooleanVar(value=schedule.is_on())
        if config.IS_WINDOWS:
            ttk.Checkbutton(
                footer,
                text="Also update daily when this window is closed",
                variable=self.daily,
                command=self.change_daily,
            ).pack(side="right")

        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=12, pady=12)
        scan_tab = ttk.Frame(tabs, padding=12)
        quarantine_tab = ttk.Frame(tabs, padding=12)
        tabs.add(scan_tab, text="Scan")
        tabs.add(quarantine_tab, text="Quarantine")

        row = ttk.Frame(scan_tab)
        row.pack(fill="x")
        self.start_buttons = [
            self._button(row, "Quick scan", self.quick_scan),
            self._button(row, "Full scan", self.full_scan),
            self._button(row, "Scan a folder", self.folder_scan),
            self._button(row, "Update definitions", self.update_definitions),
        ]
        self.stop_button = self._button(row, "Stop", self.stop)
        self.stop_button.state(["disabled"])

        self.status = tk.StringVar()
        ttk.Label(scan_tab, textvariable=self.status, font=("", 12, "bold")).pack(
            anchor="w", pady=(16, 4)
        )
        self.detail = tk.StringVar()
        ttk.Label(scan_tab, textvariable=self.detail, wraplength=780).pack(anchor="w")
        self.bar = ttk.Progressbar(scan_tab)
        self.bar.pack(fill="x", pady=12)

        # Buttons are packed before the list, so a small window keeps them.
        row = ttk.Frame(scan_tab)
        row.pack(side="bottom", fill="x", pady=(8, 0))
        self.move_button = self._button(
            row, "Move selected to quarantine", self.quarantine_selected
        )
        self.threat_list = self._table(scan_tab, ("Threat", "File"))

        row = ttk.Frame(quarantine_tab)
        row.pack(side="bottom", fill="x", pady=(8, 0))
        self._button(row, "Restore", self.restore_selected)
        self._button(row, "Delete for good", self.delete_selected)
        self.item_list = self._table(quarantine_tab, ("Threat", "Date", "Came from"))

    @staticmethod
    def _button(parent: ttk.Frame, text: str, command) -> ttk.Button:
        button = ttk.Button(parent, text=text, command=command)
        button.pack(side="left", padx=(0, 8))
        return button

    @staticmethod
    def _table(parent: ttk.Frame, columns: tuple[str, ...]) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        table = ttk.Treeview(frame, columns=columns, show="headings", height=6)
        for column in columns:
            last = column == columns[-1]
            table.heading(column, text=column, anchor="w")
            table.column(column, width=420 if last else 190, stretch=last)
        scrollbar = ttk.Scrollbar(frame, command=table.yview)
        table.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        table.pack(side="left", fill="both", expand=True)
        return table

    # ----- Background work -----
    # A scan is slow, so it runs in a second thread. That thread must not touch
    # the window. It puts messages in a queue, and the window reads them.

    def _start(self, status: str, work) -> None:
        self.busy = True
        self.cancel.clear()
        for button in self.start_buttons:
            button.state(["disabled"])
        self.move_button.state(["disabled"])
        self.stop_button.state(["!disabled"])
        self.status.set(status)
        self.detail.set("")
        self.bar.configure(mode="indeterminate")
        self.bar.start(12)

        def run() -> None:
            try:
                self.events.put(("done", work()))
            except engine.EngineError as error:
                self.events.put(("failed", str(error)))
            except Exception as error:  # Show it, or the window waits forever.
                self.events.put(("failed", f"Unexpected problem: {error!r}"))

        threading.Thread(target=run, daemon=True).start()

    def _finish(self) -> None:
        self.busy = False
        for button in self.start_buttons:
            button.state(["!disabled"])
        self.move_button.state(["!disabled"])
        self.stop_button.state(["disabled"])
        self.bar.stop()
        self.bar.configure(mode="determinate", value=0)

    def _read_events(self) -> None:
        progress = None
        while True:
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "progress":
                progress = value  # Only the newest one needs drawing.
                continue
            if kind == "app":
                installed, self.app_note = value
                self._show_age()
                if not installed:  # Otherwise the new version takes over.
                    self.after(engine.UPDATE_EVERY * 1000, self._check_app_version)
                continue
            if kind == "auto":
                self._auto_finished(value)
                continue
            progress = None
            self._finish()
            if kind == "failed":
                self.status.set("That did not work")
                self.detail.set(value)
            elif isinstance(value, engine.ScanResult):
                self._show_result(value)
            else:
                self.auto_problem = ""
                self._show_age()
                self._show_ready()
        if progress:
            self._show_progress(*progress)
        self.after(100, self._read_events)

    def _show_progress(self, done: int, total: int, text: str) -> None:
        self.detail.set(f"{done:,} of {total:,}: {text}" if done else text)
        if done:
            self.bar.stop()
            self.bar.configure(mode="determinate", maximum=total, value=done)

    def _progress(self, done: int, total: int, text: str) -> None:
        self.events.put(("progress", (done, total, text)))

    # ----- Automatic updates -----

    def _auto_update(self) -> None:
        """Update quietly if it is time, then look again later."""
        self.after(CHECK_EVERY, self._auto_update)
        self._show_age()
        if self.busy or self.auto_running or not engine.update_due():
            return
        if not config.find_program("freshclam"):
            return
        self.auto_running = True
        self._show_age()

        def run() -> None:
            try:
                engine.update_definitions(lambda _line: None, self.auto_cancel)
                self.events.put(("auto", ""))
            except Exception as error:  # Shown at the bottom of the window.
                self.events.put(("auto", str(error) or repr(error)))

        threading.Thread(target=run, daemon=True).start()

    def _check_app_version(self) -> None:
        """Look for a new version of this app."""

        def run() -> None:
            version, note = None, ""
            try:
                if version := updater.install_newest():
                    note = f"Version {version} installed. Reopen to use it."
            except updater.UpdateError:
                note = "Could not check for a new app version."
            self.events.put(("app", (version, note)))

        threading.Thread(target=run, daemon=True).start()

    def _auto_finished(self, problem: str) -> None:
        self.auto_running = False
        self.auto_problem = problem
        self._show_age()
        if not self.busy and not self.scanned:
            self._show_ready()

    def _show_age(self) -> None:
        last = engine.last_update()
        if self.auto_running:
            text = "Updating virus definitions"
        elif last is None:
            text = "Virus definitions not checked yet"
        else:
            when = time.strftime("%d %b %Y, %H:%M", time.localtime(last))
            text = f"Virus definitions checked {when}"
            if time.time() - last > OLD:
                text += " (old, please update)"
        if self.auto_problem and not self.auto_running:
            text += ". Last try failed"
        if self.app_note:
            text += f"\n{self.app_note}"
        self.age.set(text)

    def change_daily(self) -> None:
        try:
            if self.daily.get():
                schedule.turn_on()
            else:
                schedule.turn_off()
        except (schedule.ScheduleError, OSError) as error:
            self.daily.set(not self.daily.get())
            messagebox.showwarning("Daily update was not changed", str(error))

    # ----- Scan tab -----

    def _show_ready(self) -> None:
        if not config.find_program("clamscan"):
            self.status.set("ClamAV is not installed")
            self.detail.set("Install ClamAV, then open V Antivirus again.")
        elif not engine.definitions_ready():
            self.status.set("Virus definitions needed")
            if self.auto_problem:
                self.detail.set(self.auto_problem)
            else:
                self.detail.set("Downloading them now. This can take a few minutes.")
        else:
            self.status.set("Ready to scan")
            self.detail.set("Keep Microsoft Defender on. This is a second check.")

    def _scan(self, name: str, folders: list[Path]) -> None:
        self.scanned = True
        self.threats.clear()
        self.threat_list.delete(*self.threat_list.get_children())
        self._start(
            f"{name} running",
            lambda: engine.scan(folders, self._progress, self.cancel),
        )

    def quick_scan(self) -> None:
        self._scan("Quick scan", config.quick_scan_folders())

    def full_scan(self) -> None:
        self._scan("Full scan", config.full_scan_folders())

    def folder_scan(self) -> None:
        folder = filedialog.askdirectory(title="Choose a folder to scan")
        if folder:
            self._scan("Folder scan", [Path(folder)])

    def update_definitions(self) -> None:
        self._start(
            "Updating virus definitions",
            lambda: engine.update_definitions(
                lambda line: self._progress(0, 0, line), self.cancel
            ),
        )

    def stop(self) -> None:
        self.cancel.set()
        self.status.set("Stopping")

    def _show_result(self, result: engine.ScanResult) -> None:
        for threat in result.threats:
            row = self.threat_list.insert("", "end", values=(threat.name, threat.path))
            self.threats[row] = threat
        count = len(result.threats)
        if count:
            self.status.set(f"{count} threat{'s' if count > 1 else ''} found")
        elif result.cancelled:
            self.status.set("Scan stopped before the end")
        elif result.checked == 0:
            self.status.set("No files were checked")
        else:
            self.status.set("No threats found")
        detail = f"{result.checked:,} files checked."
        if result.cancelled:
            detail += " The scan was stopped, so the rest were not checked."
        elif result.not_checked:
            detail += (
                f" {result.not_checked:,} not checked: in use, no permission, "
                f"online only, or too large."
            )
        self.detail.set(detail)

    def quarantine_selected(self) -> None:
        problems = []
        for row in self.threat_list.selection():
            threat = self.threats[row]
            try:
                quarantine.add(threat.path, threat.name)
            except quarantine.QuarantineError as error:
                problems.append(str(error))
                continue
            del self.threats[row]
            self.threat_list.delete(row)
        self.refresh_quarantine()
        if problems:
            messagebox.showwarning("Some files were not moved", "\n\n".join(problems))

    # ----- Quarantine tab -----

    def refresh_quarantine(self) -> None:
        self.item_list.delete(*self.item_list.get_children())
        self.items.clear()
        for item in quarantine.items():
            row = self.item_list.insert(
                "", "end", values=(item.threat, item.date, item.original)
            )
            self.items[row] = item

    def _for_selected(self, question: str, action) -> None:
        chosen = [self.items[row] for row in self.item_list.selection()]
        if not chosen or not messagebox.askyesno("V Antivirus", question):
            return
        problems = []
        for item in chosen:
            try:
                action(item)
            except quarantine.QuarantineError as error:
                problems.append(str(error))
        self.refresh_quarantine()
        if problems:
            messagebox.showwarning("Some files had a problem", "\n\n".join(problems))

    def restore_selected(self) -> None:
        self._for_selected(
            "Restore only files you are sure are safe. Restore now?",
            quarantine.restore,
        )

    def delete_selected(self) -> None:
        self._for_selected(
            "This cannot be undone. Delete for good?", quarantine.delete
        )

    def close(self) -> None:
        self.auto_cancel.set()
        if self.busy or self.auto_running:
            # Stop ClamAV first, or it would keep running with no window.
            self.cancel.set()
            self.status.set("Closing")
            self.after(200, self.close)
            return
        self.destroy()


def background_update() -> None:
    """What the daily task runs: update without a window, then exit."""
    if not engine.update_due():
        return
    try:
        engine.update_definitions(lambda _line: None, threading.Event())
    except engine.EngineError:
        sys.exit(1)  # Windows shows this in Task Scheduler.


def main() -> None:
    if "--update" in sys.argv[1:]:
        background_update()
        return
    if config.IS_WINDOWS:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # Sharp text.
    App().mainloop()
