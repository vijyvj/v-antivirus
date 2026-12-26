# V Antivirus

A second virus scanner for your own Windows laptop. There is also an
[Android version](android/README.md). Keep Microsoft Defender
switched on. V Antivirus checks files when you ask it to; it does not watch
the laptop all the time.

## Set it up

1. Install Python 3.12 or newer from <https://www.python.org/downloads/>.
2. Install ClamAV from <https://www.clamav.net/download>. Choose the Windows
   file that ends in `win.x64.msi`, and keep the folder it suggests.
3. Unzip this folder somewhere permanent, such as Documents.
4. Double-click `V Antivirus.pyw`.
5. Wait while the virus definitions download. Your first scan needs them.
6. Tick **Also update daily when this window is closed**.


## Test it safely

Never use a real virus. Make our own harmless test file instead:

1. Open Notepad and type `V-ANTIVIRUS-HARMLESS-` followed directly by
   `TEST-FILE-7F3A91`, all on one line with no spaces.
2. Save it in a new folder.
3. Press **Scan a folder** and choose that folder. You should see
   `VAntivirus.TestFile`.
4. Select it and press **Move selected to quarantine**. The file leaves the
   folder and shows in the Quarantine tab.

## How updates work

- When V Antivirus is open, it updates the virus definitions by itself if the
  last check was more than 6 hours ago.
- With the daily box ticked, Windows also updates them once a day at 1 pm. If
  the laptop was off, it does so soon after you next sign in.
- V Antivirus also looks for a new version of itself on
  <https://github.com/vijyvj/v-antivirus>. It installs it and asks you to
  reopen the app. If the new version cannot start, the old one comes back.
- The line at the bottom shows when the definitions were last checked.
- If you move this folder, untick the daily box and tick it again.

## Good to know

- A full scan can take hours. Quick scan covers Downloads, Desktop, Documents,
  the startup folders and temporary files.
- Nothing is moved or deleted until you choose it. Scanners can be wrong, so
  use quarantine first. You can restore a file from there.
- V Antivirus refuses to move files inside the Windows folder.
- Files over 500 MB, files in use and online-only cloud files are counted as
  "not checked".
- Your data is in `%LOCALAPPDATA%\VAntivirus`.

## How the code works

Read the files in this order. Each one has a single job.

| File | Its job | Ideas to learn |
| --- | --- | --- |
| `vantivirus/config.py` | Knows where folders and ClamAV are | Functions, paths |
| `vantivirus/quarantine.py` | Locks files away and restores them | Reading and writing files, errors |
| `vantivirus/engine.py` | Lists files, runs ClamAV, reads its answers | Running another program |
| `vantivirus/schedule.py` | Sets up the daily update in Windows | Talking to Windows |
| `vantivirus/updater.py` | Installs new versions of the app | Downloading, checking files |
| `vantivirus/app.py` | Draws the window and reacts to buttons | Classes, events, threads |
| `tests/test_scanner.py` | Checks that it all works | Automatic tests |

What happens when you press **Quick scan**:

1. `quick_scan` in `app.py` gets the folder list from `config.py`.
2. `_start` runs the scan in a second thread, so the window does not freeze.
3. `scan` in `engine.py` writes every file path to a list and gives that list
   to ClamAV.
4. ClamAV prints a line for each file, such as `photo.jpg: OK` or
   `bad.exe: Some.Virus FOUND`. `scan` reads each line.
5. The result goes back to the window through a queue.

**Before you change the code,** copy the whole folder and add an empty file
named `no-updates.txt` to the copy. An app update replaces the files in
`vantivirus`, and that file tells your learning copy to skip updates.

**Try this first:** in your copy, add your Pictures folder to
`quick_scan_folders` in `config.py`. It takes one small change. Then run a quick scan.

To run the tests, open a terminal in this folder and type:

    python -m unittest
