# V Antivirus for Android

A second check for your own phone, for Android 11 or newer. Keep Google Play
Protect switched on.

## Install it

1. On the phone, download the newest APK from
   <https://github.com/vijyvj/v-antivirus/tree/main/android/releases>.
2. Open it. Android asks you to allow installs from your browser. Allow it,
   install the app, then switch that permission off again.
3. Open V Antivirus and wait for the threat lists to download.
4. Press **Allow app updates** so that new versions can install themselves.
5. Press **Scan apps**, then **Scan files**. Scanning files needs
   "All files access". Your files never leave the phone.

## What it checks

- **Apps:** each app you installed is compared with lists of known malware and
  spying apps. It also points out apps from outside an app store that hide
  their icon, can read your screen or are device administrators. Those are
  hints: such an app can be fine.
- **Files:** each file in shared storage is compared with ClamAV's list of
  known bad files. It does not look inside zip files.
- **Every day:** it updates the lists, checks your apps again and notifies you
  if one is dangerous.

It recognises only threats that are on its lists. A brand-new virus may not be.

## How the code works

Read the files in `app/src/main/java/com/vijyvj/vantivirus` in this order.

| File | Its job |
| --- | --- |
| `ThreatLists.kt` | Reads the lists and looks a file up in them |
| `Scanner.kt` | Goes through your files and apps |
| `Definitions.kt` | Keeps the lists up to date |
| `DailyJob.kt` | Does the daily check |
| `AppUpdate.kt` | Installs new versions of the app |
| `MainActivity.kt` | The screen and its buttons |

The lists are built every day by `tools/definitions.py`, which GitHub runs.

## Where the lists come from

- [ClamAV](https://www.clamav.net), GPLv2.
- [Stalkerware indicators](https://github.com/AssoEchap/stalkerware-indicators)
  by Echap, CC BY 4.0.
- [MalwareBazaar](https://bazaar.abuse.ch) by abuse.ch, when the repository has
  an `ABUSECH_KEY` secret.
