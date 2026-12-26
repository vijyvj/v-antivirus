"""Publishes a signed APK, so phones that have the app can update to it.

First build it, with V_ANTIVIRUS_SIGNING set to the signing settings file:
    cd android && gradle assembleRelease
"""

import hashlib
import json
import shutil
import sys
from pathlib import Path

ANDROID = Path(__file__).resolve().parent.parent / "android"
build = ANDROID / "app" / "build" / "outputs" / "apk" / "release"
details = json.loads((build / "output-metadata.json").read_text())["elements"][0]
if "unsigned" in details["outputFile"]:
    sys.exit("This APK is not signed. Set V_ANTIVIRUS_SIGNING and build again.")
target = ANDROID / "releases" / f"V-Antivirus-{details['versionName']}.apk"
if target.exists():
    sys.exit(f"{target.name} exists already. Raise versionCode and versionName.")
target.parent.mkdir(exist_ok=True)
shutil.copy(build / details["outputFile"], target)
latest = {
    "code": details["versionCode"],
    "version": details["versionName"],
    "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
}
(ANDROID / "latest.json").write_text(json.dumps(latest, indent=2) + "\n")
print(f"Published {target.name}")
