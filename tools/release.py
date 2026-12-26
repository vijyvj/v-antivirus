"""Builds the files that the app downloads: releases/*.zip and latest.json."""

import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vantivirus import __version__  # noqa: E402

files = [ROOT / "V Antivirus.pyw", ROOT / "README.md"]
for folder in ("vantivirus", "tests", "tools"):
    files += sorted((ROOT / folder).glob("*.py"))

target = ROOT / "releases" / f"V-Antivirus-{__version__}.zip"
if target.exists():
    sys.exit(f"{target.name} exists already. Raise the version number first.")
target.parent.mkdir(exist_ok=True)
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as package:
    for file in files:
        package.write(file, file.relative_to(ROOT).as_posix())

latest = {
    "version": __version__,
    "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
}
(ROOT / "latest.json").write_text(json.dumps(latest, indent=2) + "\n")
print(f"Built {target.name}")
