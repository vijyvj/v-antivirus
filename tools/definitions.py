"""Builds the phone's threat lists. GitHub runs this every day.

    python tools/definitions.py CLAMAV_FOLDER OUTPUT_FOLDER

CLAMAV_FOLDER holds main.cvd and daily.cvd from freshclam. OUTPUT_FOLDER may
hold yesterday's output, which keeps older MalwareBazaar entries.

files.bin has fingerprints of known bad files, from ClamAV:
    "VAF1", the number of names, each name (length byte + text),
    the number of entries, then per entry: 8 bytes of MD5, size, name number.
apps.json has known bad and spying apps, from Echap and, when the ABUSECH_KEY
    secret holds a free key from https://auth.abuse.ch, from MalwareBazaar.
index.json has the checksum of both, so a phone downloads only what changed.
"""

import csv
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

STALKERWARE = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
)
BAZAAR = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"


def download(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "v-antivirus"})
    with urllib.request.urlopen(request, timeout=60) as reply:
        return reply.read().decode("utf-8", errors="replace")


def lines(folder: Path, *endings: str):
    for ending in endings:
        for file in sorted(folder.glob(f"*.{ending}")):
            yield from file.read_text(encoding="utf-8", errors="replace").splitlines()


def files_list(clamav: Path) -> bytes:
    """Turn ClamAV's MD5 signatures into one compact, sorted list."""
    with tempfile.TemporaryDirectory() as temp:
        for name in ("main", "daily"):
            source = next(clamav.glob(f"{name}.c[vl]d")).resolve()
            subprocess.run(["sigtool", f"--unpack={source}"], cwd=temp, check=True)
        folder = Path(temp)
        ignored = {line.split(":")[0] for line in lines(folder, "ign2")}
        safe = {line.split(":")[0].lower() for line in lines(folder, "fp", "sfp")}
        found = {}
        for line in lines(folder, "hdb", "hsb"):
            digest, size, name = line.split(":")[:3]
            digest = digest.lower()
            if len(digest) != 32 or size == "*" or digest in safe or name in ignored:
                continue
            # "Win.Trojan.Agent-123" becomes "Win.Trojan" to save space.
            short = ".".join(name.split(".")[:2])
            found[bytes.fromhex(digest)[:8]] = (int(size), short)

    names = sorted({name for _, name in found.values()})
    numbers = {name: number for number, name in enumerate(names)}
    out = io.BytesIO()
    out.write(b"VAF1" + struct.pack(">H", len(names)))
    for name in names:
        text = name.encode()[:255]
        out.write(bytes([len(text)]) + text)
    out.write(struct.pack(">I", len(found)))
    for key, (size, name) in sorted(found.items()):
        out.write(key + struct.pack(">IH", size, numbers[name]))
    if len(found) < 400_000:
        sys.exit(f"Only {len(found)} fingerprints. Something is wrong with ClamAV's files.")
    return out.getvalue()


def apps_list(previous: Path) -> bytes:
    import yaml

    packages, certificates, samples = {}, {}, {}
    for app in yaml.safe_load(download(STALKERWARE + "ioc.yaml")):
        name = f"Spyware: {app['name']}"
        packages |= {str(package): name for package in app.get("packages", [])}
        certificates |= {str(c).lower(): name for c in app.get("certificates", [])}
    if len(packages) < 100:
        sys.exit("The spyware list is much shorter than expected.")
    for row in csv.DictReader(io.StringIO(download(STALKERWARE + "samples.csv"))):
        samples[row["SHA256"].lower()] = f"Spyware: {row['App']}"

    # The site lists only recent samples, so keep the ones we already have.
    if previous.is_file():
        old = json.loads(previous.read_text(encoding="utf-8"))["samples"]
        samples = old | samples
    key = os.environ.get("ABUSECH_KEY")
    if not key:
        print("No ABUSECH_KEY, so no new MalwareBazaar entries today.")
    text = download(BAZAAR.format(key=key)) if key else ""
    rows = [line for line in text.splitlines() if line and not line.startswith("#")]
    for row in csv.reader(rows, skipinitialspace=True):
        if len(row) > 8 and row[6].lower() == "apk":
            family = "" if row[8] in ("", "n/a") else f": {row[8]}"
            samples[row[1].lower()] = f"Malware{family}"
    samples = {
        key: name for key, name in samples.items() if re.fullmatch("[0-9a-f]{64}", key)
    }
    data = {"packages": packages, "certificates": certificates, "samples": samples}
    return json.dumps(data, sort_keys=True, ensure_ascii=False).encode()


def main() -> None:
    clamav, output = Path(sys.argv[1]), Path(sys.argv[2])
    output.mkdir(parents=True, exist_ok=True)
    index = {}
    for name, data in {
        "files.bin": files_list(clamav),
        "apps.json": apps_list(output / "apps.json"),
    }.items():
        (output / name).write_bytes(data)
        index[name] = hashlib.sha256(data).hexdigest()
        print(f"{name}: {len(data):,} bytes")
    (output / "index.json").write_text(json.dumps(index, indent=2) + "\n")


if __name__ == "__main__":
    main()
