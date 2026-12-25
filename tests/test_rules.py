"""The rules must compile, hit the documented artifacts and stay quiet on close look-alikes.
Synthetic inputs only: no malware sample is stored or needed here."""
import csv
import re
from pathlib import Path

import pytest
import yaml
import yara

ROOT = Path(__file__).resolve().parents[1]
YARA = yara.compile(str(ROOT / "rules/salat_stealer.yar"))
SIGMA = yaml.safe_load((ROOT / "rules/salat_loader_drop.yml").read_text(encoding="utf-8"))
with (ROOT / "iocs.csv").open(encoding="utf-8", newline="") as f:
    KEY = bytes.fromhex(next(r["indicator"] for r in csv.DictReader(f) if r["type"] == "key"))


@pytest.mark.parametrize("data, hit", [
    (b"\0" * 64 + KEY + b"\0" * 64, True),
    (b"LOG SENT! ... /sa1at/", True),
    ("Staem.exe".encode("utf-16-le") + b" /sa1at/", True),
    (KEY[:-1] + b"\0", False),
    (b"LOG SENT!", False),
    (b"Steam.exe /salat/ LOG SENT", False),
])
def test_yara(data, hit):
    assert bool(YARA.match(data=data)) is hit


@pytest.mark.parametrize("image, hit", [
    (r"C:\Users\u\AppData\Roaming\Kq3\agent_a1b2c3d4.exe", True),
    (r"C:\Users\u\AppData\Local\Temp\Staem.exe", True),
    (r"C:\Users\u\AppData\Roaming\Kq3\agent_a1b2.exe", False),
    (r"C:\Users\u\AppData\Roaming\Zabbix\agent_installer.exe", False),
    (r"C:\Program Files (x86)\Steam\Steam.exe", False),
])
def test_sigma(image, hit):
    d = SIGMA["detection"]
    drop = re.search(d["drop"]["Image|re"], image) is not None
    relocation = image.lower().endswith(d["relocation"]["Image|endswith"].lower())
    assert (drop or relocation) is hit
