"""MAC vendor names from the IEEE MA-L list (ipam/data/oui.csv, trimmed to two columns).
Refresh: download https://standards-oui.ieee.org/oui/oui.csv and keep Assignment + Organization Name."""
import csv
from functools import lru_cache
from pathlib import Path

FILE = Path(__file__).resolve().parent / "data" / "oui.csv"


@lru_cache(maxsize=1)
def _table() -> dict[str, str]:
    try:
        with FILE.open(newline="", encoding="utf-8") as f:
            return {r["Assignment"]: r["Organization Name"] for r in csv.DictReader(f)}
    except OSError:
        return {}


def vendor(mac: str | None) -> str | None:
    if not mac:
        return None
    hexes = "".join(c for c in mac.upper() if c in "0123456789ABCDEF")
    if len(hexes) < 6:
        return None
    if int(hexes[1], 16) & 0x2:
        return "(randomised MAC)"  # locally administered: phones' private Wi-Fi addresses
    return _table().get(hexes[:6])
