"""The app registry: apps.yml, in sidebar order."""
from pathlib import Path

import yaml

KEYS = ("key", "label", "icon", "prefix", "menu")


def load_apps(path: Path) -> list[dict]:
    """Read apps.yml and return its entries, each with exactly KEYS. Raises ValueError if one is malformed."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of apps")
    apps, seen = [], set()
    for i, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: entry {i} is not a mapping")
        missing = [k for k in KEYS if not isinstance(entry.get(k), str) or not entry[k]]
        if missing:
            raise ValueError(f"{path}: entry {i} is missing {', '.join(missing)}")
        if entry["key"] in seen:
            raise ValueError(f"{path}: duplicate key {entry['key']!r}")
        seen.add(entry["key"])
        apps.append({k: entry[k] for k in KEYS})
    return apps
