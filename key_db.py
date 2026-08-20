"""Default + optional local key database (keys.local.json never echoed in full)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

# Public well-known defaults (safe to ship).
DEFAULT_KEYS: list[str] = [
    "ffffffffffff",
    "a0a1a2a3a4a5",
    "000000000000",
    "d3f7d3f7d3f7",
    "b0b1b2b3b4b5",
    "4d3a99c351dd",
    "1a982c7e459a",
    "aabbccddeeff",
    "714c5c886e97",
    "587ee5f9350f",
    "a0478cc39091",
    "533cb6c723f6",
    "8fd0a4f256e9",
]


class KeyDatabase:
    def __init__(
        self,
        *,
        defaults: Optional[list[str]] = None,
        local_path: Optional[Path] = None,
    ) -> None:
        self.defaults = [k.lower() for k in (defaults or DEFAULT_KEYS)]
        self.local_path = local_path
        self._local_keys: list[str] = []
        self._by_sector: dict[int, list[str]] = {}
        self._by_uid_prefix: dict[str, list[str]] = {}
        if local_path and Path(local_path).is_file():
            self._load_local(Path(local_path))

    def _load_local(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(data, list):
            self._local_keys = [str(x).lower() for x in data]
            return
        if not isinstance(data, dict):
            return
        for k in data.get("keys", []) or []:
            self._local_keys.append(str(k).lower())
        sectors = data.get("sectors") or {}
        if isinstance(sectors, dict):
            for sec, keys in sectors.items():
                try:
                    si = int(sec)
                except (TypeError, ValueError):
                    continue
                self._by_sector[si] = [str(x).lower() for x in keys]
        prefixes = data.get("uid_prefix") or {}
        if isinstance(prefixes, dict):
            for pref, keys in prefixes.items():
                self._by_uid_prefix[str(pref).lower()] = [str(x).lower() for x in keys]

    @property
    def local_count(self) -> int:
        n = len(self._local_keys)
        n += sum(len(v) for v in self._by_sector.values())
        n += sum(len(v) for v in self._by_uid_prefix.values())
        return n

    def summary(self) -> dict[str, Any]:
        """Safe summary — never dumps local key material."""
        return {
            "default_key_count": len(self.defaults),
            "local_extension_count": self.local_count,
            "local_file_loaded": bool(self.local_path and Path(self.local_path).is_file()),
            # Only show defaults publicly
            "default_keys": list(self.defaults),
        }

    def keys_for(
        self,
        *,
        sector: Optional[int] = None,
        uid: Optional[str] = None,
        include_defaults: bool = True,
    ) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()

        def add(seq: list[str]) -> None:
            for k in seq:
                kk = k.lower()
                if kk not in seen and len(kk) == 12:
                    seen.add(kk)
                    ordered.append(kk)

        if sector is not None and sector in self._by_sector:
            add(self._by_sector[sector])
        if uid:
            u = uid.lower().replace(" ", "")
            for pref, keys in self._by_uid_prefix.items():
                if u.startswith(pref.replace(" ", "")):
                    add(keys)
        add(self._local_keys)
        if include_defaults:
            add(self.defaults)
        return ordered


def build_key_db(keys_file: Optional[Path] = None) -> KeyDatabase:
    return KeyDatabase(local_path=keys_file)
