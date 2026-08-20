"""Parse Proxmark3 Iceman CLI text output into structured data."""

from __future__ import annotations

import re
from typing import Any, Optional

_UID_RE = re.compile(
    r"\[\+\]\s*UID:\s*([0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2})+)",
    re.IGNORECASE,
)
_ATQA_RE = re.compile(
    r"\[\+\]\s*ATQA:\s*([0-9A-Fa-f]{2}\s+[0-9A-Fa-f]{2})",
    re.IGNORECASE,
)
_SAK_RE = re.compile(
    r"\[\+\]\s*SAK:\s*([0-9A-Fa-f]{2})",
    re.IGNORECASE,
)
_MAGIC_CAP_RE = re.compile(
    r"Magic capabilities\s*(?:\.+|:)\s*(.+)",
    re.IGNORECASE,
)
_CLIENT_RE = re.compile(r"Client:\s*(Iceman[^\n]*)", re.IGNORECASE)
_CLIENT_SHORT_RE = re.compile(r"\bv4\.\d+\b", re.IGNORECASE)
_BLOCK_DATA_RE = re.compile(
    r"(?:is\s+)?([0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2}){15})\b",
)
_RDBL_DATA_RE = re.compile(
    r"\[\+\]\s*(?:data|block)\s*[:=]?\s*([0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2}){15})",
    re.IGNORECASE,
)
_WRITE_OK_RE = re.compile(r"Write\s*\(\s*ok\s*\)", re.IGNORECASE)
_WRITE_FAIL_RE = re.compile(
    r"(?:Write\s*\(\s*(?:fail|error)\s*\)|can't\s+write|write\s+failed|Auth error)",
    re.IGNORECASE,
)
_NO_CARD_RE = re.compile(
    r"(?:no\s+card|card\s+select\s+failed|can't\s+select|iso14443a\s+card\s+select\s+failed)",
    re.IGNORECASE,
)
_SHADOW_RE = re.compile(r"shadow\s+mode\s+enabled", re.IGNORECASE)
_KEY_A_RE = re.compile(
    r"Sector\s+(\d+)\s+key\s+A\s*\.+\s*([0-9A-Fa-f]{12})",
    re.IGNORECASE,
)
_KEY_B_RE = re.compile(
    r"Sector\s+(\d+)\s+key\s+B\s*\.+\s*([0-9A-Fa-f]{12})",
    re.IGNORECASE,
)


def _hex_bytes_to_str(spaced: str) -> str:
    return "".join(spaced.split()).lower()


class ResponseParser:
    """Stateless helpers for PM3 CLI stdout."""

    @staticmethod
    def parse_client_version(text: str) -> Optional[str]:
        m = _CLIENT_RE.search(text)
        if m:
            return m.group(1).strip()
        m2 = _CLIENT_SHORT_RE.search(text)
        return m2.group(0) if m2 else None

    @staticmethod
    def parse_uid_atqa_sak(text: str) -> dict[str, Optional[str]]:
        uid_m = _UID_RE.search(text)
        atqa_m = _ATQA_RE.search(text)
        sak_m = _SAK_RE.search(text)
        return {
            "uid": _hex_bytes_to_str(uid_m.group(1)) if uid_m else None,
            "atqa": _hex_bytes_to_str(atqa_m.group(1)) if atqa_m else None,
            "sak": sak_m.group(1).lower() if sak_m else None,
        }

    @staticmethod
    def parse_magic_capabilities(text: str) -> list[str]:
        return [m.group(1).strip() for m in _MAGIC_CAP_RE.finditer(text)]

    @staticmethod
    def classify_card_type(magic_caps: list[str], *, has_uid: bool) -> str:
        if not has_uid:
            return "unknown"
        joined = " | ".join(magic_caps).lower()
        # Prefer more specific Gen4 GDM when present alongside Gen2.
        if "gen 4 gdm" in joined or "gdm / uscuid" in joined or "uscuid" in joined:
            return "magic_gen4_gdm"
        if "gen 3" in joined or "apdu" in joined:
            return "magic_gen3"
        if "gen 2" in joined or "cuid" in joined or "directwrite" in joined:
            return "magic_gen2"
        if "gen 1b" in joined:
            return "magic_gen1b"
        if "gen 1a" in joined or "gen 1" in joined:
            return "magic_gen1a"
        if not magic_caps:
            return "normal"
        return "unknown"

    @staticmethod
    def parse_info(text: str) -> dict[str, Any]:
        ids = ResponseParser.parse_uid_atqa_sak(text)
        caps = ResponseParser.parse_magic_capabilities(text)
        no_card = bool(_NO_CARD_RE.search(text)) or not ids["uid"]
        card_type = (
            "unknown"
            if no_card
            else ResponseParser.classify_card_type(caps, has_uid=True)
        )
        keys: dict[str, dict[str, str]] = {}
        for m in _KEY_A_RE.finditer(text):
            sec = m.group(1)
            keys.setdefault(sec, {})["A"] = m.group(2).lower()
        for m in _KEY_B_RE.finditer(text):
            sec = m.group(1)
            keys.setdefault(sec, {})["B"] = m.group(2).lower()
        return {
            "uid": ids["uid"],
            "atqa": ids["atqa"],
            "sak": ids["sak"],
            "card_type": card_type,
            "magic_capabilities": caps,
            "no_card": no_card,
            "shadow_mode_hint": bool(_SHADOW_RE.search(text)),
            "keys_found": keys,
            "client_version": ResponseParser.parse_client_version(text),
        }

    @staticmethod
    def parse_block_data(text: str) -> Optional[str]:
        for regex in (_RDBL_DATA_RE, _BLOCK_DATA_RE):
            m = regex.search(text)
            if m:
                data = _hex_bytes_to_str(m.group(1))
                if len(data) == 32:
                    return data
        # Also accept compact 32-hex on its own line
        for line in text.splitlines():
            compact = re.sub(r"[^0-9A-Fa-f]", "", line)
            if len(compact) == 32:
                return compact.lower()
        return None

    @staticmethod
    def parse_write_result(text: str) -> dict[str, Any]:
        ok_match = bool(_WRITE_OK_RE.search(text))
        fail_match = bool(_WRITE_FAIL_RE.search(text))
        auth_error = bool(re.search(r"Auth error", text, re.IGNORECASE))
        return {
            "reported_ok": ok_match and not fail_match,
            "reported_fail": fail_match,
            "auth_error": auth_error,
            # Silent-fail heuristic: CLI says ok but caller must still verify.
            "needs_verify": ok_match or (not fail_match and not auth_error),
        }

    @staticmethod
    def looks_like_silent_fail(
        expected_hex: str,
        readback_hex: Optional[str],
        write_text: str,
    ) -> bool:
        """Classic Gen4 GDM wrbl trailer pitfall: Write ( ok ) but data swallowed."""
        wr = ResponseParser.parse_write_result(write_text)
        if not wr["reported_ok"]:
            return False
        if readback_hex is None:
            return True
        return readback_hex.lower() != expected_hex.lower()

    @staticmethod
    def key_a_masked(trailer_or_block_hex: str) -> bool:
        """True if KeyA appears as zeros (access-bits masking illusion)."""
        data = trailer_or_block_hex.replace(" ", "").lower()
        if len(data) < 12:
            return False
        return data[:12] == "000000000000"
