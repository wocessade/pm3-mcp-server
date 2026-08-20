"""Card type encyclopedia structured from official magic_cards_notes.md taxonomy."""

from __future__ import annotations

from typing import Any, Optional

from models import CardKnowledge

# Structured extractions from RRG/Iceman magic_cards_notes.md (+ plan corrections).
# Gen3 is gen3* — NEVER csetblk --gdm. Gen4 GDM uses gdmsetblk. Never auto gen3freeze/gdmsetcfg.

_CARDS: dict[str, CardKnowledge] = {
    "normal": CardKnowledge(
        card_type="normal",
        generation="none",
        detect_hints=[
            "hf mf info shows no Magic capabilities",
            "UID/ATQA/SAK present; standard Crypto1 auth required",
        ],
        write_uid=[],
        write_data=["hf mf wrbl --blk N -k KEY -d DATA"],
        write_trailer=["hf mf wrbl --blk N -k KEY -d DATA"],
        verify_read=["hf mf rdbl --blk N -k KEY"],
        traps=[
            "Cannot freely change UID / block0 on genuine cards",
            "Wrong keys → Auth error; try key_db defaults then keys.local.json",
        ],
        never_auto=[],
    ),
    "magic_gen1": CardKnowledge(
        card_type="magic_gen1",
        generation="Gen1",
        detect_hints=[
            "hf mf info: Magic capabilities… Gen 1a / Gen 1b",
            "Backdoor wakeup 40/43; no normal auth for c* commands",
        ],
        write_uid=["hf mf csetuid -u UID"],
        write_data=["hf mf csetblk --blk N -d DATA"],
        write_trailer=["hf mf csetblk --blk N -d DATA"],
        verify_read=["hf mf cgetblk --blk N"],
        traps=[
            "Optional hf mf csetblk --gdm is Gen1a alternate wakeup — NOT Gen3/Gen4 path",
            "Some flavours play block0 ATQA/SAK/BCC blindly",
        ],
        never_auto=["gen3freeze", "gdmsetcfg"],
    ),
    "magic_gen1a": CardKnowledge(
        card_type="magic_gen1a",
        generation="Gen1a",
        detect_hints=["Magic capabilities… Gen 1a"],
        write_uid=["hf mf csetuid -u UID"],
        write_data=[
            "hf mf csetblk --blk N -d DATA",
            "hf mf csetblk --gdm --blk N -d DATA  # Gen1a alternate wakeup only",
        ],
        write_trailer=["hf mf csetblk --blk N -d DATA"],
        verify_read=["hf mf cgetblk --blk N"],
        traps=[
            "--gdm here ≠ Gen3 write and ≠ Gen4 GDM primary path",
        ],
        never_auto=["gen3freeze", "gdmsetcfg"],
    ),
    "magic_gen1b": CardKnowledge(
        card_type="magic_gen1b",
        generation="Gen1b",
        detect_hints=["Magic capabilities… Gen 1b"],
        write_uid=["hf mf csetuid -u UID"],
        write_data=["hf mf csetblk --blk N -d DATA"],
        write_trailer=["hf mf csetblk --blk N -d DATA"],
        verify_read=["hf mf cgetblk --blk N"],
        traps=["Gen1b wakeup differs slightly from Gen1a; prefer csetblk/cgetblk"],
        never_auto=["gen3freeze", "gdmsetcfg"],
    ),
    "magic_gen2": CardKnowledge(
        card_type="magic_gen2",
        generation="Gen2 / CUID / DirectWrite",
        detect_hints=[
            "Magic capabilities… Gen 2 / CUID",
            "Android-compatible: regular write to block0 (often needs --force)",
        ],
        write_uid=["hf mf wrbl --blk 0 -k KEY -d DATA --force"],
        write_data=["hf mf wrbl --blk N -k KEY -d DATA"],
        write_trailer=["hf mf wrbl --blk N -k KEY -d DATA"],
        verify_read=["hf mf rdbl --blk N -k KEY"],
        traps=[
            "block0 usually needs wrbl --force",
            "Some CUID chips are actually USCUID/GDM under the hood — check for Gen4 caps",
        ],
        never_auto=["gen3freeze", "gdmsetcfg"],
    ),
    "magic_gen3": CardKnowledge(
        card_type="magic_gen3",
        generation="Gen3 / APDU",
        detect_hints=["Magic capabilities… Gen 3 / APDU"],
        write_uid=["hf mf gen3uid"],
        write_data=["hf mf gen3blk"],
        write_trailer=["hf mf gen3blk"],
        verify_read=["hf 14a raw / gen3 read paths; re-info UID"],
        traps=[
            "NEVER auto-call gen3freeze (permanent lock)",
            "Gen3 is NOT csetblk --gdm — that mapping was a plan error",
            "Writing block0 via gen3blk also changes UID; gen3uid alone does not rewrite full block0",
        ],
        never_auto=["gen3freeze", "gdmsetcfg", "csetblk --gdm"],
    ),
    "magic_gen4_gdm": CardKnowledge(
        card_type="magic_gen4_gdm",
        generation="Gen4 GDM / USCUID",
        detect_hints=[
            "Magic capabilities… Gen 4 GDM / USCUID (Magic Auth)",
            "Optional readonly: hf mf gdmcfg (config block e.g. shadow/auth bits)",
        ],
        write_uid=["hf mf gdmsetblk --blk 0 -d DATA", "hf mf csetblk --gdm --blk 0 -d DATA"],
        write_data=[
            "hf mf gdmsetblk --blk N -d DATA  # primary",
            "hf mf csetblk --gdm --blk N -d DATA  # documented GDM variant",
        ],
        write_trailer=[
            "hf mf gdmsetblk --blk N -d DATA",
            "Do NOT trust wrbl on GDM trailers — silent swallow common",
        ],
        verify_read=[
            "Prefer magic/backdoor read (gdm / cgetblk --gdm paths) over rdbl",
            "FF078069 access bits can mask KeyA as 00 — illusion",
        ],
        traps=[
            "wrbl may print Write ( ok ) while trailer data is swallowed (KeyA→00)",
            "gdmsetblk with wrong key / non-zero auth on factory zero-key sector 0 often fails",
            "Shadow mode: field power-cycle restores persistent image",
            "NEVER auto gdmsetcfg (easy to brick config)",
        ],
        never_auto=["gen3freeze", "gdmsetcfg"],
    ),
    "unknown": CardKnowledge(
        card_type="unknown",
        generation="unknown",
        detect_hints=["Run hf mf info (fallback hf 14a info); inspect Magic capabilities lines"],
        write_uid=[],
        write_data=[],
        write_trailer=[],
        verify_read=[],
        traps=["Do not guess write path; probe magic generation first"],
        never_auto=["gen3freeze", "gdmsetcfg"],
    ),
}

# Alias gen1 → gen1a knowledge for routing convenience
_CARDS["magic_gen1"] = _CARDS["magic_gen1"]


class CardDatabase:
    """Lookup magic-card knowledge snippets for LLM context / routing."""

    def __init__(self, cards: Optional[dict[str, CardKnowledge]] = None) -> None:
        self._cards = cards or _CARDS

    def get(self, card_type: str) -> CardKnowledge:
        key = card_type.lower().strip()
        if key == "magic_gen1":
            # Prefer gen1a notes when unspecified
            return self._cards.get("magic_gen1a") or self._cards["magic_gen1"]
        return self._cards.get(key, self._cards["unknown"])

    def list_types(self) -> list[str]:
        return sorted(self._cards.keys())

    def as_dict(self, card_type: str) -> dict[str, Any]:
        k = self.get(card_type)
        return {
            "card_type": k.card_type,
            "generation": k.generation,
            "detect_hints": list(k.detect_hints),
            "write_uid": list(k.write_uid),
            "write_data": list(k.write_data),
            "write_trailer": list(k.write_trailer),
            "verify_read": list(k.verify_read),
            "traps": list(k.traps),
            "never_auto": list(k.never_auto),
            "source": "structured from RRG magic_cards_notes.md + local plan corrections",
        }

    def normalize_type(self, card_type: str) -> str:
        """Map synonyms to canonical routing keys."""
        t = card_type.lower().strip()
        aliases = {
            "gen1": "magic_gen1",
            "gen1a": "magic_gen1a",
            "gen1b": "magic_gen1b",
            "gen2": "magic_gen2",
            "cuid": "magic_gen2",
            "directwrite": "magic_gen2",
            "gen3": "magic_gen3",
            "apdu": "magic_gen3",
            "gen4": "magic_gen4_gdm",
            "gdm": "magic_gen4_gdm",
            "uscuid": "magic_gen4_gdm",
            "magic_gen4": "magic_gen4_gdm",
        }
        if t in self._cards:
            return t
        return aliases.get(t, t if t in self._cards else "unknown")


default_card_db = CardDatabase()
