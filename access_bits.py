"""Pure-function MIFARE Classic sector trailer access-bits decoder."""

from __future__ import annotations

from typing import Any, Optional

from errors import ValidationError
from pm3_client import normalize_hex

# C1 C2 C3 bit triples → condition table (NXP MF1S50yyX datasheet style).
# Index = C1<<2 | C2<<1 | C3 for data blocks; trailer has separate mapping.

_DATA_BLOCK_TABLE: dict[int, dict[str, Any]] = {
    # (C1,C2,C3) as int 0..7
    0b000: {"read": ["A", "B"], "write": ["A", "B"], "increment": ["A", "B"], "decrement": ["A", "B"]},
    0b010: {"read": ["A", "B"], "write": [], "increment": [], "decrement": []},
    0b100: {"read": ["A", "B"], "write": ["B"], "increment": [], "decrement": []},
    0b110: {"read": ["A", "B"], "write": ["B"], "increment": ["B"], "decrement": ["A", "B"]},
    0b001: {"read": ["A", "B"], "write": [], "increment": [], "decrement": ["A", "B"]},
    0b011: {"read": ["B"], "write": ["B"], "increment": [], "decrement": []},
    0b101: {"read": ["B"], "write": [], "increment": [], "decrement": []},
    0b111: {"read": [], "write": [], "increment": [], "decrement": []},
}

_TRAILER_TABLE: dict[int, dict[str, Any]] = {
    # KeyA read never via transport for transport config; we report transport semantics.
    0b000: {
        "key_a_read": [],
        "key_a_write": ["A"],
        "access_read": ["A"],
        "access_write": [],
        "key_b_read": ["A"],
        "key_b_write": ["A"],
    },
    0b010: {
        "key_a_read": [],
        "key_a_write": [],
        "access_read": ["A"],
        "access_write": [],
        "key_b_read": ["A"],
        "key_b_write": [],
    },
    0b100: {
        "key_a_read": [],
        "key_a_write": ["B"],
        "access_read": ["A", "B"],
        "access_write": [],
        "key_b_read": [],
        "key_b_write": ["B"],
    },
    0b110: {
        "key_a_read": [],
        "key_a_write": [],
        "access_read": ["A", "B"],
        "access_write": [],
        "key_b_read": [],
        "key_b_write": [],
    },
    0b001: {
        "key_a_read": [],
        "key_a_write": ["A"],
        "access_read": ["A"],
        "access_write": ["A"],
        "key_b_read": ["A"],
        "key_b_write": ["A"],
    },
    0b011: {
        "key_a_read": [],
        "key_a_write": ["B"],
        "access_read": ["A", "B"],
        "access_write": ["B"],
        "key_b_read": [],
        "key_b_write": ["B"],
    },
    0b101: {
        "key_a_read": [],
        "key_a_write": [],
        "access_read": ["A", "B"],
        "access_write": ["B"],
        "key_b_read": [],
        "key_b_write": [],
    },
    0b111: {
        "key_a_read": [],
        "key_a_write": [],
        "access_read": ["A", "B"],
        "access_write": [],
        "key_b_read": [],
        "key_b_write": [],
    },
}


def extract_access_bytes(trailer_hex: Optional[str] = None, access_bytes_hex: Optional[str] = None) -> str:
    if access_bytes_hex:
        ab = normalize_hex(access_bytes_hex, expected_len=8, name="access_bytes_hex")
        return ab
    if trailer_hex:
        th = normalize_hex(trailer_hex, expected_len=32, name="trailer_hex")
        # trailer: KeyA(6) + Access(4) + KeyB(6)
        return th[12:20]
    raise ValidationError("Provide trailer_hex (32 hex) or access_bytes_hex (8 hex)")


def _bits(byte_val: int, index: int) -> int:
    return (byte_val >> index) & 1


def decode_c_bits(access_bytes_hex: str) -> dict[str, Any]:
    """Decode 4 access bytes (incl. user byte) into C bits per block."""
    ab = normalize_hex(access_bytes_hex, expected_len=8, name="access_bytes_hex")
    b6 = int(ab[0:2], 16)
    b7 = int(ab[2:4], 16)
    b8 = int(ab[4:6], 16)
    user = int(ab[6:8], 16)

    # Classic layout:
    # byte6: !C2_3 !C2_2 !C2_1 !C2_0 !C1_3 !C1_2 !C1_1 !C1_0
    # byte7:  C1_3  C1_2  C1_1  C1_0 !C3_3 !C3_2 !C3_1 !C3_0
    # byte8:  C3_3  C3_2  C3_1  C3_0  C2_3  C2_2  C2_1  C2_0
    blocks = {}
    for n in range(4):
        c1 = _bits(b7, 4 + n)
        c2 = _bits(b8, n)
        c3 = _bits(b8, 4 + n)
        # inverted bits for sanity
        inv_c1 = _bits(b6, n)
        inv_c2 = _bits(b6, 4 + n)
        inv_c3 = _bits(b7, n)
        valid = (c1 ^ inv_c1) == 1 and (c2 ^ inv_c2) == 1 and (c3 ^ inv_c3) == 1
        triple = (c1 << 2) | (c2 << 1) | c3
        blocks[n] = {
            "C1": c1,
            "C2": c2,
            "C3": c3,
            "triple": f"C1={c1} C2={c2} C3={c3}",
            "condition": triple,
            "bits_valid": valid,
        }
    return {"access_bytes_hex": ab, "user_byte": f"{user:02x}", "blocks": blocks}


def decode_access(
    *,
    trailer_hex: Optional[str] = None,
    access_bytes_hex: Optional[str] = None,
) -> dict[str, Any]:
    ab = extract_access_bytes(trailer_hex, access_bytes_hex)
    decoded = decode_c_bits(ab)
    block_perms: list[dict[str, Any]] = []
    for n in range(4):
        cond = decoded["blocks"][n]["condition"]
        if n < 3:
            table = _DATA_BLOCK_TABLE[cond]
            role = "data"
            perms = {
                "read": table["read"],
                "write": table["write"],
                "increment": table["increment"],
                "decrement_transfer_restore": table["decrement"],
            }
        else:
            table = _TRAILER_TABLE[cond]
            role = "trailer"
            perms = dict(table)
        block_perms.append(
            {
                "block_offset": n,
                "role": role,
                "c_bits": decoded["blocks"][n]["triple"],
                "bits_valid": decoded["blocks"][n]["bits_valid"],
                "permissions": perms,
            }
        )

    # Well-known factory transport config FF078069
    note = None
    if ab.lower() == "ff078069":
        note = (
            "Factory transport config FF078069: data blocks r/w with KeyA|B; "
            "trailer KeyA not readable via normal rdbl (shows as 00) — masking illusion, "
            "not necessarily wiped KeyA."
        )

    trailer_parts = None
    if trailer_hex:
        th = normalize_hex(trailer_hex, expected_len=32, name="trailer_hex")
        trailer_parts = {
            "key_a_hex": th[0:12],
            "access_bytes_hex": th[12:20],
            "key_b_hex": th[20:32],
            "key_a_appears_zero": th[0:12] == "000000000000",
        }

    return {
        "access_bytes_hex": ab,
        "user_byte": decoded["user_byte"],
        "blocks": block_perms,
        "trailer_parts": trailer_parts,
        "note": note,
    }


# Alias expected by plan naming
class AccessBits:
    decode = staticmethod(decode_access)
    extract_access_bytes = staticmethod(extract_access_bytes)
