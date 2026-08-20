"""Magic-safe write method routing (corrected Gen1/2/3/4 taxonomy)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from card_db import CardDatabase, default_card_db
from errors import ValidationError
from pm3_client import normalize_hex, validate_block, validate_data_hex, validate_key_hex


def is_trailer_block(block: int) -> bool:
    """Classic 1K/4K: trailer is last block of each sector."""
    validate_block(block)
    if block < 128:
        return (block % 4) == 3
    # 4K upper sectors: 16 blocks each
    return ((block - 128) % 16) == 15


def is_block0(block: int) -> bool:
    return validate_block(block) == 0


def compute_bcc(uid4_hex: str) -> str:
    """XOR BCC for 4-byte UID."""
    h = normalize_hex(uid4_hex, expected_len=8, name="uid4_hex")
    b = bytes.fromhex(h)
    bcc = 0
    for x in b:
        bcc ^= x
    return f"{bcc:02x}"


def check_block0_bcc(data_hex: str) -> dict:
    """Optional BCC check for 4B UID block0 layout."""
    data = validate_data_hex(data_hex)
    uid = data[0:8]
    bcc = data[8:10]
    expected = compute_bcc(uid)
    return {
        "uid4_hex": uid,
        "bcc": bcc,
        "expected_bcc": expected,
        "bcc_ok": bcc == expected,
    }


@dataclass(frozen=True)
class MethodSpec:
    method: str
    command_template: str  # placeholders: {block} {data} {key}
    verify_method: str
    verify_template: str
    notes: str = ""


def route_methods(
    card_type: str,
    block: int,
    *,
    card_db: Optional[CardDatabase] = None,
) -> list[MethodSpec]:
    """
    Return ordered write method attempts for card_type + block.

    Critical invariants (tested):
    - Gen3 → gen3uid / gen3blk only (never csetblk --gdm)
    - Gen4 GDM → gdmsetblk first; csetblk --gdm as fallback; wrbl last (and warn)
    - Never includes gen3freeze or gdmsetcfg
    """
    db = card_db or default_card_db
    ctype = db.normalize_type(card_type)
    validate_block(block)
    trailer = is_trailer_block(block)
    blk0 = is_block0(block)

    methods: list[MethodSpec] = []

    if ctype in ("magic_gen1", "magic_gen1a", "magic_gen1b"):
        if blk0:
            methods.append(
                MethodSpec(
                    "csetuid",
                    "hf mf csetuid -u {uid}",
                    "cgetblk",
                    "hf mf cgetblk --blk {block}",
                    "UID path; prefer csetblk for full block0 data",
                )
            )
        methods.append(
            MethodSpec(
                "csetblk",
                "hf mf csetblk --blk {block} -d {data}",
                "cgetblk",
                "hf mf cgetblk --blk {block}",
            )
        )
        if ctype in ("magic_gen1", "magic_gen1a"):
            methods.append(
                MethodSpec(
                    "csetblk_gdm",
                    "hf mf csetblk --gdm --blk {block} -d {data}",
                    "cgetblk",
                    "hf mf cgetblk --blk {block}",
                    "Gen1a alternate wakeup only — not Gen3/Gen4",
                )
            )
        return methods

    if ctype == "magic_gen2":
        if blk0:
            methods.append(
                MethodSpec(
                    "wrbl_force",
                    "hf mf wrbl --blk {block} -k {key} -d {data} --force",
                    "rdbl",
                    "hf mf rdbl --blk {block} -k {key}",
                )
            )
        methods.append(
            MethodSpec(
                "wrbl",
                "hf mf wrbl --blk {block} -k {key} -d {data}",
                "rdbl",
                "hf mf rdbl --blk {block} -k {key}",
            )
        )
        return methods

    if ctype == "magic_gen3":
        if blk0:
            methods.append(
                MethodSpec(
                    "gen3uid",
                    "hf mf gen3uid -u {uid}",
                    "info",
                    "hf mf info",
                    "UID-only; NEVER gen3freeze",
                )
            )
            methods.append(
                MethodSpec(
                    "gen3blk",
                    "hf mf gen3blk -d {data}",
                    "info",
                    "hf mf info",
                )
            )
        else:
            methods.append(
                MethodSpec(
                    "gen3blk",
                    "hf mf gen3blk --blk {block} -d {data}",
                    "rdbl",
                    "hf mf rdbl --blk {block} -k {key}",
                    "Gen3 data path; NEVER gen3freeze; NEVER csetblk --gdm",
                )
            )
        # Explicit: do not append csetblk --gdm
        return methods

    if ctype == "magic_gen4_gdm":
        methods.append(
            MethodSpec(
                "gdmsetblk",
                "hf mf gdmsetblk --blk {block} -d {data}",
                "cgetblk",
                "hf mf cgetblk --blk {block}",
                "Primary Gen4 GDM write; verify with magic read",
            )
        )
        methods.append(
            MethodSpec(
                "csetblk_gdm",
                "hf mf csetblk --gdm --blk {block} -d {data}",
                "cgetblk",
                "hf mf cgetblk --blk {block}",
                "Documented GDM-context variant",
            )
        )
        if not trailer:
            # wrbl only as last resort for data blocks; trailers silent-fail often
            methods.append(
                MethodSpec(
                    "wrbl",
                    "hf mf wrbl --blk {block} -k {key} -d {data}",
                    "cgetblk",
                    "hf mf cgetblk --blk {block}",
                    "Last resort; may silent-fail on GDM",
                )
            )
        else:
            methods.append(
                MethodSpec(
                    "wrbl",
                    "hf mf wrbl --blk {block} -k {key} -d {data}",
                    "cgetblk",
                    "hf mf cgetblk --blk {block}",
                    "GDM trailer wrbl often silent-fails — verify mandatory",
                )
            )
        return methods

    # normal / unknown → standard wrbl
    if blk0 and ctype == "normal":
        # Still allow force attempt but mark note
        methods.append(
            MethodSpec(
                "wrbl_force",
                "hf mf wrbl --blk {block} -k {key} -d {data} --force",
                "rdbl",
                "hf mf rdbl --blk {block} -k {key}",
                "Genuine cards usually reject block0 writes",
            )
        )
    methods.append(
        MethodSpec(
            "wrbl",
            "hf mf wrbl --blk {block} -k {key} -d {data}",
            "rdbl",
            "hf mf rdbl --blk {block} -k {key}",
        )
    )
    return methods


def build_command(
    spec: MethodSpec,
    *,
    block: int,
    data_hex: str,
    key_hex: str = "ffffffffffff",
) -> str:
    data = validate_data_hex(data_hex)
    key = validate_key_hex(key_hex)
    validate_block(block)
    uid = data[0:8] if len(data) >= 8 else "00000000"
    cmd = spec.command_template.format(
        block=block,
        data=data,
        key=key,
        uid=uid,
    )
    # Safety: never emit freeze/config
    lower = cmd.lower()
    if "gen3freeze" in lower or "gdmsetcfg" in lower:
        raise ValidationError(f"Refusing to build forbidden command: {cmd}")
    return cmd


def build_verify_command(
    spec: MethodSpec,
    *,
    block: int,
    key_hex: str = "ffffffffffff",
) -> str:
    key = validate_key_hex(key_hex)
    validate_block(block)
    cmd = spec.verify_template.format(block=block, key=key)
    lower = cmd.lower()
    if "gen3freeze" in lower or "gdmsetcfg" in lower:
        raise ValidationError(f"Refusing forbidden verify command: {cmd}")
    return cmd


def method_names(card_type: str, block: int) -> list[str]:
    return [m.method for m in route_methods(card_type, block)]
