"""
PM3 MCP Server entrypoint.

Registers primary + advanced tools for Proxmark3 Iceman CLI (Windows-first).
Differentiator: magic-safe write routing — not a raw CLI passthrough.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from mcp.server.fastmcp import FastMCP

from config import load_config
from tools import (
    get_context,
    pm3_access_decode,
    pm3_detect_magic,
    pm3_dump,
    pm3_get_card_knowledge,
    pm3_info,
    pm3_read_block,
    pm3_read_sector,
    pm3_set_uid,
    pm3_try_keys,
    pm3_write_block,
    pm3_write_magic_safe,
)

mcp = FastMCP(
    "pm3-mcp-server",
    instructions=(
        "Proxmark3 MIFARE Classic helper. Prefer: pm3_info → pm3_write_magic_safe / pm3_dump. "
        "Magic-safe write auto-routes Gen1(csetblk)/Gen2(wrbl)/Gen3(gen3*)/Gen4 GDM(gdmsetblk). "
        "Never request gen3freeze or gdmsetcfg. Bundle tag V9.0.6.7 ≠ client version."
    ),
)


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


@mcp.tool(
    name="pm3_info",
    description=(
        "PRIMARY. Probe card via hf mf info (fallback hf 14a info). "
        "Returns uid, atqa, sak, card_type, magic capabilities, real client_version (e.g. Iceman v4.20142). "
        "Call this first before write/dump."
    ),
)
def tool_pm3_info(include_magic_probe: bool = True) -> str:
    return _json(pm3_info(get_context(), include_magic_probe=include_magic_probe))


@mcp.tool(
    name="pm3_dump",
    description=(
        "PRIMARY. Dump sectors (default Classic 1K: max_sector=15) with key_db defaults. "
        "Optional use_fchk with dictionaries/mfc_default_keys.dic. Response includes _raw."
    ),
)
def tool_pm3_dump(max_sector: int = 15, use_fchk: bool = False) -> str:
    return _json(pm3_dump(get_context(), max_sector=max_sector, use_fchk=use_fchk))


@mcp.tool(
    name="pm3_write_magic_safe",
    description=(
        "PRIMARY / CORE. Magic-safe write: detect card generation → route write method → "
        "verify with magic read → fallback on silent fail (classic Gen4 GDM wrbl trailer pitfall). "
        "Provide block+data_hex (32 hex) or blocks=[{block,data_hex},…] (≤16). "
        "Never uses gen3freeze or gdmsetcfg."
    ),
)
def tool_pm3_write_magic_safe(
    block: Optional[int] = None,
    data_hex: Optional[str] = None,
    blocks: Optional[list[dict[str, Any]]] = None,
    verify: bool = True,
    card_type: Optional[str] = None,
    key_hex: Optional[str] = None,
) -> str:
    return _json(
        pm3_write_magic_safe(
            get_context(),
            block=block,
            data_hex=data_hex,
            blocks=blocks,
            verify=verify,
            card_type=card_type,
            key_hex=key_hex,
        )
    )


@mcp.tool(
    name="pm3_access_decode",
    description=(
        "PRIMARY. Local (no device) decode of sector trailer access bits. "
        "Pass trailer_hex (32 hex) or access_bytes_hex (8 hex, e.g. FF078069)."
    ),
)
def tool_pm3_access_decode(
    trailer_hex: Optional[str] = None,
    access_bytes_hex: Optional[str] = None,
) -> str:
    return _json(
        pm3_access_decode(
            get_context(),
            trailer_hex=trailer_hex,
            access_bytes_hex=access_bytes_hex,
        )
    )


@mcp.tool(
    name="pm3_get_card_knowledge",
    description=(
        "PRIMARY. Return structured magic-card knowledge (from magic_cards_notes taxonomy) "
        "and key_db summary counts. Does not echo keys.local.json secrets."
    ),
)
def tool_pm3_get_card_knowledge(card_type: Optional[str] = None) -> str:
    return _json(pm3_get_card_knowledge(get_context(), card_type=card_type))


@mcp.tool(
    name="pm3_detect_magic",
    description="ADVANCED — use only if pm3_info insufficient. Standalone magic capability probe.",
)
def tool_pm3_detect_magic() -> str:
    return _json(pm3_detect_magic(get_context()))


@mcp.tool(
    name="pm3_try_keys",
    description="ADVANCED — try key_db keys against a sector. Prefer pm3_dump/pm3_info first.",
)
def tool_pm3_try_keys(
    sector: int,
    key_type: str = "A",
    uid: Optional[str] = None,
) -> str:
    return _json(pm3_try_keys(get_context(), sector=sector, key_type=key_type, uid=uid))


@mcp.tool(
    name="pm3_read_block",
    description="ADVANCED — read one block (rdbl or magic cgetblk). Prefer pm3_dump for full card.",
)
def tool_pm3_read_block(
    block: int,
    key_type: str = "A",
    key_hex: Optional[str] = None,
    magic: bool = False,
) -> str:
    return _json(
        pm3_read_block(
            get_context(),
            block=block,
            key_type=key_type,
            key_hex=key_hex,
            magic=magic,
        )
    )


@mcp.tool(
    name="pm3_read_sector",
    description="ADVANCED — read one sector via rdsc.",
)
def tool_pm3_read_sector(
    sector: int,
    key_type: str = "A",
    key_hex: Optional[str] = None,
) -> str:
    return _json(
        pm3_read_sector(
            get_context(),
            sector=sector,
            key_type=key_type,
            key_hex=key_hex,
        )
    )


@mcp.tool(
    name="pm3_write_block",
    description=(
        "ADVANCED — single-block write with method fallback. "
        "Prefer pm3_write_magic_safe for normal agent workflows."
    ),
)
def tool_pm3_write_block(
    block: int,
    data_hex: str,
    method: Optional[str] = None,
    card_type: Optional[str] = None,
    key_hex: Optional[str] = None,
    verify: bool = True,
) -> str:
    return _json(
        pm3_write_block(
            get_context(),
            block=block,
            data_hex=data_hex,
            method=method,
            card_type=card_type,
            key_hex=key_hex,
            verify=verify,
        )
    )


@mcp.tool(
    name="pm3_set_uid",
    description=(
        "ADVANCED — set UID only (csetuid / gen3uid by generation). "
        "Gen2/Gen4 should use pm3_write_magic_safe with full block0 instead."
    ),
)
def tool_pm3_set_uid(uid_hex: str, card_type: Optional[str] = None) -> str:
    return _json(pm3_set_uid(get_context(), uid_hex=uid_hex, card_type=card_type))


def main() -> None:
    cfg = load_config()
    if not cfg.config_ok:
        # Still start — tools return ConfigError so the LLM can instruct the user
        print(
            f"[pm3-mcp-server] WARNING: config incomplete: {cfg.validation_message()}",
            flush=True,
        )
    else:
        print(
            f"[pm3-mcp-server] Ready. port={cfg.port} exe={cfg.exe_path} "
            f"bundle_tag={cfg.bundle_tag} (≠ client version)",
            flush=True,
        )
    mcp.run()


if __name__ == "__main__":
    main()
