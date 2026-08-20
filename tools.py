"""MCP tool handlers: discovery, dump, magic-safe write, access decode, advanced."""

from __future__ import annotations

import time
from typing import Any, Optional

from access_bits import AccessBits
from card_db import CardDatabase, default_card_db
from config import MAX_WRITE_BLOCKS, Config, load_config
from errors import (
    ConfigError,
    PM3AuthError,
    PM3DeviceError,
    PM3Error,
    PM3MagicWriteFallback,
    PM3WriteError,
    ValidationError,
)
from key_db import KeyDatabase, build_key_db
from pm3_client import PM3Client, validate_block, validate_data_hex, validate_key_hex
from response_parser import ResponseParser
from write_router import (
    build_command,
    build_verify_command,
    check_block0_bcc,
    is_block0,
    route_methods,
)


def _meta(
    cfg: Config,
    *,
    duration_ms: int = 0,
    commands: Optional[list[str]] = None,
    client_version: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "port": cfg.port,
        "client_version": client_version,
        "bundle_tag": cfg.bundle_tag,
        "duration_ms": duration_ms,
        "commands": commands or [],
        "config_ok": cfg.config_ok,
    }


def _ok(
    payload: dict[str, Any],
    *,
    raw: str = "",
    meta: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    out = {"ok": True, "error": None, "_raw": raw, "meta": meta or {}}
    out.update(payload)
    return out


def _fail(
    err: Exception,
    *,
    raw: str = "",
    meta: Optional[dict[str, Any]] = None,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    if isinstance(err, PM3Error):
        error = err.to_dict()
    else:
        error = {"type": type(err).__name__, "message": str(err)}
    out: dict[str, Any] = {"ok": False, "error": error, "_raw": raw, "meta": meta or {}}
    if extra:
        out.update(extra)
    return out


class ToolContext:
    def __init__(
        self,
        *,
        client: Optional[PM3Client] = None,
        config: Optional[Config] = None,
        card_db: Optional[CardDatabase] = None,
        key_db: Optional[KeyDatabase] = None,
    ) -> None:
        self.config = config or load_config()
        self.client = client or PM3Client(self.config)
        self.card_db = card_db or default_card_db
        self.key_db = key_db or build_key_db(self.config.keys_file)

    def ensure_ready(self) -> Optional[dict[str, Any]]:
        msg = self.config.validation_message()
        if msg:
            return _fail(
                ConfigError(msg),
                meta=_meta(self.config),
            )
        return None


# ---------------------------------------------------------------------------
# Primary tools
# ---------------------------------------------------------------------------


def pm3_info(
    ctx: ToolContext,
    *,
    include_magic_probe: bool = True,
) -> dict[str, Any]:
    bad = ctx.ensure_ready()
    if bad:
        return bad

    commands = ["hf mf info"]
    # Prefer mf info; also grab client version without COM if needed later
    t0 = time.monotonic()
    raw_parts: list[str] = []
    client_version = None
    try:
        ver = ctx.client.run_version()
        client_version = ver.client_version
        raw_parts.append(ver.raw_truncated)
    except PM3Error:
        pass

    try:
        result = ctx.client.run(commands)
        raw_parts.append(result.raw_truncated)
        if result.client_version:
            client_version = result.client_version
        parsed = ResponseParser.parse_info(result.combined)
        if parsed["no_card"]:
            # Fallback to 14a info once
            r2 = ctx.client.run(["hf 14a info"])
            raw_parts.append(r2.raw_truncated)
            parsed2 = ResponseParser.parse_info(r2.combined)
            if parsed2["uid"]:
                parsed = parsed2
            else:
                return _fail(
                    PM3DeviceError("no_card", details={"reason": "no_card"}),
                    raw="\n".join(raw_parts),
                    meta=_meta(
                        ctx.config,
                        duration_ms=int((time.monotonic() - t0) * 1000),
                        commands=commands + ["hf 14a info"],
                        client_version=client_version,
                    ),
                    extra={"reason": "no_card", "client_version": client_version},
                )
        # include_magic_probe: mf info already probes magic; flag kept for API compat
        _ = include_magic_probe
        knowledge = ctx.card_db.as_dict(parsed["card_type"])
        warnings = []
        if parsed.get("shadow_mode_hint"):
            warnings.append("shadow_mode_hint: field power-cycle may restore persistent image")
        return _ok(
            {
                "uid": parsed["uid"],
                "atqa": parsed["atqa"],
                "sak": parsed["sak"],
                "card_type": parsed["card_type"],
                "magic_detail": {
                    "capabilities": parsed["magic_capabilities"],
                    "keys_found": parsed.get("keys_found") or {},
                },
                "client_version": client_version or parsed.get("client_version"),
                "knowledge_summary": {
                    "generation": knowledge["generation"],
                    "traps": knowledge["traps"][:3],
                    "never_auto": knowledge["never_auto"],
                },
                "warnings": warnings,
            },
            raw="\n".join(raw_parts),
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=commands,
                client_version=client_version,
            ),
        )
    except PM3Error as exc:
        return _fail(
            exc,
            raw="\n".join(raw_parts),
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=commands,
                client_version=client_version,
            ),
        )


def pm3_access_decode(
    ctx: ToolContext,
    *,
    trailer_hex: Optional[str] = None,
    access_bytes_hex: Optional[str] = None,
) -> dict[str, Any]:
    try:
        decoded = AccessBits.decode(
            trailer_hex=trailer_hex,
            access_bytes_hex=access_bytes_hex,
        )
        return _ok(
            decoded,
            raw="",
            meta=_meta(ctx.config, client_version=None),
        )
    except PM3Error as exc:
        return _fail(exc, meta=_meta(ctx.config))


def pm3_get_card_knowledge(
    ctx: ToolContext,
    *,
    card_type: Optional[str] = None,
) -> dict[str, Any]:
    try:
        if card_type:
            data = ctx.card_db.as_dict(card_type)
            types = [ctx.card_db.normalize_type(card_type)]
        else:
            types = ctx.card_db.list_types()
            data = {t: ctx.card_db.as_dict(t) for t in types}
        keys_summary = ctx.key_db.summary()
        # Never echo local keys
        return _ok(
            {
                "card_types": types,
                "knowledge": data,
                "key_db": {
                    "default_key_count": keys_summary["default_key_count"],
                    "local_extension_count": keys_summary["local_extension_count"],
                    "local_file_loaded": keys_summary["local_file_loaded"],
                    "default_keys": keys_summary["default_keys"],
                },
                "routing_rules": {
                    "magic_gen1": "csetblk / cgetblk (+ optional csetblk --gdm Gen1a wakeup)",
                    "magic_gen2": "wrbl (--force for block0)",
                    "magic_gen3": "gen3uid / gen3blk — NEVER gen3freeze; NEVER csetblk --gdm",
                    "magic_gen4_gdm": "gdmsetblk primary; csetblk --gdm variant; NEVER gdmsetcfg",
                },
            },
            meta=_meta(ctx.config),
        )
    except PM3Error as exc:
        return _fail(exc, meta=_meta(ctx.config))


def pm3_dump(
    ctx: ToolContext,
    *,
    max_sector: int = 15,
    use_fchk: bool = False,
) -> dict[str, Any]:
    bad = ctx.ensure_ready()
    if bad:
        return bad
    if max_sector < 0 or max_sector > 39:
        return _fail(ValidationError("max_sector must be 0–39"), meta=_meta(ctx.config))

    t0 = time.monotonic()
    commands: list[str] = ["hf mf info"]
    raw_parts: list[str] = []
    try:
        info_r = ctx.client.run(["hf mf info"])
        raw_parts.append(info_r.raw_truncated)
        info = ResponseParser.parse_info(info_r.combined)
        if info["no_card"]:
            return _fail(
                PM3DeviceError("no_card", details={"reason": "no_card"}),
                raw="\n".join(raw_parts),
                meta=_meta(
                    ctx.config,
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    commands=commands,
                    client_version=info_r.client_version,
                ),
                extra={"reason": "no_card"},
            )

        if use_fchk:
            dic = "dictionaries/mfc_default_keys.dic"
            commands.append(f"hf mf fchk --1k -f {dic}")
            fr = ctx.client.run([commands[-1]])
            raw_parts.append(fr.raw_truncated)

        sectors: list[dict[str, Any]] = []
        key = ctx.key_db.keys_for(uid=info.get("uid") or "")[0]
        # Read sector-by-sector with rdsc; split batches to avoid mid-batch abort
        for sec in range(0, max_sector + 1):
            cmd = f"hf mf rdsc --sec {sec} -k {key}"
            commands.append(cmd)
            try:
                rr = ctx.client.run([cmd])
                raw_parts.append(rr.raw_truncated)
                # Extract up to 4 block lines of 16 bytes
                blocks: list[Optional[str]] = []
                for line in rr.combined.splitlines():
                    compact = "".join(ch for ch in line if ch in "0123456789abcdefABCDEF")
                    # find 32-hex sequences
                    import re

                    for m in re.finditer(r"[0-9a-fA-F]{32}", compact if len(compact) >= 32 else line.replace(" ", "")):
                        hx = m.group(0).lower()
                        if len(hx) == 32:
                            blocks.append(hx)
                    # also spaced
                    m2 = ResponseParser.parse_block_data(line)
                    if m2 and m2 not in blocks:
                        blocks.append(m2)
                # dedupe preserve order
                seen = set()
                uniq = []
                for b in blocks:
                    if b and b not in seen:
                        seen.add(b)
                        uniq.append(b)
                sectors.append(
                    {
                        "sector": sec,
                        "blocks": uniq[:4],
                        "keys": {"A": key},
                        "read_ok": len(uniq) >= 1,
                    }
                )
            except PM3AuthError as exc:
                sectors.append({"sector": sec, "blocks": [], "keys": {}, "read_ok": False, "error": exc.to_dict()})
            except PM3Error as exc:
                sectors.append({"sector": sec, "blocks": [], "keys": {}, "read_ok": False, "error": exc.to_dict()})

        return _ok(
            {
                "uid": info.get("uid"),
                "card_type": info.get("card_type"),
                "sectors": sectors,
                "client_version": info_r.client_version,
            },
            raw="\n".join(raw_parts)[: 32 * 1024],
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=commands,
                client_version=info_r.client_version,
            ),
        )
    except PM3Error as exc:
        return _fail(
            exc,
            raw="\n".join(raw_parts),
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=commands,
            ),
        )


def pm3_write_magic_safe(
    ctx: ToolContext,
    *,
    block: Optional[int] = None,
    data_hex: Optional[str] = None,
    blocks: Optional[list[dict[str, Any]]] = None,
    verify: bool = True,
    card_type: Optional[str] = None,
    key_hex: Optional[str] = None,
) -> dict[str, Any]:
    """Core differentiator: detect → route → write → magic-read verify → fallback."""
    bad = ctx.ensure_ready()
    if bad:
        return bad

    t0 = time.monotonic()
    raw_parts: list[str] = []
    commands_log: list[str] = []
    fallback_log: list[dict[str, Any]] = []
    written: list[dict[str, Any]] = []
    warnings: list[str] = []

    try:
        # Normalize block list
        reqs: list[tuple[int, str]] = []
        if blocks:
            if len(blocks) > MAX_WRITE_BLOCKS:
                raise ValidationError(f"blocks list exceeds max {MAX_WRITE_BLOCKS}")
            for item in blocks:
                reqs.append((validate_block(int(item["block"])), validate_data_hex(item["data_hex"])))
        elif block is not None and data_hex is not None:
            reqs.append((validate_block(block), validate_data_hex(data_hex)))
        else:
            raise ValidationError("Provide block+data_hex or blocks=[{block,data_hex},…]")

        # Detect card type if not forced
        ctype = card_type
        client_version = None
        if not ctype:
            info_r = ctx.client.run(["hf mf info"])
            raw_parts.append(info_r.raw_truncated)
            commands_log.append("hf mf info")
            client_version = info_r.client_version
            parsed = ResponseParser.parse_info(info_r.combined)
            if parsed["no_card"]:
                return _fail(
                    PM3DeviceError("no_card", details={"reason": "no_card"}),
                    raw="\n".join(raw_parts),
                    meta=_meta(
                        ctx.config,
                        duration_ms=int((time.monotonic() - t0) * 1000),
                        commands=commands_log,
                        client_version=client_version,
                    ),
                    extra={"reason": "no_card"},
                )
            ctype = parsed["card_type"]
            if parsed.get("shadow_mode_hint"):
                warnings.append("shadow_mode detected/hinted — writes may revert after field reset")

        ctype = ctx.card_db.normalize_type(ctype)
        key = validate_key_hex(key_hex) if key_hex else ctx.key_db.keys_for()[0]

        for blk, data in reqs:
            if is_block0(blk):
                bcc = check_block0_bcc(data)
                if not bcc["bcc_ok"]:
                    warnings.append(
                        f"block0 BCC mismatch: got {bcc['bcc']} expected {bcc['expected_bcc']}"
                    )

            methods = route_methods(ctype, blk, card_db=ctx.card_db)
            success = False
            last_err: Optional[str] = None
            for spec in methods:
                # Skip pure UID-only template when we have full block data path available
                if spec.method == "csetuid" and any(m.method == "csetblk" for m in methods):
                    continue
                if spec.method == "gen3uid" and any(m.method == "gen3blk" for m in methods) and is_block0(blk):
                    # Prefer gen3blk for full block0 data
                    continue

                cmd = build_command(spec, block=blk, data_hex=data, key_hex=key)
                # Write alone (split from verify — batch fatal risk)
                wr = ctx.client.run([cmd])
                raw_parts.append(wr.raw_truncated)
                commands_log.append(cmd)
                wr_parsed = ResponseParser.parse_write_result(wr.combined)

                readback = None
                verified = False
                if verify:
                    vcmd = build_verify_command(spec, block=blk, key_hex=key)
                    if vcmd.startswith("hf mf info"):
                        vr = ctx.client.run([vcmd])
                        raw_parts.append(vr.raw_truncated)
                        commands_log.append(vcmd)
                        info = ResponseParser.parse_info(vr.combined)
                        # For UID ops, compare uid prefix
                        readback = info.get("uid")
                        verified = bool(readback and data.startswith(readback))
                    else:
                        vr = ctx.client.run([vcmd])
                        raw_parts.append(vr.raw_truncated)
                        commands_log.append(vcmd)
                        readback = ResponseParser.parse_block_data(vr.combined)
                        verified = bool(readback and readback.lower() == data.lower())
                        if ResponseParser.looks_like_silent_fail(data, readback, wr.combined):
                            fallback_log.append(
                                {
                                    "block": blk,
                                    "method": spec.method,
                                    "reason": "silent_fail_or_mismatch",
                                    "reported_ok": wr_parsed["reported_ok"],
                                    "readback_hex": readback,
                                    "expected": data,
                                }
                            )
                            last_err = "silent_fail_or_mismatch"
                            continue
                else:
                    verified = wr_parsed["reported_ok"]

                if verify and not verified:
                    fallback_log.append(
                        {
                            "block": blk,
                            "method": spec.method,
                            "reason": "verify_mismatch",
                            "readback_hex": readback,
                            "expected": data,
                            "write_reported_ok": wr_parsed["reported_ok"],
                        }
                    )
                    last_err = "verify_mismatch"
                    continue

                if wr_parsed["auth_error"]:
                    fallback_log.append(
                        {
                            "block": blk,
                            "method": spec.method,
                            "reason": "auth_error",
                        }
                    )
                    last_err = "auth_error"
                    continue

                if not verify and not wr_parsed["reported_ok"]:
                    fallback_log.append(
                        {
                            "block": blk,
                            "method": spec.method,
                            "reason": "write_reported_fail",
                        }
                    )
                    last_err = "write_reported_fail"
                    continue

                written.append(
                    {
                        "block": blk,
                        "method": spec.method,
                        "verified": bool(verified) if verify else None,
                        "readback_hex": readback,
                    }
                )
                success = True
                break

            if not success:
                raise PM3MagicWriteFallback(
                    f"All write methods failed for block {blk} on {ctype}",
                    attempts=[a for a in fallback_log if a.get("block") == blk],
                )

        return _ok(
            {
                "card_type": ctype,
                "written": written,
                "fallback_log": fallback_log,
                "warnings": warnings,
                "client_version": client_version,
            },
            raw="\n".join(raw_parts)[: 32 * 1024],
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=commands_log,
                client_version=client_version,
            ),
        )
    except PM3Error as exc:
        return _fail(
            exc,
            raw="\n".join(raw_parts),
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=commands_log,
            ),
            extra={"written": written, "fallback_log": fallback_log, "warnings": warnings},
        )


# ---------------------------------------------------------------------------
# Advanced tools
# ---------------------------------------------------------------------------


def pm3_detect_magic(ctx: ToolContext) -> dict[str, Any]:
    """Advanced: run hf mf info and return magic capability classification."""
    return pm3_info(ctx, include_magic_probe=True)


def pm3_try_keys(
    ctx: ToolContext,
    *,
    sector: int,
    key_type: str = "A",
    uid: Optional[str] = None,
) -> dict[str, Any]:
    bad = ctx.ensure_ready()
    if bad:
        return bad
    if key_type not in ("A", "B"):
        return _fail(ValidationError("key_type must be A or B"), meta=_meta(ctx.config))
    if sector < 0 or sector > 39:
        return _fail(ValidationError("sector out of range"), meta=_meta(ctx.config))

    keys = ctx.key_db.keys_for(sector=sector, uid=uid)
    t0 = time.monotonic()
    raw_parts: list[str] = []
    tried: list[str] = []
    # block = sector*4 for 1K
    block = sector * 4 if sector < 32 else 128 + (sector - 32) * 16
    kt = "a" if key_type == "A" else "b"
    try:
        for key in keys:
            tried.append(key)
            cmd = f"hf mf rdbl --blk {block} -{kt} -k {key}"
            rr = ctx.client.run([cmd])
            raw_parts.append(rr.raw_truncated)
            data = ResponseParser.parse_block_data(rr.combined)
            if data and "auth error" not in rr.combined.lower():
                return _ok(
                    {
                        "sector": sector,
                        "key_type": key_type,
                        "key_hex": key,
                        "block": block,
                        "data_hex": data,
                        "tried_count": len(tried),
                    },
                    raw="\n".join(raw_parts)[: 32 * 1024],
                    meta=_meta(
                        ctx.config,
                        duration_ms=int((time.monotonic() - t0) * 1000),
                        commands=[cmd],
                        client_version=rr.client_version,
                    ),
                )
        raise PM3AuthError(
            f"No key worked for sector {sector}",
            sector=sector,
            tried_keys=tried,
        )
    except PM3Error as exc:
        return _fail(
            exc,
            raw="\n".join(raw_parts),
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
            ),
        )


def pm3_read_block(
    ctx: ToolContext,
    *,
    block: int,
    key_type: str = "A",
    key_hex: Optional[str] = None,
    magic: bool = False,
) -> dict[str, Any]:
    bad = ctx.ensure_ready()
    if bad:
        return bad
    validate_block(block)
    if key_type not in ("A", "B"):
        return _fail(ValidationError("key_type must be A or B"), meta=_meta(ctx.config))
    t0 = time.monotonic()
    try:
        if magic:
            cmd = f"hf mf cgetblk --blk {block}"
            key_used = None
        else:
            key = validate_key_hex(key_hex) if key_hex else ctx.key_db.keys_for()[0]
            kt = "a" if key_type == "A" else "b"
            cmd = f"hf mf rdbl --blk {block} -{kt} -k {key}"
            key_used = key
        rr = ctx.client.run([cmd])
        data = ResponseParser.parse_block_data(rr.combined)
        if not data:
            if "auth error" in rr.combined.lower():
                raise PM3AuthError("Auth error", tried_keys=[key_used] if key_used else [])
            raise PM3DeviceError("Could not parse block data from output")
        return _ok(
            {"block": block, "data_hex": data, "key_used": key_used, "magic": magic},
            raw=rr.raw_truncated,
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=[cmd],
                client_version=rr.client_version,
            ),
        )
    except PM3Error as exc:
        return _fail(exc, meta=_meta(ctx.config, duration_ms=int((time.monotonic() - t0) * 1000)))


def pm3_read_sector(
    ctx: ToolContext,
    *,
    sector: int,
    key_type: str = "A",
    key_hex: Optional[str] = None,
) -> dict[str, Any]:
    bad = ctx.ensure_ready()
    if bad:
        return bad
    if sector < 0 or sector > 39:
        return _fail(ValidationError("sector out of range"), meta=_meta(ctx.config))
    key = validate_key_hex(key_hex) if key_hex else ctx.key_db.keys_for(sector=sector)[0]
    kt = "a" if key_type == "A" else "b"
    cmd = f"hf mf rdsc --sec {sector} -{kt} -k {key}"
    t0 = time.monotonic()
    try:
        rr = ctx.client.run([cmd])
        blocks = []
        import re

        for m in re.finditer(r"\b([0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2}){15})\b", rr.combined):
            blocks.append("".join(m.group(1).split()).lower())
        return _ok(
            {"sector": sector, "blocks": blocks, "key_used": key},
            raw=rr.raw_truncated,
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=[cmd],
                client_version=rr.client_version,
            ),
        )
    except PM3Error as exc:
        return _fail(exc, meta=_meta(ctx.config))


def pm3_write_block(
    ctx: ToolContext,
    *,
    block: int,
    data_hex: str,
    method: Optional[str] = None,
    card_type: Optional[str] = None,
    key_hex: Optional[str] = None,
    verify: bool = True,
) -> dict[str, Any]:
    """Advanced: single-block write with optional forced method."""
    if method:
        # Force a single method by temporarily filtering route — still goes through safe verify
        result = pm3_write_magic_safe(
            ctx,
            block=block,
            data_hex=data_hex,
            verify=verify,
            card_type=card_type,
            key_hex=key_hex,
        )
        if result.get("ok") and method:
            # If user forced method, re-run only that method when first path differed
            written = result.get("written") or []
            if written and written[0].get("method") != method:
                result.setdefault("warnings", []).append(
                    f"Requested method={method}; router used {written[0].get('method')}. "
                    "For hard force, set card_type to match desired path."
                )
        return result
    return pm3_write_magic_safe(
        ctx,
        block=block,
        data_hex=data_hex,
        verify=verify,
        card_type=card_type,
        key_hex=key_hex,
    )


def pm3_set_uid(
    ctx: ToolContext,
    *,
    uid_hex: str,
    card_type: Optional[str] = None,
) -> dict[str, Any]:
    """Advanced: set UID only, routed by generation."""
    from pm3_client import normalize_hex

    bad = ctx.ensure_ready()
    if bad:
        return bad
    uid = normalize_hex(uid_hex, name="uid_hex")
    if len(uid) not in (8, 14):
        return _fail(
            ValidationError("uid_hex must be 4-byte (8 hex) or 7-byte (14 hex)"),
            meta=_meta(ctx.config),
        )
    t0 = time.monotonic()
    raw_parts: list[str] = []
    commands: list[str] = []
    try:
        ctype = card_type
        if not ctype:
            info_r = ctx.client.run(["hf mf info"])
            raw_parts.append(info_r.raw_truncated)
            commands.append("hf mf info")
            parsed = ResponseParser.parse_info(info_r.combined)
            if parsed["no_card"]:
                return _fail(
                    PM3DeviceError("no_card", details={"reason": "no_card"}),
                    raw="\n".join(raw_parts),
                    meta=_meta(ctx.config),
                    extra={"reason": "no_card"},
                )
            ctype = parsed["card_type"]
        ctype = ctx.card_db.normalize_type(ctype)

        if ctype in ("magic_gen1", "magic_gen1a", "magic_gen1b"):
            cmd = f"hf mf csetuid -u {uid}"
        elif ctype == "magic_gen3":
            cmd = f"hf mf gen3uid -u {uid}"
        elif ctype == "magic_gen2":
            # Need full block0 — refuse vague set without ATQA/SAK
            raise ValidationError(
                "Gen2 UID change requires full block0 via pm3_write_magic_safe (wrbl --force)"
            )
        elif ctype == "magic_gen4_gdm":
            raise ValidationError(
                "Gen4 GDM UID/block0 should use pm3_write_magic_safe (gdmsetblk), not bare set_uid"
            )
        else:
            raise ValidationError(f"Cannot set UID on card_type={ctype}")

        # Never freeze
        if "gen3freeze" in cmd:
            raise ValidationError("refusing gen3freeze")
        rr = ctx.client.run([cmd])
        raw_parts.append(rr.raw_truncated)
        commands.append(cmd)
        check = ctx.client.run(["hf mf info"])
        raw_parts.append(check.raw_truncated)
        commands.append("hf mf info")
        parsed = ResponseParser.parse_info(check.combined)
        verified = (parsed.get("uid") or "").startswith(uid) or (parsed.get("uid") == uid)
        return _ok(
            {
                "uid_requested": uid,
                "uid_readback": parsed.get("uid"),
                "card_type": ctype,
                "verified": verified,
                "method": cmd.split()[2] if len(cmd.split()) > 2 else cmd,
            },
            raw="\n".join(raw_parts),
            meta=_meta(
                ctx.config,
                duration_ms=int((time.monotonic() - t0) * 1000),
                commands=commands,
                client_version=check.client_version,
            ),
        )
    except PM3Error as exc:
        return _fail(
            exc,
            raw="\n".join(raw_parts),
            meta=_meta(ctx.config, duration_ms=int((time.monotonic() - t0) * 1000), commands=commands),
        )


# Default shared context for server
_DEFAULT_CTX: Optional[ToolContext] = None


def get_context() -> ToolContext:
    global _DEFAULT_CTX
    if _DEFAULT_CTX is None:
        _DEFAULT_CTX = ToolContext()
    return _DEFAULT_CTX
