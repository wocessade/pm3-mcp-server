"""Shared TypedDict / dataclass types for PM3 MCP Server."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Optional, TypedDict

CardType = Literal[
    "normal",
    "magic_gen1",
    "magic_gen1a",
    "magic_gen1b",
    "magic_gen2",
    "magic_gen3",
    "magic_gen4_gdm",
    "unknown",
]

KeyType = Literal["A", "B"]

WriteMethod = Literal[
    "wrbl",
    "wrbl_force",
    "csetblk",
    "csetblk_gdm",
    "csetuid",
    "gen3uid",
    "gen3blk",
    "gdmsetblk",
    "rdbl",
    "cgetblk",
]


class ErrorPayload(TypedDict, total=False):
    type: str
    message: str
    sector: int
    tried_keys: list[str]
    expected: str
    actual: str
    method: str
    attempts: list[dict[str, Any]]


class ResponseMeta(TypedDict, total=False):
    port: str
    client_version: str
    bundle_tag: str
    duration_ms: int
    commands: list[str]
    config_ok: bool


class ToolResponse(TypedDict, total=False):
    ok: bool
    error: Optional[ErrorPayload]
    _raw: str
    meta: ResponseMeta


@dataclass
class BlockWriteRequest:
    block: int
    data_hex: str


@dataclass
class WriteAttempt:
    block: int
    method: str
    verified: bool
    readback_hex: Optional[str] = None
    error: Optional[str] = None


@dataclass
class CardKnowledge:
    card_type: str
    generation: str
    detect_hints: list[str] = field(default_factory=list)
    write_uid: list[str] = field(default_factory=list)
    write_data: list[str] = field(default_factory=list)
    write_trailer: list[str] = field(default_factory=list)
    verify_read: list[str] = field(default_factory=list)
    traps: list[str] = field(default_factory=list)
    never_auto: list[str] = field(default_factory=list)
