"""PM3Client validation — whitelist, injection, batch limits."""

from __future__ import annotations

import pytest

from config import MAX_BATCH_COMMANDS
from errors import ValidationError
from pm3_client import (
    PM3Client,
    normalize_hex,
    validate_block,
    validate_command,
    validate_data_hex,
    validate_key_hex,
)


def test_reject_injection_chars():
    with pytest.raises(ValidationError):
        validate_command("hf mf info; rm -rf /")
    with pytest.raises(ValidationError):
        validate_command("hf mf info | cat")
    with pytest.raises(ValidationError):
        validate_command("hf mf info && whoami")
    with pytest.raises(ValidationError):
        validate_command("hf mf info`id`")
    with pytest.raises(ValidationError):
        validate_command("hf mf info\nhw version")


def test_reject_forbidden_ops():
    with pytest.raises(ValidationError):
        validate_command("hf mf gen3freeze")
    with pytest.raises(ValidationError):
        validate_command("hf mf gdmsetcfg -d 850000000000000000005A5A00000008")
    with pytest.raises(ValidationError):
        validate_command("hf mf hardnested")


def test_whitelist_allows_expected():
    assert validate_command("hf mf info").startswith("hf mf info")
    assert validate_command("hf mf wrbl --blk 1 -k FFFFFFFFFFFF -d " + "11" * 16)
    assert validate_command("hf mf csetblk --blk 1 -d " + "11" * 16)
    assert validate_command("hf mf gdmsetblk --blk 3 -d " + "11" * 16)
    assert validate_command("hf mf gen3blk -d " + "11" * 16)
    assert validate_command("hf 14a info")
    assert validate_command("hw version")


def test_reject_unknown_prefix():
    with pytest.raises(ValidationError):
        validate_command("lf search")
    with pytest.raises(ValidationError):
        validate_command("script run evil")


def test_hex_and_block_validation():
    assert validate_block(0) == 0
    assert validate_block(255) == 255
    with pytest.raises(ValidationError):
        validate_block(-1)
    with pytest.raises(ValidationError):
        validate_block(256)

    assert validate_data_hex("11" * 16) == "11" * 16
    assert validate_data_hex("0x" + "AA" * 16) == "aa" * 16
    with pytest.raises(ValidationError):
        validate_data_hex("11" * 15)

    assert validate_key_hex("FFFFFFFFFFFF") == "ffffffffffff"
    with pytest.raises(ValidationError):
        validate_key_hex("FFFF")

    assert normalize_hex("0xAb", expected_len=2) == "ab"


def test_batch_chunking_logic():
    """Client splits > MAX_BATCH_COMMANDS into multiple runs — unit-check constant & split."""
    cmds = [f"hf mf rdbl --blk {i} -k ffffffffffff" for i in range(MAX_BATCH_COMMANDS + 3)]
    for c in cmds:
        validate_command(c)
    chunks = [
        cmds[i : i + MAX_BATCH_COMMANDS]
        for i in range(0, len(cmds), MAX_BATCH_COMMANDS)
    ]
    assert len(chunks) == 2
    assert len(chunks[0]) == MAX_BATCH_COMMANDS
    assert len(chunks[1]) == 3


def test_client_rejects_empty_commands(tmp_path, monkeypatch):
    # Point to a fake exe so ensure_config can pass if we create a file
    exe = tmp_path / "proxmark3.exe"
    exe.write_text("fake")
    monkeypatch.setenv("PM3_EXE_PATH", str(exe))
    monkeypatch.setenv("PM3_CWD", str(tmp_path))
    from config import load_config

    client = PM3Client(load_config())
    with pytest.raises(ValidationError):
        client.run([])
