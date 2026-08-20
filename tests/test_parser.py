"""Offline parser tests against fixtures."""

from __future__ import annotations

from pathlib import Path

from response_parser import ResponseParser

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_client_version_from_fixture():
    text = _read("client_version.txt")
    ver = ResponseParser.parse_client_version(text)
    assert ver is not None
    assert "v4.20142" in ver
    assert "Iceman" in ver


def test_parse_gen4_gdm_info():
    parsed = ResponseParser.parse_info(_read("mf_info_gen4_gdm.txt"))
    assert parsed["uid"] == "a0aee99f"
    assert parsed["atqa"] == "0004"
    assert parsed["sak"] == "08"
    assert parsed["card_type"] == "magic_gen4_gdm"
    assert any("GDM" in c for c in parsed["magic_capabilities"])
    assert parsed["client_version"] and "v4.20142" in parsed["client_version"]


def test_parse_gen1a():
    parsed = ResponseParser.parse_info(_read("mf_info_gen1a.txt"))
    assert parsed["card_type"] == "magic_gen1a"
    assert parsed["uid"] == "11223344"


def test_parse_gen2():
    parsed = ResponseParser.parse_info(_read("mf_info_gen2.txt"))
    assert parsed["card_type"] == "magic_gen2"


def test_parse_gen3():
    parsed = ResponseParser.parse_info(_read("mf_info_gen3.txt"))
    assert parsed["card_type"] == "magic_gen3"


def test_parse_normal():
    parsed = ResponseParser.parse_info(_read("mf_info_normal.txt"))
    assert parsed["card_type"] == "normal"
    assert parsed["uid"] == "deadbeef"


def test_no_card():
    parsed = ResponseParser.parse_info(_read("14a_info_no_card.txt"))
    assert parsed["no_card"] is True
    assert parsed["uid"] is None


def test_write_ok_and_silent_fail_heuristic():
    wr = _read("wrbl_silent_fail_trailer.txt")
    result = ResponseParser.parse_write_result(wr)
    assert result["reported_ok"] is True
    expected = "a0a1a2a3a4a5ff078069b0b1b2b3b4b5"
    masked = ResponseParser.parse_block_data(_read("rdbl_masked_keya.txt"))
    assert masked is not None
    assert ResponseParser.looks_like_silent_fail(expected, masked, wr) is True
    assert ResponseParser.key_a_masked(masked) is True


def test_cgetblk_parse():
    data = ResponseParser.parse_block_data(_read("cgetblk_ok.txt"))
    assert data == "00112233445566778899aabbccddeeff"


def test_gdmsetblk_auth_fail():
    wr = ResponseParser.parse_write_result(_read("gdmsetblk_auth_fail.txt"))
    assert wr["auth_error"] is True
    assert wr["reported_ok"] is False


def test_csetblk_ok():
    wr = ResponseParser.parse_write_result(_read("csetblk_ok.txt"))
    assert wr["reported_ok"] is True


def test_gen3blk_ok():
    wr = ResponseParser.parse_write_result(_read("gen3blk_ok.txt"))
    assert wr["reported_ok"] is True
