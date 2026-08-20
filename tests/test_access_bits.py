"""Access bits decoder tests — FF078069 factory transport."""

from __future__ import annotations

from access_bits import AccessBits, decode_access


def test_ff078069_structure():
    decoded = decode_access(access_bytes_hex="FF078069")
    assert decoded["access_bytes_hex"] == "ff078069"
    assert decoded["note"] is not None
    assert "FF078069" in decoded["note"] or "ff078069" in decoded["note"].lower()

    # 3 data blocks + trailer
    assert len(decoded["blocks"]) == 4
    for i in range(3):
        assert decoded["blocks"][i]["role"] == "data"
        perms = decoded["blocks"][i]["permissions"]
        # Transport: KeyA|B can read/write data blocks
        assert "A" in perms["read"]
        assert "B" in perms["read"]
        assert "A" in perms["write"] or "B" in perms["write"]

    trailer = decoded["blocks"][3]
    assert trailer["role"] == "trailer"
    # KeyA not readable via normal ACL for this config
    assert trailer["permissions"]["key_a_read"] == []


def test_trailer_hex_split():
    # KeyA=A0A1A2A3A4A5 Access=FF078069 KeyB=B0B1B2B3B4B5
    trailer = "a0a1a2a3a4a5ff078069b0b1b2b3b4b5"
    decoded = AccessBits.decode(trailer_hex=trailer)
    assert decoded["trailer_parts"]["key_a_hex"] == "a0a1a2a3a4a5"
    assert decoded["trailer_parts"]["key_b_hex"] == "b0b1b2b3b4b5"
    assert decoded["trailer_parts"]["access_bytes_hex"] == "ff078069"
    assert decoded["trailer_parts"]["key_a_appears_zero"] is False


def test_masked_key_a_flag():
    trailer = "000000000000ff078069b0b1b2b3b4b5"
    decoded = decode_access(trailer_hex=trailer)
    assert decoded["trailer_parts"]["key_a_appears_zero"] is True


def test_bits_valid_for_ff078069():
    decoded = decode_access(access_bytes_hex="FF078069")
    # All four block C-bit groups should be self-consistent
    assert all(b["bits_valid"] for b in decoded["blocks"])
