"""Write router taxonomy tests — corrected Gen1/2/3/4 mapping."""

from __future__ import annotations

import pytest

from write_router import (
    build_command,
    is_trailer_block,
    method_names,
    route_methods,
)


def test_trailer_detection():
    assert is_trailer_block(3) is True
    assert is_trailer_block(7) is True
    assert is_trailer_block(1) is False
    assert is_trailer_block(0) is False


def test_gen1_uses_csetblk_not_gen3():
    names = method_names("magic_gen1a", 1)
    assert "csetblk" in names
    assert "gen3blk" not in names
    assert "gdmsetblk" not in names


def test_gen2_uses_wrbl_force_for_block0():
    names = method_names("magic_gen2", 0)
    assert names[0] == "wrbl_force"
    assert "csetblk" not in names
    assert "gen3blk" not in names


def test_gen3_uses_gen3_family_never_csetblk_gdm():
    names = method_names("magic_gen3", 0)
    assert "gen3uid" in names or "gen3blk" in names
    assert "gen3blk" in names
    assert "csetblk_gdm" not in names
    assert "csetblk" not in names
    assert "gdmsetblk" not in names

    # Data block
    names2 = method_names("magic_gen3", 5)
    assert names2[0] == "gen3blk"
    assert "csetblk_gdm" not in names2

    for spec in route_methods("magic_gen3", 5):
        assert "csetblk --gdm" not in spec.command_template
        assert "gen3freeze" not in spec.command_template


def test_gen4_gdm_primary_gdmsetblk():
    names = method_names("magic_gen4_gdm", 3)
    assert names[0] == "gdmsetblk"
    assert "csetblk_gdm" in names
    # wrbl may appear as last resort but never first
    if "wrbl" in names:
        assert names.index("wrbl") > names.index("gdmsetblk")

    for spec in route_methods("magic_gen4_gdm", 3):
        assert "gen3freeze" not in spec.command_template
        assert "gdmsetcfg" not in spec.command_template


def test_never_emits_forbidden_commands():
    for ctype in (
        "magic_gen1a",
        "magic_gen2",
        "magic_gen3",
        "magic_gen4_gdm",
        "normal",
    ):
        for block in (0, 1, 3):
            for spec in route_methods(ctype, block):
                cmd = build_command(
                    spec,
                    block=block,
                    data_hex="a0aee99f780804006263646566676869",
                    key_hex="ffffffffffff",
                )
                assert "gen3freeze" not in cmd.lower()
                assert "gdmsetcfg" not in cmd.lower()


def test_gen3_not_mapped_to_csetblk_gdm_alias():
    """Regression: old plan wrongly mapped Gen3 → csetblk --gdm."""
    methods = route_methods("gen3", 1)
    templates = " ".join(m.command_template for m in methods)
    assert "gen3" in templates
    assert "--gdm" not in templates
