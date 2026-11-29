# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_kconfig.py)."""

from __future__ import annotations

from pathlib import Path

import kmail_provision as kp


def test_kconfig_preserves_case_kde_syntax_and_unmanaged_groups(tmp_path: Path) -> None:
    rc = tmp_path / "sample.rc"
    original = (
        "# top comment\n"
        "[Unmanaged]\n"
        "Path[$e]=$HOME/.local/share/local-mail\n"
        "MixedCase Key=Keep Me\n"
        "\n"
        "[Identity #0]\n"
        "Email Address=old@example.com\n"
        "Disable Fcc=false\n"
    )
    rc.write_text(original, encoding="utf-8")

    kc = kp.KConfigFile.load(rc)
    assert kc.get("Unmanaged", "Path[$e]") == "$HOME/.local/share/local-mail"
    assert kc.set("Identity #0", "Email Address", "new@example.com") is True
    assert kc.set("Identity #0", "Email Address", "new@example.com") is False
    kc.save_atomic(rc)

    assert (rc.stat().st_mode & 0o777) == 0o600
    text = rc.read_text(encoding="utf-8")
    assert "# top comment\n" in text
    assert "Path[$e]=$HOME/.local/share/local-mail\n" in text
    assert "MixedCase Key=Keep Me\n" in text
    assert "Email Address=new@example.com\n" in text
    assert "Disable Fcc=false\n" in text


def test_kconfig_atomic_save_and_group_removal(tmp_path: Path) -> None:
    rc = tmp_path / "transports.rc"
    kc = kp.KConfigFile.load(rc)
    assert kc.set("Transport 100", "host", "smtp.example.com") is True
    assert kc.set("Transport 200", "host", "smtp.other.example") is True
    kc.save_atomic(rc)

    reloaded = kp.KConfigFile.load(rc)
    assert reloaded.has_group("Transport 100")
    assert reloaded.remove_group("Transport 100") is True
    assert reloaded.remove_group("Transport 100") is False
    reloaded.save_atomic(rc)

    final = kp.KConfigFile.load(rc)
    assert not final.has_group("Transport 100")
    assert final.get("Transport 200", "host") == "smtp.other.example"
