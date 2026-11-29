# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_gpg.py)."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

import kmail_provision as kp
from tests.helpers import (
    FakeAkonadiClient,
    FakeKeychainClient,
    _gmail_with_aliases_payload,
    _mock_gpg_for_three_identities,
    _write_json,
)


def test_gpg_auto_match_unique_ambiguous_missing_and_revoked_expired(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fpr_valid = "1111111111111111111111111111111111111111"
    fpr_dup1 = "2222222222222222222222222222222222222222"
    fpr_dup2 = "3333333333333333333333333333333333333333"
    fpr_revoked = "4444444444444444444444444444444444444444"
    fpr_expired = "5555555555555555555555555555555555555555"
    fpr_sub = "9999999999999999999999999999999999999999"

    gpg_colons = "\n".join(
        [
            "sec:u:255:22:KEY1:1700000000:::u:::scESC:::+:::23::0:",
            f"fpr:::::::::{fpr_valid}:",
            "uid:u::::1700000000::HASH1::Alice Example <Alice@Example.COM>::::::::::0:",
            "ssb:u:255:18:SUB1:1700000000::::::e:::+:::23:",
            f"fpr:::::::::{fpr_sub}:",
            "sec:u:255:22:KEY2:1700000000:::u:::scESC:::+:::23::0:",
            f"fpr:::::::::{fpr_dup1}:",
            "uid:u::::1700000000::HASH2::Dup One <dup@example.com>::::::::::0:",
            "sec:u:255:22:KEY3:1700000000:::u:::scESC:::+:::23::0:",
            f"fpr:::::::::{fpr_dup2}:",
            "uid:u::::1700000000::HASH3::Dup Two <dup@example.com>::::::::::0:",
            "sec:r:255:22:KEY4:1700000000:::r:::scESC:::+:::23::0:",
            f"fpr:::::::::{fpr_revoked}:",
            "uid:r::::1700000000::HASH4::Old <old@example.com>::::::::::0:",
            "sec:e:255:22:KEY5:1700000000:::e:::scESC:::+:::23::0:",
            f"fpr:::::::::{fpr_expired}:",
            "uid:e::::1700000000::HASH5::Old <old@example.com>::::::::::0:",
        ]
    )

    calls: list[list[str]] = []

    def fake_gpg(args: list[str]) -> str:
        calls.append(args)
        return gpg_colons

    # Unique case-insensitive match returns primary key fingerprint (not subkey)
    assert (
        kp.resolve_gpg_fingerprint(
            "alice@example.com", kp.GpgConfig(key="auto"), gpg_runner=fake_gpg
        )
        == fpr_valid
    )

    # Ambiguous match (>1) returns None and logs warning
    with caplog.at_level(logging.WARNING):
        assert (
            kp.resolve_gpg_fingerprint(
                "dup@example.com", kp.GpgConfig(key="auto"), gpg_runner=fake_gpg
            )
            is None
        )
    assert any("multiple" in rec.message.lower() for rec in caplog.records)

    # Revoked & expired keys are ignored
    assert (
        kp.resolve_gpg_fingerprint(
            "old@example.com", kp.GpgConfig(key="auto"), gpg_runner=fake_gpg
        )
        is None
    )

    # Missing match returns None
    assert (
        kp.resolve_gpg_fingerprint(
            "nobody@example.com", kp.GpgConfig(key="auto"), gpg_runner=fake_gpg
        )
        is None
    )

    # Explicit fingerprint returned directly without calling gpg
    calls.clear()
    explicit = "aabbccddeeff00112233445566778899aabbccdd"
    assert (
        kp.resolve_gpg_fingerprint(
            "alice@example.com", kp.GpgConfig(key=explicit), gpg_runner=fake_gpg
        )
        == explicit.upper()
    )
    assert calls == []

    # Disabled / None returns None without calling gpg
    assert (
        kp.resolve_gpg_fingerprint("alice@example.com", None, gpg_runner=fake_gpg)
        is None
    )
    assert (
        kp.resolve_gpg_fingerprint(
            "alice@example.com", kp.GpgConfig(enable=False), gpg_runner=fake_gpg
        )
        is None
    )
    assert calls == []


def test_gpg_sign_or_encrypt_by_default_sets_override_encryption_defaults(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"

    payload = {
        "version": 1,
        "accounts": [
            {
                "id": "signed",
                "name": "Signed Gmail",
                "provider": "gmail",
                "email": "alice@gmail.example",
                "realName": "Alice Example",
                "password": "aaaa bbbb cccc dddd",
                "gpg": {
                    "key": "auto",
                    "signByDefault": True,
                    "encryptByDefault": False,
                },
                "aliases": [
                    {
                        "id": "encrypted",
                        "name": "Encrypted Alias",
                        "email": "alice@custom.example",
                        "realName": "Alice Example",
                        "gpg": {
                            "key": "auto",
                            "signByDefault": False,
                            "encryptByDefault": True,
                        },
                    },
                    {
                        "id": "default_crypto",
                        "name": "Default Crypto Alias",
                        "email": "alt@duck.example",
                        "realName": "Alt Name",
                        "gpg": {
                            "key": "auto",
                            "signByDefault": False,
                            "encryptByDefault": False,
                        },
                    },
                ],
            }
        ],
    }
    cfg_path = _write_json(tmp_path, payload)
    _, gpg_runner = _mock_gpg_for_three_identities()

    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=FakeAkonadiClient(),
        keychain=FakeKeychainClient(),
        gpg_runner=gpg_runner,
    )

    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    by_email = {
        ei.get(g, "Email Address"): g
        for g in ei.groups()
        if g.startswith("Identity #")
    }
    assert ei.get(by_email["alice@gmail.example"], "Override Encryption Defaults") == "true"
    assert ei.get(by_email["alice@gmail.example"], "Pgp Auto Sign") == "true"
    assert ei.get(by_email["alice@custom.example"], "Override Encryption Defaults") == "true"
    assert ei.get(by_email["alice@custom.example"], "Pgp Auto Encrypt") == "true"
    assert ei.get(by_email["alt@duck.example"], "Override Encryption Defaults") == "false"


def test_failed_gpg_listing_preserves_existing_pgp_binding(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    fprs, gpg_runner = _mock_gpg_for_three_identities()
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=gpg_runner,
    )

    # Simulate transient gpg failure (returns None instead of str)
    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _args: None,
    )

    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    by_email = {
        ei.get(g, "Email Address"): g
        for g in ei.groups()
        if g.startswith("Identity #")
    }
    assert ei.get(by_email["alice@gmail.example"], "PGP Signing Key") == fprs["alice@gmail.example"]
    assert ei.get(by_email["alice@custom.example"], "PGP Encryption Key") == fprs["alice@custom.example"]


def test_failed_gpg_lookup_after_email_change_clears_stale_pgp_binding(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()
    _, gpg_runner = _mock_gpg_for_three_identities()

    p1 = _write_json(tmp_path, _gmail_with_aliases_payload(), name="e1.json")
    kp.provision(
        config_path=p1,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=gpg_runner,
    )

    # Change 'domain' alias email while keeping its slug, AND fail GPG lookup
    changed = _gmail_with_aliases_payload()
    changed["accounts"][0]["aliases"][0]["email"] = "newaddr@other.example"
    p2 = _write_json(tmp_path, changed, name="e2.json")
    kp.provision(
        config_path=p2,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _args: None,
    )

    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    by_email = {
        ei.get(g, "Email Address"): g
        for g in ei.groups()
        if g.startswith("Identity #")
    }
    grp = by_email["newaddr@other.example"]
    assert ei.get(grp, "PGP Signing Key") is None
    assert ei.get(grp, "PGP Encryption Key") is None
    assert ei.get(grp, "Override Encryption Defaults") == "false"
