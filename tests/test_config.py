# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_config.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

import kmail_provision as kp
from tests.helpers import (
    _write_json,
)


def test_gmail_preset_defaults_and_password_normalization(tmp_path: Path) -> None:
    cfg_path = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "personal",
                    "name": "Personal Gmail",
                    "provider": "gmail",
                    "email": "alice@example.com",
                    "realName": "Alice Example",
                    "password": "abcd efgh ijkl mnop",
                }
            ],
        },
    )

    cfg = kp.load_config(cfg_path)
    assert len(cfg.accounts) == 1
    acc = cfg.accounts[0]

    assert acc.id == "personal"
    assert acc.provider == "gmail"
    assert acc.imap.host == "imap.gmail.com"
    assert acc.imap.port == 993
    assert acc.imap.username == "alice@example.com"
    assert acc.imap.safety == "SSL"
    assert acc.imap.auth == "PLAIN"
    assert acc.imap.interval_check_minutes == 5
    assert acc.imap.disconnected_mode is True
    assert acc.imap.password == "abcdefghijklmnop"

    assert acc.smtp.host == "smtp.gmail.com"
    assert acc.smtp.port == 465
    assert acc.smtp.username == "alice@example.com"
    assert acc.smtp.encryption == "SSL"
    assert acc.smtp.auth == "PLAIN"
    assert acc.smtp.password == "abcdefghijklmnop"

    assert acc.identity.disable_fcc is True
    assert acc.identity.transport_id == acc.transport_id
    assert cfg.default_transport_id == acc.transport_id
    assert cfg.default_identity_uoid == acc.identity.uoid
    assert acc.identity.gpg == kp.GpgConfig(key="auto")


def test_custom_provider_preserves_password_spaces_and_requires_hosts(
    tmp_path: Path,
) -> None:
    cfg_path = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "work",
                    "name": "Work Mail",
                    "provider": "custom",
                    "email": "bob@work.example",
                    "realName": "Bob Work",
                    "password": "my secret pass with spaces",
                    "imap": {"host": "imap.work.example"},
                    "smtp": {"host": "smtp.work.example", "port": 587, "encryption": "TLS"},
                }
            ],
        },
    )

    cfg = kp.load_config(cfg_path)
    acc = cfg.accounts[0]
    assert acc.imap.host == "imap.work.example"
    assert acc.imap.port == 993
    assert acc.imap.password == "my secret pass with spaces"
    assert acc.smtp.host == "smtp.work.example"
    assert acc.smtp.port == 587
    assert acc.smtp.encryption == "TLS"
    assert acc.smtp.password == "my secret pass with spaces"
    assert acc.identity.disable_fcc is False

    missing_imap = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "bad1",
                    "name": "Bad",
                    "provider": "custom",
                    "email": "bob@work.example",
                    "realName": "Bob",
                    "password": "secret",
                    "smtp": {"host": "smtp.work.example"},
                }
            ],
        },
        name="missing_imap.json",
    )
    with pytest.raises(kp.ConfigError, match="imap.host"):
        kp.load_config(missing_imap)

    missing_smtp = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "bad2",
                    "name": "Bad",
                    "provider": "custom",
                    "email": "bob@work.example",
                    "realName": "Bob",
                    "password": "secret",
                    "imap": {"host": "imap.work.example"},
                }
            ],
        },
        name="missing_smtp.json",
    )
    with pytest.raises(kp.ConfigError, match="smtp.host"):
        kp.load_config(missing_smtp)


def test_aliases_inherit_parent_transport_and_default_identity_can_target_alias(
    tmp_path: Path,
) -> None:
    cfg_path = _write_json(
        tmp_path,
        {
            "version": 1,
            "defaultAccount": "main",
            "defaultIdentity": "domain",
            "accounts": [
                {
                    "id": "main",
                    "name": "Main Gmail",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice Example",
                    "password": "aaaa bbbb cccc dddd",
                    "aliases": [
                        {
                            "id": "domain",
                            "name": "Alice (Custom Domain)",
                            "email": "alice@custom.example",
                            "realName": "Alice Example",
                        },
                        {
                            "id": "alt",
                            "name": "Alt Identity",
                            "email": "alt@duck.example",
                            "realName": "Alt Name",
                            "disableFcc": False,
                            "smtp": {
                                "host": "smtp.alt.example",
                                "port": 587,
                                "encryption": "TLS",
                                "username": "alt@duck.example",
                                "password": "alt secret",
                            },
                        },
                    ],
                }
            ],
        },
    )

    cfg = kp.load_config(cfg_path)
    main = cfg.accounts[0]
    assert len(main.aliases) == 2
    domain, alt = main.aliases

    # Inherited transport and disableFcc
    assert domain.transport_id == main.transport_id
    assert domain.smtp is None
    assert domain.disable_fcc is True

    # Custom alias SMTP transport
    assert alt.transport_id == kp.stable_transport_id("alt")
    assert alt.transport_id != main.transport_id
    assert alt.smtp is not None
    assert alt.smtp.host == "smtp.alt.example"
    assert alt.smtp.port == 587
    assert alt.smtp.encryption == "TLS"
    assert alt.smtp.password == "alt secret"
    assert alt.disable_fcc is False

    # Distinct deterministic UOIDs and defaultIdentity targeting alias
    uoids = {main.identity.uoid, domain.uoid, alt.uoid}
    assert len(uoids) == 3
    assert cfg.default_transport_id == main.transport_id
    assert cfg.default_identity_uoid == domain.uoid
    assert cfg.default_identity_spec.email == "alice@custom.example"


def test_validation_rejects_bad_version_duplicate_ids_and_unknown_defaults(
    tmp_path: Path,
) -> None:
    base_account = {
        "id": "main",
        "name": "Main",
        "provider": "gmail",
        "email": "alice@example.com",
        "realName": "Alice",
        "password": "abcd efgh ijkl mnop",
    }

    cases = [
        ({"version": 2, "accounts": [base_account]}, "version"),
        ({"version": 1, "accounts": []}, "accounts"),
        (
            {
                "version": 1,
                "accounts": [
                    {
                        **base_account,
                        "aliases": [
                            {
                                "id": "main",
                                "name": "Dup",
                                "email": "dup@example.com",
                                "realName": "Dup",
                            }
                        ],
                    }
                ],
            },
            "duplicate",
        ),
        (
            {
                "version": 1,
                "defaultAccount": "nonexistent",
                "accounts": [base_account],
            },
            "defaultAccount",
        ),
        (
            {
                "version": 1,
                "defaultIdentity": "nonexistent",
                "accounts": [base_account],
            },
            "defaultIdentity",
        ),
        (
            {
                "version": 1,
                "accounts": [{**base_account, "imap": {"safety": "BOGUS"}}],
            },
            "safety",
        ),
        (
            {
                "version": 1,
                "accounts": [{**base_account, "imap": {"auth": "BOGUS"}}],
            },
            "auth",
        ),
        (
            {
                "version": 1,
                "accounts": [{**base_account, "smtp": {"encryption": "BOGUS"}}],
            },
            "encryption",
        ),
    ]

    for idx, (payload, pattern) in enumerate(cases):
        p = _write_json(tmp_path, payload, name=f"bad_{idx}.json")
        with pytest.raises(kp.ConfigError, match=pattern):
            kp.load_config(p)


def test_stable_ids_are_deterministic_and_in_valid_ranges() -> None:
    tid1 = kp.stable_transport_id("personal")
    tid2 = kp.stable_transport_id("personal")
    assert tid1 == tid2
    assert 100_000 <= tid1 <= 999_999_998

    uoid1 = kp.stable_identity_uoid("personal")
    uoid2 = kp.stable_identity_uoid("personal")
    assert uoid1 == uoid2
    assert 100_000_000 <= uoid1 <= 2_099_999_999

    assert kp.stable_transport_id("a") != kp.stable_transport_id("b")
    assert kp.stable_identity_uoid("a") != kp.stable_identity_uoid("b")


def test_unhashable_json_values_and_duplicate_accounts_raise_config_error(
    tmp_path: Path,
) -> None:
    base_account = {
        "id": "main",
        "name": "Main",
        "provider": "gmail",
        "email": "alice@example.com",
        "realName": "Alice",
        "password": "abcd efgh ijkl mnop",
    }
    cases = [
        {"version": 1, "defaultAccount": ["main"], "accounts": [base_account]},
        {"version": 1, "defaultIdentity": {"id": "main"}, "accounts": [base_account]},
        {"version": 1, "accounts": [{**base_account, "provider": ["gmail"]}]},
        {"version": 1, "accounts": [{**base_account, "imap": {"safety": ["SSL"]}}]},
        {"version": 1, "accounts": [{**base_account, "imap": {"auth": {"x": 1}}}]},
        {"version": 1, "accounts": [{**base_account, "smtp": {"encryption": ["SSL"]}}]},
        {"version": 1, "accounts": [{**base_account, "smtp": {"auth": ["PLAIN"]}}]},
        # Duplicate id across two top-level accounts
        {"version": 1, "accounts": [base_account, dict(base_account)]},
        # defaultAccount targeting an alias id
        {
            "version": 1,
            "defaultAccount": "myalias",
            "accounts": [
                {
                    **base_account,
                    "aliases": [
                        {
                            "id": "myalias",
                            "name": "My Alias",
                            "email": "alias@example.com",
                            "realName": "Alias",
                        }
                    ],
                }
            ],
        },
    ]
    for idx, payload in enumerate(cases):
        p = _write_json(tmp_path, payload, name=f"unhashable_{idx}.json")
        with pytest.raises(kp.ConfigError):
            kp.load_config(p)


def test_validation_errors_never_echo_raw_json_values_or_passwords(tmp_path: Path) -> None:
    secret_pw = "ULTRA_SECRET_APP_PW_9988"
    bad_payload = {
        "version": 1,
        "defaultAccount": {"id": "main", "password": secret_pw},
        "accounts": [
            {
                "id": "main",
                "name": "Main",
                "provider": "gmail",
                "email": "alice@example.com",
                "realName": "Alice",
                "password": secret_pw,
            }
        ],
    }
    p = _write_json(tmp_path, bad_payload, name="leak_check.json")
    with pytest.raises(kp.ConfigError) as exc_info:
        kp.load_config(p)
    assert secret_pw not in str(exc_info.value)

    # Reject APOP for IMAP (POP3-only)
    apop_payload = {
        "version": 1,
        "accounts": [
            {
                "id": "main",
                "name": "Main",
                "provider": "gmail",
                "email": "alice@example.com",
                "realName": "Alice",
                "password": secret_pw,
                "imap": {"auth": "APOP"},
            }
        ],
    }
    p_apop = _write_json(tmp_path, apop_payload, name="apop.json")
    with pytest.raises(kp.ConfigError, match="imap.auth"):
        kp.load_config(p_apop)

    # Reject newlines inside single-line identity fields (KConfig injection)
    nl_payload = {
        "version": 1,
        "accounts": [
            {
                "id": "main",
                "name": "Alice\nInjected=true",
                "provider": "gmail",
                "email": "alice@example.com",
                "realName": "Alice",
                "password": secret_pw,
            }
        ],
    }
    p_nl = _write_json(tmp_path, nl_payload, name="newline.json")
    with pytest.raises(kp.ConfigError, match="newline"):
        kp.load_config(p_nl)


def test_gmail_whitespace_only_password_rejected_after_normalization(
    tmp_path: Path,
) -> None:
    # Shared whitespace-only Gmail password must be rejected after space stripping
    bad_shared = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "gmail-blank",
                    "name": "Gmail",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "    ",
                }
            ],
        },
        name="bad_shared.json",
    )
    with pytest.raises(kp.ConfigError, match="password"):
        kp.load_config(bad_shared)

    # SMTP-only whitespace Gmail password must be rejected
    bad_smtp = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "gmail-blank-smtp",
                    "name": "Gmail",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "imap": {"password": "abcd efgh ijkl mnop"},
                    "smtp": {"password": "   "},
                }
            ],
        },
        name="bad_smtp.json",
    )
    with pytest.raises(kp.ConfigError, match="password"):
        kp.load_config(bad_smtp)

    # IMAP-only whitespace Gmail password must be rejected
    bad_imap = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "gmail-blank-imap",
                    "name": "Gmail",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "imap": {"password": "   "},
                    "smtp": {"password": "abcd efgh ijkl mnop"},
                }
            ],
        },
        name="bad_imap.json",
    )
    with pytest.raises(kp.ConfigError, match="password"):
        kp.load_config(bad_imap)

    # Nonempty custom password with spaces (even all spaces) is preserved verbatim
    ok_custom = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "custom-spaces",
                    "name": "Custom",
                    "provider": "custom",
                    "email": "bob@work.example",
                    "realName": "Bob",
                    "password": "   ",
                    "imap": {"host": "imap.work.example"},
                    "smtp": {"host": "smtp.work.example"},
                }
            ],
        },
        name="ok_custom.json",
    )
    cfg = kp.load_config(ok_custom)
    assert cfg.accounts[0].imap.password == "   "
    assert cfg.accounts[0].smtp.password == "   "


def test_bom_prefixed_password_rejected_early_with_config_error(tmp_path: Path) -> None:
    bad_bom = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "bom-pw",
                    "name": "Custom",
                    "provider": "custom",
                    "email": "bob@work.example",
                    "realName": "Bob",
                    "password": "\ufeffsecret123",
                    "imap": {"host": "imap.work.example"},
                    "smtp": {"host": "smtp.work.example"},
                }
            ],
        },
        name="bad_bom.json",
    )
    with pytest.raises(kp.ConfigError, match="BOM|U\\+FEFF"):
        kp.load_config(bad_bom)
