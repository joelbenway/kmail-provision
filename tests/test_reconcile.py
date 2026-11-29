# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_reconcile.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import kmail_provision as kp
from kmail_provision import reconcile as reconcile_mod
from tests.helpers import (
    FakeAkonadiClient,
    FakeKeychainClient,
    _gmail_with_aliases_payload,
    _mock_gpg_for_three_identities,
    _write_json,
)


def test_provision_replaces_blank_firstrun_identity_and_preserves_unmanaged(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state" / "state.json"

    # Seed francis-like sole blank first-run identity + an unmanaged transport
    (cfg_dir / "emailidentities").write_text(
        "[General]\n"
        "Default Identity=1301008340\n\n"
        "[Identity #0]\n"
        "Default Domain=francis\n"
        "Disable Fcc=false\n"
        "Identity=Joel Benway\n"
        "Name=Joel Benway\n"
        "uoid=1301008340\n",
        encoding="utf-8",
    )
    (cfg_dir / "mailtransports").write_text(
        "[General]\n"
        "default=999\n\n"
        "[Transport 999]\n"
        "id=999\n"
        "name=Manual SMTP\n"
        "host=smtp.manual.example\n",
        encoding="utf-8",
    )

    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    fprs, gpg_runner = _mock_gpg_for_three_identities()
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    rc = kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=gpg_runner,
    )
    assert rc == kp.EXIT_OK

    parsed = kp.load_config(cfg_path)
    main = parsed.accounts[0]
    domain, duck = main.aliases

    # Check emailidentities: sole blank default replaced cleanly
    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    assert ei.get("General", "Default Identity") == str(domain.uoid)
    id_groups = [g for g in ei.groups() if g.startswith("Identity #")]
    assert len(id_groups) == 3  # 3 managed; sole blank default replaced!
    by_email = {ei.get(g, "Email Address"): g for g in id_groups}
    assert "" not in by_email and None not in by_email

    for spec in (main.identity, domain, duck):
        grp = by_email[spec.email]
        assert ei.get(grp, "uoid") == str(spec.uoid)
        assert ei.get(grp, "Transport") == str(main.transport_id)
        assert ei.get(grp, "Disable Fcc") == "true"
        assert ei.get(grp, "PGP Signing Key") == fprs[spec.email]
        assert ei.get(grp, "PGP Encryption Key") == fprs[spec.email]
        assert ei.get(grp, "Preferred Crypto Message Format") == "openpgp/mime"

    # Check emaildefaults
    ed = kp.KConfigFile.load(cfg_dir / "emaildefaults")
    assert ed.get("PROFILE_Default", "EmailAddress") == "alice@custom.example"
    assert ed.get("PROFILE_Default", "FullName") == "Alice Example"

    # Check mailtransports
    mt = kp.KConfigFile.load(cfg_dir / "mailtransports")
    assert mt.get("General", "default") == str(main.transport_id)
    assert mt.get("Transport 999", "host") == "smtp.manual.example"
    tgrp = f"Transport {main.transport_id}"
    assert mt.get(tgrp, "host") == "smtp.gmail.com"
    assert mt.get(tgrp, "port") == "465"
    assert mt.get(tgrp, "encryption") == "SSL"
    assert mt.get(tgrp, "authtype") == "PLAIN"
    assert mt.get(tgrp, "auth") == "true"
    assert mt.get(tgrp, "storepass") == "true"

    # Check Akonadi IMAP resource
    assert len(akonadi.created) == 1
    res_id = akonadi.created[0]
    res_settings = akonadi.resources[res_id]
    assert res_settings["imapServer"] == "imap.gmail.com"
    assert res_settings["imapPort"] == 993
    assert res_settings["userName"] == "alice@gmail.example"
    assert res_settings["safety"] == "SSL"
    assert res_settings["authentication"] == 1  # PLAIN
    assert res_settings["useDefaultIdentity"] is False
    assert res_settings["accountIdentity"] == main.identity.uoid
    assert akonadi.restarted == [res_id]

    # Check QtKeychain targets
    assert keychain.secrets[("mailtransports", str(main.transport_id))] == "s3cr3tpassw d9999".replace(" ", "")
    assert keychain.secrets[("imap", f"{res_id}rc")] == "s3cr3tpassw d9999".replace(" ", "")


def test_identity_reconcile_leaves_non_numeric_groups_and_secondary_blank_identities_intact(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"

    (cfg_dir / "emailidentities").write_text(
        "[General]\n"
        "Default Identity=100\n\n"
        "[Identity #0]\n"
        "Default Domain=francis\n"
        "Identity=Default Blank\n"
        "Name=Default Blank\n"
        "uoid=100\n\n"
        "[Identity #2]\n"
        "Identity=Custom Blank With Transport\n"
        "Transport=555\n"
        "uoid=200\n\n"
        "[Identity #Archive]\n"
        "Email Address=archive@example.com\n"
        "uoid=300\n",
        encoding="utf-8",
    )

    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=FakeAkonadiClient(),
        keychain=FakeKeychainClient(),
        gpg_runner=lambda _a: "",
    )

    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    # Non-numeric group untouched
    assert "Identity #Archive" in ei.groups()
    assert ei.get("Identity #Archive", "Email Address") == "archive@example.com"
    # Secondary blank identity with Transport preserved at its original index
    assert "Identity #2" in ei.groups()
    assert ei.get("Identity #2", "uoid") == "200"
    # Multi-identity file: blank default (uoid=100) is NOT deleted without --prune
    all_uoids = {ei.get(g, "uoid") for g in ei.groups()}
    assert "100" in all_uoids


def test_customized_blank_first_run_identity_is_preserved(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"

    # Single identity with blank Email Address + Default Domain, but customized Reply-To & Signature
    (cfg_dir / "emailidentities").write_text(
        "[General]\n"
        "Default Identity=505\n\n"
        "[Identity #0]\n"
        "Default Domain=francis\n"
        "Identity=Custom Draft Identity\n"
        "Name=Joel Benway\n"
        "Reply-To Address=reply@custom.example\n"
        "Signature Enabled=true\n"
        "Inline Signature=-- Custom Sig\n"
        "uoid=505\n",
        encoding="utf-8",
    )

    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=FakeAkonadiClient(),
        keychain=FakeKeychainClient(),
        gpg_runner=lambda _a: "",
    )

    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    assert "Identity #0" in ei.groups()
    assert ei.get("Identity #0", "uoid") == "505"
    assert ei.get("Identity #0", "Reply-To Address") == "reply@custom.example"


def test_reserve_recorded_resources_before_fallback_matching(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    # Initial: account A owns res_0 with user=old@example.com
    p1 = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "acct_a",
                    "name": "Account A",
                    "provider": "gmail",
                    "email": "old@example.com",
                    "realName": "A",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="p1.json",
    )
    kp.provision(
        config_path=p1,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    res_a = json.loads(state_file.read_text(encoding="utf-8"))["managed"]["acct_a"]["resource_id"]

    # Edit: insert acct_b BEFORE acct_a with old@example.com, while acct_a changes to new@example.com
    p2 = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "acct_b",
                    "name": "Account B",
                    "provider": "gmail",
                    "email": "old@example.com",
                    "realName": "B",
                    "password": "eeee ffff gggg hhhh",
                },
                {
                    "id": "acct_a",
                    "name": "Account A",
                    "provider": "gmail",
                    "email": "new@example.com",
                    "realName": "A",
                    "password": "aaaa bbbb cccc dddd",
                },
            ],
        },
        name="p2.json",
    )
    kp.provision(
        config_path=p2,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    state2 = json.loads(state_file.read_text(encoding="utf-8"))["managed"]
    # acct_a kept its original resource; acct_b got a new resource instead of stealing res_a
    assert state2["acct_a"]["resource_id"] == res_a
    assert state2["acct_b"]["resource_id"] != res_a


def test_pending_restart_retries_after_failed_restart(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    keychain = FakeKeychainClient()

    class FlakyRestartAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.fail_next_restart = True

        def restart_resource(self, resource_id: str, wait_seconds: int = 30) -> None:
            if self.fail_next_restart:
                self.fail_next_restart = False
                raise kp.ProvisionError("transient restart failure")
            super().restart_resource(resource_id, wait_seconds)

    akonadi = FlakyRestartAkonadi()

    # First run saves password + settings, fails on restart -> records pending_restart
    with pytest.raises(kp.ProvisionError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
    saved = json.loads(state_file.read_text(encoding="utf-8"))
    assert saved["managed"]["main"].get("pending_restart") is True

    # Second run sees settings & password unchanged, yet still retries restart and clears flag
    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    assert len(akonadi.restarted) == 1
    saved2 = json.loads(state_file.read_text(encoding="utf-8"))
    assert not saved2["managed"]["main"].get("pending_restart", False)


def test_alias_switching_to_parent_smtp_retires_old_transport_for_prune(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    with_custom_smtp = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                    "aliases": [
                        {
                            "id": "domain",
                            "name": "Domain",
                            "email": "alice@custom.example",
                            "realName": "Alice",
                            "smtp": {
                                "host": "smtp.custom.example",
                                "port": 465,
                                "username": "alice@custom.example",
                                "password": "custom-pw",
                            },
                        }
                    ],
                }
            ],
        },
        name="custom.json",
    )
    kp.provision(
        config_path=with_custom_smtp,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    old_alias_tid = kp.stable_transport_id("domain")

    # Switch alias back to inheriting parent SMTP without --prune
    inherited_smtp = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                    "aliases": [
                        {
                            "id": "domain",
                            "name": "Domain",
                            "email": "alice@custom.example",
                            "realName": "Alice",
                        }
                    ],
                }
            ],
        },
        name="inherited.json",
    )
    kp.provision(
        config_path=inherited_smtp,
        config_dir=cfg_dir,
        state_file=state_file,
        prune=False,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    mid_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert old_alias_tid in mid_state.get("retired_transport_ids", [])

    # Subsequent --prune removes the retired alias transport
    kp.provision(
        config_path=inherited_smtp,
        config_dir=cfg_dir,
        state_file=state_file,
        prune=True,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    mt = kp.KConfigFile.load(cfg_dir / "mailtransports")
    assert f"Transport {old_alias_tid}" not in mt.groups()
    end_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert old_alias_tid not in end_state.get("retired_transport_ids", [])


def test_create_resource_checkpoint_recovers_after_readiness_timeout(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    keychain = FakeKeychainClient()

    class TimeoutAfterCreateAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.fail_first_create = True

        def create_imap_resource(self, wait_seconds: int, on_created=None) -> str:
            res_id = super().create_imap_resource(wait_seconds)
            if on_created is not None:
                on_created(res_id)
            if self.fail_first_create:
                self.fail_first_create = False
                raise kp.SessionNotReadyError("resource /Settings timed out")
            return res_id

    akonadi = TimeoutAfterCreateAkonadi()

    with pytest.raises(kp.SessionNotReadyError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
    assert len(akonadi.created) == 1
    first_id = akonadi.created[0]

    # Retry reuses checkpointed ID instead of creating a second resource
    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    assert akonadi.created == [first_id]


def test_pending_save_replays_imap_settings_save_even_when_live_values_match(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    keychain = FakeKeychainClient()

    class FlakySaveAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.fail_first_save = True

        def apply_imap_settings(self, resource_id: str, settings: dict[str, object]) -> None:
            # Setters mutate live object BEFORE save() fails
            self.resources[resource_id].update(settings)
            self.applied.append((resource_id, dict(settings)))
            if self.fail_first_save:
                self.fail_first_save = False
                raise kp.ProvisionError("save() D-Bus call failed")

    akonadi = FlakySaveAkonadi()
    with pytest.raises(kp.ProvisionError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
    assert len(akonadi.applied) == 1
    saved = json.loads(state_file.read_text(encoding="utf-8"))
    assert saved["managed"]["main"].get("pending_save") is True

    # Next run: live values already match, yet pending_save forces apply_imap_settings (save) replay
    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    assert len(akonadi.applied) == 2
    saved2 = json.loads(state_file.read_text(encoding="utf-8"))
    assert not saved2["managed"]["main"].get("pending_save", False)


def test_pending_restart_checkpointed_before_password_write_commits(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    akonadi = FakeAkonadiClient()

    # Initial clean provision
    keychain = FakeKeychainClient()
    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )

    # Rotate password, and crash right AFTER IMAP password commits to keychain
    rotated = _gmail_with_aliases_payload()
    rotated["accounts"][0]["password"] = "newp assw ord1 2345"
    cfg_path.write_text(json.dumps(rotated), encoding="utf-8")

    class CrashAfterImapCommitKeychain(FakeKeychainClient):
        def set_password(self, service: str, key: str, password: str) -> bool:
            changed = super().set_password(service, key, password)
            if service == "imap":
                # Verify pending_restart was ALREADY persisted to disk before commit
                st = json.loads(state_file.read_text(encoding="utf-8"))
                assert st["managed"]["main"].get("pending_restart") is True
                raise kp.ProvisionError("simulated crash right after commit")
            return changed

    crash_kc = CrashAfterImapCommitKeychain()
    crash_kc.secrets = dict(keychain.secrets)

    with pytest.raises(kp.ProvisionError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=crash_kc,
            gpg_runner=lambda _a: "",
        )

    # Next run sees unchanged password in wallet, yet still restarts resource
    akonadi.reset_counters()
    stable_kc = FakeKeychainClient()
    stable_kc.secrets = dict(crash_kc.secrets)
    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=stable_kc,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    assert len(akonadi.restarted) == 1


def test_adopted_resource_removed_from_retired_account_entry(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    # Step 1: provision account A
    p1 = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "acct_a",
                    "name": "A",
                    "provider": "gmail",
                    "email": "same@example.com",
                    "realName": "A",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="r1.json",
    )
    kp.provision(
        config_path=p1,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    res_id = akonadi.created[0]

    # Step 2: rename acct_a -> acct_b (same endpoint) without --prune
    p2 = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "acct_b",
                    "name": "B",
                    "provider": "gmail",
                    "email": "same@example.com",
                    "realName": "B",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="r2.json",
    )
    kp.provision(
        config_path=p2,
        config_dir=cfg_dir,
        state_file=state_file,
        prune=False,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    st = json.loads(state_file.read_text(encoding="utf-8"))["managed"]
    assert st["acct_b"]["resource_id"] == res_id
    # Retired acct_a keeps transport/identity IDs for later prune, but drops adopted resource_id
    assert "resource_id" not in st["acct_a"]
    assert st["acct_a"]["transport_id"] == kp.stable_transport_id("acct_a")
    assert st["acct_a"]["identity_uoid"] == kp.stable_identity_uoid("acct_a")


def test_adoption_checkpoint_clears_former_owner_before_final_save(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    keychain = FakeKeychainClient()

    class FailOnSecondApplyAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.fail_apply = False

        def apply_imap_settings(self, resource_id: str, settings: dict[str, object]) -> None:
            if self.fail_apply:
                raise kp.ProvisionError("interrupted during adoption")
            super().apply_imap_settings(resource_id, settings)

    akonadi = FailOnSecondApplyAkonadi()
    p1 = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "acct_a",
                    "name": "A",
                    "provider": "gmail",
                    "email": "same@example.com",
                    "realName": "A",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="a1.json",
    )
    kp.provision(
        config_path=p1,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    res_id = akonadi.created[0]

    # Rename acct_a -> acct_b (adopts res_id) and crash mid-apply before final state save
    akonadi.fail_apply = True
    p2 = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "acct_b",
                    "name": "B",
                    "provider": "gmail",
                    "email": "same@example.com",
                    "realName": "B",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="a2.json",
    )
    with pytest.raises(kp.ProvisionError):
        kp.provision(
            config_path=p2,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )

    st = json.loads(state_file.read_text(encoding="utf-8"))["managed"]
    assert st["acct_b"]["resource_id"] == res_id
    # Former owner acct_a must already have lost resource_id at checkpoint time
    assert "resource_id" not in st["acct_a"]
    assert st["acct_a"]["transport_id"] == kp.stable_transport_id("acct_a")


def test_resume_checkpointed_resource_polls_settings_and_raises_session_not_ready(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    keychain = FakeKeychainClient()

    class SlowSettingsAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.settings_ready = False
            self.wait_calls: list[str] = []

        def create_imap_resource(self, wait_seconds: int, on_created=None) -> str:
            res_id = super().create_imap_resource(wait_seconds, on_created=on_created)
            if not self.settings_ready:
                raise kp.SessionNotReadyError("initial /Settings timeout")
            return res_id

        def wait_for_resource_settings(self, resource_id: str, wait_seconds: int) -> None:
            self.wait_calls.append(resource_id)
            if not self.settings_ready:
                raise kp.SessionNotReadyError("still starting /Settings")

        def get_imap_settings(self, resource_id: str) -> dict[str, object]:
            if not self.settings_ready:
                raise kp.ProvisionError("D-Bus service not yet on bus")
            return super().get_imap_settings(resource_id)

    akonadi = SlowSettingsAkonadi()

    # Run 1: creates & checkpoints resource, times out with SessionNotReadyError (exit 2)
    with pytest.raises(kp.SessionNotReadyError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )

    # Run 2: /Settings STILL not ready -> must raise SessionNotReadyError (exit 2), NOT ProvisionError (exit 3)
    with pytest.raises(kp.SessionNotReadyError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
    assert len(akonadi.wait_calls) == 1
    assert len(akonadi.created) == 1

    # Run 3: /Settings becomes ready -> finishes cleanly reusing same resource
    akonadi.settings_ready = True
    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    assert len(akonadi.created) == 1


def test_alias_ids_checkpointed_before_imap_failure_allows_later_prune(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    keychain = FakeKeychainClient()

    class FailListImapAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.fail_list = True

        def list_imap_resources(self) -> list[str]:
            if self.fail_list:
                raise kp.ProvisionError("IMAP list failed")
            return super().list_imap_resources()

    akonadi = FailListImapAkonadi()
    with_alias = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                    "aliases": [
                        {
                            "id": "ephemeral_alias",
                            "name": "Ephemeral",
                            "email": "eph@custom.example",
                            "realName": "Alice",
                            "smtp": {
                                "host": "smtp.eph.example",
                                "port": 465,
                                "username": "eph@custom.example",
                                "password": "pw",
                            },
                        }
                    ],
                }
            ],
        },
        name="eph1.json",
    )
    with pytest.raises(kp.ProvisionError):
        kp.provision(
            config_path=with_alias,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )

    # Remove ephemeral_alias and re-run with --prune once Akonadi recovers
    akonadi.fail_list = False
    without_alias = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="eph2.json",
    )
    assert (
        kp.provision(
            config_path=without_alias,
            config_dir=cfg_dir,
            state_file=state_file,
            prune=True,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    mt = kp.KConfigFile.load(cfg_dir / "mailtransports")
    assert f"Transport {kp.stable_transport_id('ephemeral_alias')}" not in mt.groups()
    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    uoids = {ei.get(g, "uoid") for g in ei.groups()}
    assert str(kp.stable_identity_uoid("ephemeral_alias")) not in uoids


def test_reconcile_mailtransports_preserves_manual_edits_made_during_wallet_calls(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    mt_path = cfg_dir / "mailtransports"
    mt_path.write_text("[General]\ndefault=1\n", encoding="utf-8")

    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    cfg = kp.load_config(cfg_path)

    class ConcurrentManualEditKeychain(FakeKeychainClient):
        def set_password(self, service: str, key: str, password: str) -> bool:
            changed = super().set_password(service, key, password)
            if service == "mailtransports":
                # Simulate user adding a manual transport while wallet write was pending
                existing = mt_path.read_text(encoding="utf-8")
                if "[Transport 99999]" not in existing:
                    mt_path.write_text(
                        existing
                        + "\n[Transport 99999]\nid=99999\nname=Manual Relay\nhost=smtp.manual.example\n",
                        encoding="utf-8",
                    )
            return changed

    keychain = ConcurrentManualEditKeychain()
    kp.reconcile_mailtransports(
        cfg,
        cfg_dir,
        {"version": 1, "managed": {}},
        keychain,
        dry_run=False,
        prune=False,
    )

    mt = kp.KConfigFile.load(mt_path)
    assert "Transport 99999" in mt.groups()
    assert mt.get("Transport 99999", "host") == "smtp.manual.example"
    assert f"Transport {cfg.accounts[0].transport_id}" in mt.groups()


def test_transport_ids_checkpointed_before_identity_failure_allows_later_prune(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    with_alias = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                    "aliases": [
                        {
                            "id": "ephemeral_smtp",
                            "name": "Ephemeral SMTP",
                            "email": "eph@custom.example",
                            "realName": "Alice",
                            "smtp": {
                                "host": "smtp.custom.example",
                                "port": 465,
                                "username": "eph@custom.example",
                                "password": "secret",
                            },
                        }
                    ],
                }
            ],
        },
        name="idfail1.json",
    )

    real_reconcile_ids = kp.reconcile_emailidentities
    fail_once = [True]

    def failing_reconcile_ids(*args: object, **kwargs: object) -> object:
        if fail_once[0]:
            fail_once[0] = False
            raise OSError("simulated emailidentities write failure")
        return real_reconcile_ids(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(reconcile_mod, "reconcile_emailidentities", failing_reconcile_ids)

    with pytest.raises(OSError):
        kp.provision(
            config_path=with_alias,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )

    # Transport must exist before pruning so the final assertion proves pruning removed it
    mt_before = kp.KConfigFile.load(cfg_dir / "mailtransports")
    assert f"Transport {kp.stable_transport_id('ephemeral_smtp')}" in mt_before.groups()

    # Remove alias and run with --prune
    without_alias = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="idfail2.json",
    )
    assert (
        kp.provision(
            config_path=without_alias,
            config_dir=cfg_dir,
            state_file=state_file,
            prune=True,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    mt = kp.KConfigFile.load(cfg_dir / "mailtransports")
    assert f"Transport {kp.stable_transport_id('ephemeral_smtp')}" not in mt.groups()


def test_reconcile_mailtransports_noop_retries_when_file_signature_changes_during_prune(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    mt_path = cfg_dir / "mailtransports"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    cfg = kp.load_config(cfg_path)
    keychain = FakeKeychainClient()

    # Initial converge so current file already matches desired transports (no-op)
    kp.reconcile_mailtransports(
        cfg, cfg_dir, {"version": 1, "managed": {}}, keychain, dry_run=False, prune=False
    )
    retired_tid = 777777

    # Simulate a concurrent writer re-inserting the retired transport group RIGHT AFTER
    # KConfigFile.load() returns an unchanged snapshot on attempt 1.
    real_load = kp.KConfigFile.load
    injected = [False]

    def load_with_concurrent_write(path: Path) -> kp.KConfigFile:
        kc = real_load(path)
        if not injected[0] and path == mt_path:
            injected[0] = True
            existing = path.read_text(encoding="utf-8")
            path.write_text(
                existing + f"\n[Transport {retired_tid}]\nid={retired_tid}\nhost=old.example\n",
                encoding="utf-8",
            )
        return kc

    monkeypatch.setattr(kp.KConfigFile, "load", staticmethod(load_with_concurrent_write))

    kp.reconcile_mailtransports(
        cfg,
        cfg_dir,
        {"version": 1, "managed": {}, "retired_transport_ids": [retired_tid]},
        keychain,
        dry_run=False,
        prune=True,
    )

    mt_after = real_load(mt_path)
    assert f"Transport {retired_tid}" not in mt_after.groups()


def test_reconcile_emailidentities_preserves_manual_edits_made_during_gpg_lookup(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    ei_path = cfg_dir / "emailidentities"
    ei_path.write_text("[General]\nDefault Identity=1\n", encoding="utf-8")

    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    cfg = kp.load_config(cfg_path)

    def gpg_with_concurrent_manual_edit(_args: list[str]) -> str:
        existing = ei_path.read_text(encoding="utf-8")
        if "[Identity #99]" not in existing:
            ei_path.write_text(
                existing
                + "\n[Identity #99]\nEmail Address=manual@example.org\nIdentity=Manual\nName=Manual User\nuoid=999999\n",
                encoding="utf-8",
            )
        return ""

    kp.reconcile_emailidentities(
        cfg,
        cfg_dir,
        {"version": 1, "managed": {}},
        gpg_runner=gpg_with_concurrent_manual_edit,
        dry_run=False,
        prune=False,
    )

    ei = kp.KConfigFile.load(ei_path)
    assert "Identity #99" in ei.groups()
    assert ei.get("Identity #99", "Email Address") == "manual@example.org"
    uoids = {ei.get(g, "uoid") for g in ei.groups()}
    assert str(cfg.accounts[0].identity.uoid) in uoids


def test_identity_ids_checkpointed_before_emaildefaults_failure_allows_later_prune(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    with_alias = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                    "aliases": [
                        {
                            "id": "ephemeral_ident",
                            "name": "Ephemeral Identity",
                            "email": "eph-id@gmail.example",
                            "realName": "Alice",
                        }
                    ],
                }
            ],
        },
        name="edfail1.json",
    )

    real_merge = reconcile_mod._merge_kconfig_atomic
    fail_once = [True]

    def fail_on_emaildefaults(path: Path, *args: object, **kwargs: object) -> list[str]:
        if fail_once[0] and path.name == "emaildefaults":
            fail_once[0] = False
            raise OSError("simulated emaildefaults write failure")
        return real_merge(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(reconcile_mod, "_merge_kconfig_atomic", fail_on_emaildefaults)

    with pytest.raises(OSError):
        kp.provision(
            config_path=with_alias,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )

    # Confirm the alias identity was written before emaildefaults failed
    ei_before = kp.KConfigFile.load(cfg_dir / "emailidentities")
    uoids_before = {ei_before.get(g, "uoid") for g in ei_before.groups()}
    assert str(kp.stable_identity_uoid("ephemeral_ident")) in uoids_before

    # Remove the alias and run with --prune; the checkpointed identity UOID must be pruned
    without_alias = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "main",
                    "name": "Main",
                    "provider": "gmail",
                    "email": "alice@gmail.example",
                    "realName": "Alice",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="edfail2.json",
    )
    assert (
        kp.provision(
            config_path=without_alias,
            config_dir=cfg_dir,
            state_file=state_file,
            prune=True,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    ei_after = kp.KConfigFile.load(cfg_dir / "emailidentities")
    uoids_after = {ei_after.get(g, "uoid") for g in ei_after.groups()}
    assert str(kp.stable_identity_uoid("ephemeral_ident")) not in uoids_after


def test_newly_created_imap_resource_brought_online_once_and_retried_if_interrupted(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    keychain = FakeKeychainClient()

    class FlakyOnlineAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.fail_next_online = True

        def set_resource_online(self, resource_id: str, online: bool) -> None:
            if self.fail_next_online:
                self.fail_next_online = False
                raise kp.SessionNotReadyError("transient online toggle failure")
            super().set_resource_online(resource_id, online)

    akonadi = FlakyOnlineAkonadi()

    # First run creates resource, restarts it, then fails on set_resource_online -> pending_online stays True
    with pytest.raises(kp.SessionNotReadyError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
    res_id = akonadi.created[0]
    state_mid = json.loads(state_file.read_text(encoding="utf-8"))
    assert state_mid["managed"]["main"].get("pending_online") is True

    # Retry completes bringing the newly created resource online and clears pending_online
    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    assert akonadi.online_calls == [(res_id, True)]
    state_after = json.loads(state_file.read_text(encoding="utf-8"))
    assert "pending_online" not in state_after["managed"]["main"]

    # Subsequent steady-state run does NOT call set_resource_online again (respects manual Work Offline)
    akonadi.reset_counters()
    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )
        == kp.EXIT_OK
    )
    assert akonadi.online_calls == []
