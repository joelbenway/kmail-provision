# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_integration.py)."""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

import pytest

import kmail_provision as kp
from kmail_provision import cli as cli_mod
from kmail_provision import reconcile as reconcile_mod
from tests.helpers import (
    FakeAkonadiClient,
    FakeKeychainClient,
    _gmail_with_aliases_payload,
    _mock_gpg_for_three_identities,
    _write_json,
)


def test_provision_second_run_is_strict_noop(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    _, gpg_runner = _mock_gpg_for_three_identities()
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=gpg_runner,
        )
        == kp.EXIT_OK
    )

    akonadi.reset_counters()
    keychain.reset_counters()

    assert (
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=gpg_runner,
        )
        == kp.EXIT_OK
    )

    assert akonadi.created == []
    assert akonadi.applied == []
    assert akonadi.restarted == []
    assert keychain.writes == []


def test_provision_recovers_when_state_file_missing_or_resource_deleted(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    _, gpg_runner = _mock_gpg_for_three_identities()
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
    original_res_id = akonadi.created[0]

    # Subcase A: state.json deleted -> fallback match by (imapServer, userName)
    state_file.unlink()
    akonadi.reset_counters()
    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=gpg_runner,
    )
    assert akonadi.created == []
    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert state["managed"]["main"]["resource_id"] == original_res_id

    # Subcase B: IMAP resource manually deleted in KMail -> recreated cleanly
    akonadi.resources.pop(original_res_id)
    akonadi.reset_counters()
    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=gpg_runner,
    )
    assert len(akonadi.created) == 1
    assert akonadi.created[0] != original_res_id
    state2 = json.loads(state_file.read_text(encoding="utf-8"))
    assert state2["managed"]["main"]["resource_id"] == akonadi.created[0]


def test_dry_run_makes_no_mutations_and_redacts_passwords(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    _, gpg_runner = _mock_gpg_for_three_identities()
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    with caplog.at_level(logging.DEBUG):
        rc = kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            dry_run=True,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=gpg_runner,
        )

    assert rc == kp.EXIT_OK
    assert list(cfg_dir.iterdir()) == []
    assert not state_file.exists()
    assert akonadi.created == []
    assert akonadi.applied == []
    assert keychain.writes == []

    captured = capsys.readouterr()
    combined = captured.out + captured.err + "\n".join(r.getMessage() for r in caplog.records)
    assert "s3cr" not in combined
    assert "3tpa" not in combined
    assert "s3cr3tpassw" not in combined


def test_prune_removes_only_managed_entries(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"

    # Seed unmanaged transport, identity, and IMAP resource
    (cfg_dir / "mailtransports").write_text(
        "[General]\ndefault=777\n\n[Transport 777]\nid=777\nhost=smtp.unmanaged.example\n",
        encoding="utf-8",
    )
    (cfg_dir / "emailidentities").write_text(
        "[General]\nDefault Identity=777777\n\n"
        "[Identity #0]\nEmail Address=keep@unmanaged.example\nIdentity=Keep\nuoid=777777\n",
        encoding="utf-8",
    )
    akonadi = FakeAkonadiClient()
    akonadi.resources["akonadi_imap_resource_99"] = {
        "name": "Unmanaged IMAP",
        "imapServer": "imap.unmanaged.example",
        "userName": "keep@unmanaged.example",
    }
    keychain = FakeKeychainClient()

    two_accounts = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "one",
                    "name": "One",
                    "provider": "gmail",
                    "email": "one@example.com",
                    "realName": "One",
                    "password": "aaaa bbbb cccc dddd",
                },
                {
                    "id": "two",
                    "name": "Two",
                    "provider": "gmail",
                    "email": "two@example.com",
                    "realName": "Two",
                    "password": "eeee ffff gggg hhhh",
                },
            ],
        },
        name="two.json",
    )
    kp.provision(
        config_path=two_accounts,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    res_two = json.loads(state_file.read_text(encoding="utf-8"))["managed"]["two"]["resource_id"]

    one_account = _write_json(
        tmp_path,
        {
            "version": 1,
            "accounts": [
                {
                    "id": "one",
                    "name": "One",
                    "provider": "gmail",
                    "email": "one@example.com",
                    "realName": "One",
                    "password": "aaaa bbbb cccc dddd",
                }
            ],
        },
        name="one.json",
    )
    kp.provision(
        config_path=one_account,
        config_dir=cfg_dir,
        state_file=state_file,
        prune=True,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )

    assert res_two in akonadi.removed
    assert "akonadi_imap_resource_99" in akonadi.resources
    mt = kp.KConfigFile.load(cfg_dir / "mailtransports")
    assert f"Transport {kp.stable_transport_id('two')}" not in mt.groups()
    assert "Transport 777" in mt.groups()
    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    uoids = {ei.get(g, "uoid") for g in ei.groups() if g.startswith("Identity #")}
    assert str(kp.stable_identity_uoid("two")) not in uoids
    assert "777777" in uoids
    assert str(kp.stable_identity_uoid("one")) in uoids


def test_session_not_ready_returns_exit_code_2_without_mutating_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())

    monkeypatch.setattr(
        reconcile_mod,
        "KeychainClient",
        lambda: FakeKeychainClient(ready_error=kp.SessionNotReadyError("wallet locked")),
    )
    monkeypatch.setattr(reconcile_mod, "AkonadiClient", lambda: FakeAkonadiClient())

    rc = cli_mod.main(
        [
            "--config",
            str(cfg_path),
            "--config-dir",
            str(cfg_dir),
            "--state-file",
            str(state_file),
            "--wait-seconds",
            "1",
        ]
    )
    assert rc == kp.EXIT_SESSION_NOT_READY
    assert not state_file.exists()
    assert list(cfg_dir.iterdir()) == []
    captured = capsys.readouterr()
    assert "s3cr" not in (captured.out + captured.err)


def test_non_prune_run_preserves_removed_entries_in_state_for_later_prune(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    akonadi = FakeAkonadiClient()
    keychain = FakeKeychainClient()

    two_payload = {
        "version": 1,
        "accounts": [
            {
                "id": "one",
                "name": "One",
                "provider": "gmail",
                "email": "one@example.com",
                "realName": "One",
                "password": "aaaa bbbb cccc dddd",
                "aliases": [
                    {
                        "id": "alias_smtp",
                        "name": "Alias With SMTP",
                        "email": "alias@custom.example",
                        "realName": "Alias",
                        "smtp": {
                            "host": "smtp.custom.example",
                            "port": 465,
                            "username": "alias@custom.example",
                            "password": "alias-secret",
                        },
                    }
                ],
            },
            {
                "id": "two",
                "name": "Two",
                "provider": "gmail",
                "email": "two@example.com",
                "realName": "Two",
                "password": "eeee ffff gggg hhhh",
            },
        ],
    }
    p_two = _write_json(tmp_path, two_payload, name="two.json")
    kp.provision(
        config_path=p_two,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    res_two = json.loads(state_file.read_text(encoding="utf-8"))["managed"]["two"]["resource_id"]

    # Remove account 'two' and alias 'alias_smtp', run WITHOUT prune first (like PathChanged auto-run)
    one_payload = {
        "version": 1,
        "accounts": [
            {
                "id": "one",
                "name": "One",
                "provider": "gmail",
                "email": "one@example.com",
                "realName": "One",
                "password": "aaaa bbbb cccc dddd",
            }
        ],
    }
    p_one = _write_json(tmp_path, one_payload, name="one.json")
    kp.provision(
        config_path=p_one,
        config_dir=cfg_dir,
        state_file=state_file,
        prune=False,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )

    # State must still remember unpruned account 'two' and alias 'alias_smtp'
    mid_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert "two" in mid_state["managed"]
    assert "alias_smtp" in mid_state["managed"]["one"]["aliases"]

    # Dry-run with --prune must NOT remove anything
    kp.provision(
        config_path=p_one,
        config_dir=cfg_dir,
        state_file=state_file,
        dry_run=True,
        prune=True,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    assert res_two in akonadi.resources

    # Subsequent real --prune run must now clean up both 'two' and 'alias_smtp' transport + identity
    kp.provision(
        config_path=p_one,
        config_dir=cfg_dir,
        state_file=state_file,
        prune=True,
        akonadi=akonadi,
        keychain=keychain,
        gpg_runner=lambda _a: "",
    )
    assert res_two not in akonadi.resources
    mt = kp.KConfigFile.load(cfg_dir / "mailtransports")
    assert f"Transport {kp.stable_transport_id('two')}" not in mt.groups()
    assert f"Transport {kp.stable_transport_id('alias_smtp')}" not in mt.groups()
    ei = kp.KConfigFile.load(cfg_dir / "emailidentities")
    uoids = {ei.get(g, "uoid") for g in ei.groups() if g.startswith("Identity #")}
    assert str(kp.stable_identity_uoid("two")) not in uoids
    assert str(kp.stable_identity_uoid("alias_smtp")) not in uoids
    final_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert "two" not in final_state["managed"]
    assert "alias_smtp" not in final_state["managed"]["one"]["aliases"]


def test_dry_run_does_not_start_akonadi_when_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())

    akonadictl_called = False

    def fake_run(args: list[str], **_kwargs: object) -> object:
        nonlocal akonadictl_called

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if args[0] == "akonadictl":
            akonadictl_called = True
            return _Res(0)
        if "Locked" in args:
            return _Res(0, "false\n")
        if "localWallet" in args:
            return _Res(0, "kdewallet\n")
        if "isOpen" in args:
            return _Res(0, "true\n")
        return _Res(1, "", "Service not found")

    monkeypatch.setattr(subprocess, "run", fake_run)

    rc = kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        dry_run=True,
        wait_seconds=1,
        gpg_runner=lambda _a: "",
    )
    assert rc == kp.EXIT_OK
    assert akonadictl_called is False
    out = capsys.readouterr().out
    assert "Akonadi is not running" in out


def test_dry_run_proceeds_when_wallet_is_locked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())

    locked_kc = FakeKeychainClient(ready_error=kp.SessionNotReadyError("wallet locked"))
    rc = kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        dry_run=True,
        akonadi=FakeAkonadiClient(),
        keychain=locked_kc,
        gpg_runner=lambda _a: "",
    )
    assert rc == kp.EXIT_OK
    out = capsys.readouterr().out
    assert "mailtransports" in out


def test_config_reloaded_under_lock_picks_up_rotated_secret(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    akonadi = FakeAkonadiClient()

    class RotateDuringEnsureReadyKeychain(FakeKeychainClient):
        def ensure_ready(self, wait_seconds: int) -> None:
            rotated = _gmail_with_aliases_payload()
            rotated["accounts"][0]["password"] = "rota tedp assw 0000"
            cfg_path.write_text(json.dumps(rotated), encoding="utf-8")

    keychain = RotateDuringEnsureReadyKeychain()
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
    res_id = akonadi.created[0]
    assert keychain.secrets[("imap", f"{res_id}rc")] == "rotatedpassw0000"


def test_dry_run_never_calls_ensure_ready_when_adapter_lacks_is_ready(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())

    class NoProbeAkonadi:
        def __init__(self) -> None:
            self.ensure_called = False

        def ensure_ready(self, wait_seconds: int) -> None:
            self.ensure_called = True
            raise AssertionError("ensure_ready must never be called during dry-run")

    akonadi = NoProbeAkonadi()
    rc = kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        dry_run=True,
        akonadi=akonadi,  # type: ignore[arg-type]
        keychain=FakeKeychainClient(),
        gpg_runner=lambda _a: "",
    )
    assert rc == kp.EXIT_OK
    assert akonadi.ensure_called is False
    assert "skipping live IMAP diff" in capsys.readouterr().out


def test_mid_run_config_change_triggers_immediate_reconcile_pass(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    akonadi = FakeAkonadiClient()

    class MutateConfigDuringImapWriteKeychain(FakeKeychainClient):
        def __init__(self) -> None:
            super().__init__()
            self.mutated = False

        def set_password(self, service: str, key: str, password: str) -> bool:
            changed = super().set_password(service, key, password)
            if service == "imap" and not self.mutated:
                self.mutated = True
                updated = _gmail_with_aliases_payload()
                updated["accounts"][0]["password"] = "midr unpw 9999 8888"
                cfg_path.write_text(json.dumps(updated), encoding="utf-8")
            return changed

    keychain = MutateConfigDuringImapWriteKeychain()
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
    res_id = akonadi.created[0]
    assert keychain.secrets[("imap", f"{res_id}rc")] == "midrunpw99998888"


def test_exhausting_mid_run_config_reconcile_passes_raises_provision_error(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    akonadi = FakeAkonadiClient()

    class AlwaysMutateConfigKeychain(FakeKeychainClient):
        def __init__(self) -> None:
            super().__init__()
            self.seq = 0

        def set_password(self, service: str, key: str, password: str) -> bool:
            changed = super().set_password(service, key, password)
            if service == "imap":
                self.seq += 1
                updated = _gmail_with_aliases_payload()
                updated["accounts"][0]["password"] = f"pass {self.seq:04d} abcd efgh"
                cfg_path.write_text(json.dumps(updated), encoding="utf-8")
            return changed

    keychain = AlwaysMutateConfigKeychain()
    with pytest.raises(kp.ProvisionError, match="changed"):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli_mod.main(["--version"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert f"kmail-provision {kp.__version__}" in out


def test_cli_requires_config_without_status(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli_mod.main([])
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "--config is required" in err


def test_status_reports_managed_state_without_mutating_or_starting_akonadi(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    _, gpg_runner = _mock_gpg_for_three_identities()

    akonadi = FakeAkonadiClient()
    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=akonadi,
        keychain=FakeKeychainClient(),
        gpg_runner=gpg_runner,
    )
    capsys.readouterr()

    state_before = state_file.read_text(encoding="utf-8")

    class StoppedAkonadi(FakeAkonadiClient):
        def is_ready(self, timeout: int = 5) -> bool:
            return False

        def ensure_ready(self, wait_seconds: int) -> None:
            raise AssertionError("status must never start Akonadi")

    monkeypatch.setattr(reconcile_mod, "AkonadiClient", StoppedAkonadi)
    rc = cli_mod.main(
        [
            "--status",
            "--config-dir",
            str(cfg_dir),
            "--state-file",
            str(state_file),
        ]
    )
    assert rc == kp.EXIT_OK
    assert state_file.read_text(encoding="utf-8") == state_before

    out = capsys.readouterr().out
    assert "akonadi: stopped" in out
    assert "managed_accounts: 1" in out
    assert "main:" in out
    assert "alias domain:" in out
    assert "alias duck:" in out
    assert "unverified" in out


def test_status_with_config_reports_pending_and_prunable_entries_without_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    kp.StateStore.save(
        state_file,
        {
            "version": 1,
            "managed": {
                "stale-account": {"transport_id": 123456, "identity_uoid": 654321},
            },
        },
    )
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())

    monkeypatch.setattr(reconcile_mod, "AkonadiClient", FakeAkonadiClient)
    rc = cli_mod.main(
        [
            "--status",
            "--config",
            str(cfg_path),
            "--config-dir",
            str(cfg_dir),
            "--state-file",
            str(state_file),
        ]
    )
    assert rc == kp.EXIT_OK
    out = capsys.readouterr().out
    assert "akonadi: running" in out
    assert "declared_entries: 3" in out
    assert "pending_provision: main, domain, duck" in out
    assert "prunable_entries: stale-account" in out
    assert "s3cr" not in out
    assert "3tpa" not in out
