# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_akonadi.py)."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

import kmail_provision as kp
from tests.helpers import (
    FakeAkonadiClient,
    FakeKeychainClient,
    _gmail_with_aliases_payload,
    _write_json,
)


def test_akonadi_client_qdbus_operations_and_timeout_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_calls: list[list[str]] = []

    def fake_run(args: list[str], **_kwargs: object) -> object:
        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if args[0] == "qdbus":
            if args[-1].endswith(".agentInstances"):
                return _Res(0, "akonadi_imap_resource_0\nakonadi_maildir_resource_0\n")
            if args[-2].endswith(".agentInstanceType"):
                return _Res(
                    0,
                    "akonadi_imap_resource\n"
                    if args[-1] == "akonadi_imap_resource_0"
                    else "akonadi_maildir_resource\n",
                )
            if ".imapServer" in args[-1]:
                return _Res(0, "imap.gmail.com\n")
            if ".imapPort" in args[-1]:
                return _Res(0, "993\n")
            if ".userName" in args[-1]:
                return _Res(0, "alice@example.com\n")
            if ".safety" in args[-1]:
                return _Res(0, "SSL\n")
            if ".authentication" in args[-1]:
                return _Res(0, "1\n")
            if ".intervalCheckEnabled" in args[-1]:
                return _Res(0, "true\n")
            if ".intervalCheckTime" in args[-1]:
                return _Res(0, "5\n")
            if ".disconnectedModeEnabled" in args[-1]:
                return _Res(0, "true\n")
            if ".useDefaultIdentity" in args[-1]:
                return _Res(0, "false\n")
            if ".accountIdentity" in args[-1]:
                return _Res(0, "123456\n")
            if ".name" in args[-1]:
                return _Res(0, "Personal\n")
            set_calls.append(args)
            return _Res(0, "")
        return _Res(0, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    client = kp.AkonadiClient()
    client.ensure_ready(wait_seconds=1)
    assert client.list_imap_resources() == ["akonadi_imap_resource_0"]
    settings = client.get_imap_settings("akonadi_imap_resource_0")
    assert settings["imapServer"] == "imap.gmail.com"
    assert settings["imapPort"] == 993
    assert settings["authentication"] == 1
    assert settings["intervalCheckEnabled"] is True

    client.apply_imap_settings(
        "akonadi_imap_resource_0",
        {"imapServer": "imap.gmail.com", "imapPort": 993, "useDefaultIdentity": False},
    )
    assert any(c[-1].endswith(".save") for c in set_calls)

    # Timeout during qdbus ensure_ready raises SessionNotReadyError cleanly
    def raise_timeout(args: list[str], **_kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd=args, timeout=10)

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    now = [0.0]
    monkeypatch.setattr(
        time, "monotonic", lambda: (now.__setitem__(0, now[0] + 1.0) or now[0])
    )
    with pytest.raises(kp.SessionNotReadyError):
        client.ensure_ready(wait_seconds=1)


def test_akonadi_restart_waits_for_idle_and_confirms_new_dbus_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    statuses = [1, 1, 0, 0]  # Running (busy) twice, then Idle
    owners = [":1.10", ":1.10", ":1.20"]
    last_status: list[int | None] = [None]
    observed_owners: list[str] = []
    restart_calls = 0

    def fake_run(args: list[str], **_kwargs: object) -> object:
        nonlocal restart_calls

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any(a.endswith(".GetNameOwner") for a in args):
            val = owners.pop(0) if len(owners) > 1 else owners[0]
            observed_owners.append(val)
            return _Res(0, f"{val}\n")
        if any(a.endswith(".agentInstanceStatus") for a in args):
            val = statuses.pop(0) if len(statuses) > 1 else statuses[0]
            last_status[0] = val
            return _Res(0, f"{val}\n")
        if any(a.endswith(".restartAgentInstance") for a in args):
            # Must only be invoked after the mock actually returned Idle (0)
            assert last_status[0] == 0
            restart_calls += 1
            return _Res(0, "")
        raise AssertionError(f"unexpected qdbus call: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    now = [0.0]
    monkeypatch.setattr(
        time, "monotonic", lambda: (now.__setitem__(0, now[0] + 0.2) or now[0])
    )

    client = kp.AkonadiClient()
    client.restart_resource("akonadi_imap_resource_0", wait_seconds=5)
    assert restart_calls == 1
    assert ":1.20" in observed_owners


def test_akonadi_restart_busy_timeout_raises_session_not_ready_and_keeps_pending_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) Direct AkonadiClient test: stays Running (1) past wait_seconds -> SessionNotReadyError
    restart_calls = 0

    def fake_run(args: list[str], **_kwargs: object) -> object:
        nonlocal restart_calls

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any(a.endswith(".GetNameOwner") for a in args):
            return _Res(0, ":1.10\n")
        if any(a.endswith(".agentInstanceStatus") for a in args):
            return _Res(0, "1\n")  # Continuously busy
        if any(a.endswith(".restartAgentInstance") for a in args):
            restart_calls += 1
            return _Res(0, "")
        raise AssertionError(f"unexpected qdbus call: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    now = [0.0]
    monkeypatch.setattr(
        time, "monotonic", lambda: (now.__setitem__(0, now[0] + 0.6) or now[0])
    )

    client = kp.AkonadiClient()
    with pytest.raises(kp.SessionNotReadyError):
        client.restart_resource("akonadi_imap_resource_0", wait_seconds=1)
    assert restart_calls == 0

    # 2) End-to-end provision: busy restart preserves pending_restart=True for retry
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    keychain = FakeKeychainClient()

    class BusyRestartAkonadi(FakeAkonadiClient):
        def __init__(self) -> None:
            super().__init__()
            self.busy = False

        def restart_resource(self, resource_id: str, wait_seconds: int = 30) -> None:
            if self.busy:
                raise kp.SessionNotReadyError(f"{resource_id} busy")
            super().restart_resource(resource_id, wait_seconds)

    akonadi = BusyRestartAkonadi()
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

    # Rotate password while resource is busy
    rotated = _gmail_with_aliases_payload()
    rotated["accounts"][0]["password"] = "zzzy xxxw vvvu ttts"
    cfg_path.write_text(json.dumps(rotated), encoding="utf-8")
    akonadi.busy = True
    akonadi.reset_counters()

    with pytest.raises(kp.SessionNotReadyError):
        kp.provision(
            config_path=cfg_path,
            config_dir=cfg_dir,
            state_file=state_file,
            akonadi=akonadi,
            keychain=keychain,
            gpg_runner=lambda _a: "",
        )

    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert state["managed"]["main"].get("pending_restart") is True

    # Next retry succeeds once resource is idle, and clears pending_restart
    akonadi.busy = False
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
    state_after = json.loads(state_file.read_text(encoding="utf-8"))
    assert "pending_restart" not in state_after["managed"]["main"]


def test_akonadi_restart_rechecks_deadline_after_status_probe_and_caps_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) Deadline expires during agentInstanceStatus -> must NOT call restartAgentInstance
    restart_calls = 0
    now = [0.0]

    def fake_run_expired(args: list[str], **_kwargs: object) -> object:
        nonlocal restart_calls

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any(a.endswith(".GetNameOwner") for a in args):
            return _Res(0, ":1.10\n")
        if any(a.endswith(".agentInstanceStatus") for a in args):
            # Advance clock past the 2s deadline during the status probe
            now[0] += 3.0
            return _Res(0, "0\n")
        if any(a.endswith(".restartAgentInstance") for a in args):
            restart_calls += 1
            return _Res(0, "")
        raise AssertionError(f"unexpected qdbus call: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run_expired)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    client = kp.AkonadiClient()
    with pytest.raises(kp.SessionNotReadyError):
        client.restart_resource("akonadi_imap_resource_0", wait_seconds=2)
    assert restart_calls == 0

    # 2) Remaining budget is passed as timeout to restartAgentInstance (not full 15s default)
    now[0] = 0.0
    restart_timeouts: list[object] = []
    owners = [":1.10", ":1.20"]

    def fake_run_capped(args: list[str], **kwargs: object) -> object:
        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any(a.endswith(".GetNameOwner") for a in args):
            val = owners.pop(0) if len(owners) > 1 else owners[0]
            return _Res(0, f"{val}\n")
        if any(a.endswith(".agentInstanceStatus") for a in args):
            now[0] += 1.5  # 1.5s left out of 3s budget
            return _Res(0, "0\n")
        if any(a.endswith(".restartAgentInstance") for a in args):
            restart_timeouts.append(kwargs.get("timeout"))
            return _Res(0, "")
        raise AssertionError(f"unexpected qdbus call: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run_capped)
    client.restart_resource("akonadi_imap_resource_0", wait_seconds=3)
    assert len(restart_timeouts) == 1
    assert isinstance(restart_timeouts[0], int) and restart_timeouts[0] <= 2


def test_akonadi_restart_distinguishes_failed_owner_probe_from_no_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) Baseline GetNameOwner fails transiently with rc=124 -> must NOT treat as "no owner"
    #    and must NOT accept unchanged ":1.10" as a completed restart.
    owner_responses = [
        (124, "", "timeout"),
        (0, ":1.10\n", ""),
        (0, ":1.10\n", ""),
        (0, ":1.20\n", ""),
    ]
    observed: list[tuple[int, str]] = []
    restart_calls = 0

    def fake_run_retry_baseline(args: list[str], **_kwargs: object) -> object:
        nonlocal restart_calls

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any(a.endswith(".GetNameOwner") for a in args):
            rc, out, err = owner_responses.pop(0) if len(owner_responses) > 1 else owner_responses[0]
            observed.append((rc, out.strip()))
            return _Res(rc, out, err)
        if any(a.endswith(".agentInstanceStatus") for a in args):
            return _Res(0, "0\n")
        if any(a.endswith(".restartAgentInstance") for a in args):
            restart_calls += 1
            return _Res(0, "")
        raise AssertionError(f"unexpected qdbus call: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run_retry_baseline)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    now = [0.0]
    monkeypatch.setattr(
        time, "monotonic", lambda: (now.__setitem__(0, now[0] + 0.1) or now[0])
    )

    client = kp.AkonadiClient()
    client.restart_resource("akonadi_imap_resource_0", wait_seconds=5)
    assert restart_calls == 1
    assert (0, ":1.20") in observed

    # 2) Baseline GetNameOwner always fails -> raises SessionNotReadyError, never restarts
    restart_calls = 0

    def fake_run_always_fail(args: list[str], **_kwargs: object) -> object:
        nonlocal restart_calls

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any(a.endswith(".GetNameOwner") for a in args):
            return _Res(124, "", "timeout")
        if any(a.endswith(".restartAgentInstance") for a in args):
            restart_calls += 1
            return _Res(0, "")
        raise AssertionError(f"unexpected qdbus call: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run_always_fail)
    now[0] = 0.0
    monkeypatch.setattr(
        time, "monotonic", lambda: (now.__setitem__(0, now[0] + 0.6) or now[0])
    )
    with pytest.raises(kp.SessionNotReadyError):
        client.restart_resource("akonadi_imap_resource_0", wait_seconds=1)
    assert restart_calls == 0

    # 3) Explicit NameHasNoOwner IS a valid baseline (stopped resource) -> restart starts it
    no_owner_seq = [
        (2, "", "Error: org.freedesktop.DBus.Error.NameHasNoOwner\nThe name does not have an owner\n"),
        (0, ":1.30\n", ""),
    ]
    restart_calls = 0

    def fake_run_stopped(args: list[str], **_kwargs: object) -> object:
        nonlocal restart_calls

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any(a.endswith(".GetNameOwner") for a in args):
            rc, out, err = no_owner_seq.pop(0) if len(no_owner_seq) > 1 else no_owner_seq[0]
            return _Res(rc, out, err)
        if any(a.endswith(".agentInstanceStatus") for a in args):
            return _Res(0, "0\n")
        if any(a.endswith(".restartAgentInstance") for a in args):
            restart_calls += 1
            return _Res(0, "")
        raise AssertionError(f"unexpected qdbus call: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run_stopped)
    now[0] = 0.0
    monkeypatch.setattr(
        time, "monotonic", lambda: (now.__setitem__(0, now[0] + 0.1) or now[0])
    )
    client.restart_resource("akonadi_imap_resource_0", wait_seconds=5)
    assert restart_calls == 1
