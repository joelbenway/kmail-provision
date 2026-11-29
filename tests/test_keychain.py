# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_keychain.py)."""

from __future__ import annotations

import subprocess
import time

import pytest

import kmail_provision as kp


def test_keychain_client_locked_wallet_polls_and_times_out_with_session_not_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("KDE_FULL_SESSION", raising=False)
    monkeypatch.delenv("XDG_CURRENT_DESKTOP", raising=False)
    monkeypatch.delenv("QTKEYCHAIN_BACKEND", raising=False)
    calls: list[list[str]] = []

    def fake_run(args: list[str], **_kwargs: object) -> object:
        calls.append(args)

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        # Both D-Bus services exist, but wallet is LOCKED!
        if "Locked" in args:
            return _Res(0, "true\n")
        if any(a.endswith(".networkWallet") for a in args):
            return _Res(0, "kdewallet\n")
        if any(a.endswith(".isOpen") for a in args):
            assert args[-1] == "kdewallet", f"unexpected wallet queried: {args}"
            return _Res(0, "false\n")
        if args[:3] == ["qdbus", "org.freedesktop.secrets", "/org/freedesktop/secrets/aliases/default"]:
            return _Res(0, "/\n")
        raise AssertionError(f"unexpected subprocess call in wallet mock: {args}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    now = [0.0]

    def fake_monotonic() -> float:
        now[0] += 0.6
        return now[0]

    monkeypatch.setattr(time, "monotonic", fake_monotonic)

    client = kp.KeychainClient()
    with pytest.raises(kp.SessionNotReadyError):
        client.ensure_ready(wait_seconds=1)
    assert any("Locked" in c for c in calls)


def test_keychain_client_unlocked_and_stdin_password_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("KDE_FULL_SESSION", raising=False)
    monkeypatch.delenv("XDG_CURRENT_DESKTOP", raising=False)
    monkeypatch.delenv("QTKEYCHAIN_BACKEND", raising=False)
    captured_inputs: list[tuple[list[str], str | None]] = []

    def fake_run(args: list[str], **kwargs: object) -> object:
        captured_inputs.append((args, kwargs.get("input")))  # type: ignore[arg-type]

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if "Locked" in args:
            return _Res(0, "false\n")
        if args[0] == "kmail-keychain-set":
            if args[2] == "already":
                return _Res(0, "unchanged\n")
            if args[2] == "timeout":
                raise subprocess.TimeoutExpired(cmd=args, timeout=15)
            return _Res(0, "updated\n")
        return _Res(1, "", "unexpected")

    monkeypatch.setattr(subprocess, "run", fake_run)
    client = kp.KeychainClient()
    client.ensure_ready(wait_seconds=1)

    assert client.set_password("mailtransports", "123", "my-secret-pw") is True
    assert client.set_password("mailtransports", "already", "my-secret-pw") is False

    # Password passed strictly via stdin, never in argv
    helper_call = [c for c in captured_inputs if c[0][0] == "kmail-keychain-set"][0]
    assert "my-secret-pw" not in " ".join(helper_call[0])
    assert helper_call[1] == "my-secret-pw"

    # Timeout converts cleanly to SessionNotReadyError (never leaks password)
    with pytest.raises(kp.SessionNotReadyError) as exc_info:
        client.set_password("mailtransports", "timeout", "my-secret-pw")
    assert "my-secret-pw" not in str(exc_info.value)


def test_kde_session_readiness_requires_kwallet_open_even_if_secret_service_unlocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KDE_FULL_SESSION", "true")
    monkeypatch.delenv("QTKEYCHAIN_BACKEND", raising=False)

    def fake_run(args: list[str], **_kwargs: object) -> object:
        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if "Locked" in args:
            return _Res(0, "false\n")  # Secret Service unlocked
        if any("networkWallet" in a for a in args):
            return _Res(0, "kdewallet\n")
        if any("isOpen" in a for a in args):
            return _Res(0, "false\n")  # KWallet still locked!
        return _Res(1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    now = [0.0]
    monkeypatch.setattr(
        time, "monotonic", lambda: (now.__setitem__(0, now[0] + 0.6) or now[0])
    )

    client = kp.KeychainClient()
    with pytest.raises(kp.SessionNotReadyError):
        client.ensure_ready(wait_seconds=1)


def test_keychain_client_distinguishes_permanent_vs_retryable_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(args: list[str], **_kwargs: object) -> object:
        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if args[2] == "retryable":
            return _Res(3, "", "kmail-keychain-set: backend unavailable")
        return _Res(1, "", "kmail-keychain-set: keychain permanent error")

    monkeypatch.setattr(subprocess, "run", fake_run)
    client = kp.KeychainClient()
    with pytest.raises(kp.SessionNotReadyError):
        client.set_password("mailtransports", "retryable", "pw")
    with pytest.raises(kp.ProvisionError):
        client.set_password("mailtransports", "perm", "pw")


def test_kwallet_readiness_probes_network_wallet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KDE_FULL_SESSION", "true")
    monkeypatch.delenv("QTKEYCHAIN_BACKEND", raising=False)
    calls: list[list[str]] = []

    def fake_run(args: list[str], **_kwargs: object) -> object:
        calls.append(args)

        class _Res:
            def __init__(self, rc: int, out: str = "", err: str = "") -> None:
                self.returncode = rc
                self.stdout = out
                self.stderr = err

        if any("networkWallet" in a for a in args):
            return _Res(0, "kdewallet\n")
        if any("isOpen" in a for a in args):
            return _Res(0, "true\n")
        return _Res(1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    kp.KeychainClient().ensure_ready(wait_seconds=1)
    assert any("networkWallet" in a for c in calls for a in c)
    assert not any("localWallet" in a for c in calls for a in c)
