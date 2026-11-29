# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Qt6Keychain / KWallet / Secret Service client and protocol."""

from __future__ import annotations

import os
import subprocess
import time
from typing import Protocol

from .akonadi import _run_qdbus
from .exceptions import ProvisionError, SessionNotReadyError


class KeychainProtocol(Protocol):
    def ensure_ready(self, wait_seconds: int) -> None: ...
    def set_password(self, service: str, key: str, password: str) -> bool: ...


class KeychainClient:
    """QtKeychain adapter invoking kmail-keychain-set with password passed strictly via stdin."""

    def __init__(self, helper_bin: str = "kmail-keychain-set") -> None:
        self._helper_bin = helper_bin

    @staticmethod
    def _prefer_kwallet() -> bool:
        backend = os.environ.get("QTKEYCHAIN_BACKEND", "").strip().lower()
        if backend == "kwallet":
            return True
        if backend in ("secretservice", "libsecret", "gnome"):
            return False
        if os.environ.get("KDE_FULL_SESSION"):
            return True
        desktop = os.environ.get("XDG_CURRENT_DESKTOP", "").upper()
        return "KDE" in desktop

    @classmethod
    def _kwallet_ready(cls, timeout: int = 10) -> tuple[bool, bool]:
        """Return (kwallet_service_present, network_wallet_is_open)."""
        wallet = _run_qdbus(
            "org.kde.kwalletd6",
            "/modules/kwalletd6",
            "org.kde.KWallet.networkWallet",
            timeout=timeout,
        )
        wallet_name = wallet.stdout.strip()
        if wallet.returncode != 0 or not wallet_name:
            return False, False
        opened = _run_qdbus(
            "org.kde.kwalletd6",
            "/modules/kwalletd6",
            "org.kde.KWallet.isOpen",
            wallet_name,
            timeout=timeout,
        )
        return True, (opened.returncode == 0 and opened.stdout.strip().lower() == "true")

    @staticmethod
    def _freedesktop_secrets_ready(timeout: int = 10) -> bool:
        locked = _run_qdbus(
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets/aliases/default",
            "org.freedesktop.DBus.Properties.Get",
            "org.freedesktop.Secret.Collection",
            "Locked",
            timeout=timeout,
        )
        return locked.returncode == 0 and locked.stdout.strip().lower() == "false"

    @classmethod
    def _secret_service_ready(cls, timeout: int = 10) -> bool:
        if cls._prefer_kwallet():
            present, is_open = cls._kwallet_ready(timeout=timeout)
            if present:
                return is_open
            return cls._freedesktop_secrets_ready(timeout=timeout)
        if cls._freedesktop_secrets_ready(timeout=timeout):
            return True
        _, is_open = cls._kwallet_ready(timeout=timeout)
        return is_open

    def ensure_ready(self, wait_seconds: int) -> None:
        deadline = time.monotonic() + max(wait_seconds, 1)
        while True:
            rem = deadline - time.monotonic()
            if self._secret_service_ready(timeout=max(1, min(10, int(max(rem, 1))))):
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))
        raise SessionNotReadyError(
            f"Secret Service / KWallet locked or unavailable after {wait_seconds}s"
        )

    def set_password(self, service: str, key: str, password: str) -> bool:
        try:
            res = subprocess.run(
                [self._helper_bin, service, key],
                input=password,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise SessionNotReadyError(
                f"Keychain helper timed out or unavailable for ({service}, {key}): {type(exc).__name__}"
            ) from exc
        if res.returncode == 3:
            err = res.stderr.strip() or "keychain backend unavailable or locked"
            raise SessionNotReadyError(
                f"Keychain unavailable for ({service}, {key}): {err}"
            )
        if res.returncode != 0:
            err = res.stderr.strip() or f"exit status {res.returncode}"
            raise ProvisionError(f"kmail-keychain-set failed for ({service}, {key}): {err}")
        return res.stdout.strip() == "updated"
