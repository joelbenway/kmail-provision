# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Akonadi D-Bus / akonadictl client and protocol."""

from __future__ import annotations

import math
import subprocess
import time
from collections.abc import Callable
from typing import Any, Protocol

from .exceptions import LOG, ProvisionError, SessionNotReadyError


class AkonadiProtocol(Protocol):
    def is_ready(self, timeout: int = 5) -> bool: ...
    def ensure_ready(self, wait_seconds: int) -> None: ...
    def list_imap_resources(self) -> list[str]: ...
    def get_imap_settings(self, resource_id: str) -> dict[str, Any]: ...
    def wait_for_resource_settings(self, resource_id: str, wait_seconds: int) -> None: ...
    def create_imap_resource(
        self,
        wait_seconds: int,
        on_created: Callable[[str], None] | None = None,
    ) -> str: ...
    def apply_imap_settings(self, resource_id: str, settings: dict[str, Any]) -> None: ...
    def restart_resource(self, resource_id: str, wait_seconds: int = 30) -> None: ...
    def set_resource_online(self, resource_id: str, online: bool) -> None: ...
    def remove_resource(self, resource_id: str) -> None: ...


def _run_qdbus(*args: str, timeout: int = 10) -> subprocess.CompletedProcess[str]:
    cmd = ["qdbus", *args]
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=124,
            stdout="",
            stderr=str(exc),
        )


def _parse_qdbus_bool(raw: str) -> bool:
    return raw.strip().lower() == "true"


class AkonadiClient:
    """Thin D-Bus client for Akonadi Control and akonadi_imap_resource /Settings."""

    _CONTROL = "org.freedesktop.Akonadi.Control"
    _AGENT_MGR_PATH = "/AgentManager"
    _AGENT_MGR_IFACE = "org.freedesktop.Akonadi.AgentManager"
    _IMAP_IFACE = "org.kde.Akonadi.Imap.Settings"

    def _control_ready(self, timeout: int = 10) -> bool:
        res = _run_qdbus(
            self._CONTROL,
            self._AGENT_MGR_PATH,
            f"{self._AGENT_MGR_IFACE}.agentInstances",
            timeout=timeout,
        )
        return res.returncode == 0

    def is_ready(self, timeout: int = 5) -> bool:
        """Non-mutating check for whether Akonadi Control is already running."""
        return self._control_ready(timeout=timeout)

    def ensure_ready(self, wait_seconds: int) -> None:
        deadline = time.monotonic() + max(wait_seconds, 1)
        remaining = max(1, min(10, int(deadline - time.monotonic()) + 1))
        if self._control_ready(timeout=remaining):
            return
        LOG.info("Akonadi not running; starting via akonadictl start")
        start_timeout = max(1, min(15, int(max(deadline - time.monotonic(), 1))))
        try:
            subprocess.run(
                ["akonadictl", "start"],
                capture_output=True,
                text=True,
                check=False,
                timeout=start_timeout,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            LOG.warning("akonadictl start failed or timed out: %s", exc)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            if self._control_ready(timeout=max(1, min(10, int(rem) + 1))):
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))
        raise SessionNotReadyError(
            f"Akonadi Control D-Bus service unavailable after {wait_seconds}s"
        )

    def _call_agent_mgr(self, method: str, *args: str, timeout: int = 15) -> str:
        res = _run_qdbus(
            self._CONTROL,
            self._AGENT_MGR_PATH,
            f"{self._AGENT_MGR_IFACE}.{method}",
            *args,
            timeout=timeout,
        )
        if res.returncode == 124:
            raise SessionNotReadyError(
                f"Akonadi AgentManager.{method} timed out or unavailable: {res.stderr.strip()}"
            )
        if res.returncode != 0:
            raise ProvisionError(
                f"Akonadi AgentManager.{method} failed: {res.stderr.strip()}"
            )
        return res.stdout.strip()

    def list_imap_resources(self) -> list[str]:
        out = self._call_agent_mgr("agentInstances")
        instances = [line.strip() for line in out.splitlines() if line.strip()]
        imap_ids: list[str] = []
        for inst in instances:
            atype = self._call_agent_mgr("agentInstanceType", inst)
            if atype == "akonadi_imap_resource":
                imap_ids.append(inst)
        return imap_ids

    def _get_setting(self, resource_id: str, getter: str) -> str:
        res = _run_qdbus(
            f"org.freedesktop.Akonadi.Resource.{resource_id}",
            "/Settings",
            f"{self._IMAP_IFACE}.{getter}",
        )
        if res.returncode == 124:
            raise SessionNotReadyError(
                f"Akonadi {resource_id} /Settings.{getter} timed out: {res.stderr.strip()}"
            )
        if res.returncode != 0:
            raise ProvisionError(
                f"Akonadi {resource_id} /Settings.{getter} failed: {res.stderr.strip()}"
            )
        return res.stdout.strip()

    def _set_setting(self, resource_id: str, setter: str, *args: str) -> None:
        res = _run_qdbus(
            f"org.freedesktop.Akonadi.Resource.{resource_id}",
            "/Settings",
            f"{self._IMAP_IFACE}.{setter}",
            *args,
        )
        if res.returncode == 124:
            raise SessionNotReadyError(
                f"Akonadi {resource_id} /Settings.{setter} timed out: {res.stderr.strip()}"
            )
        if res.returncode != 0:
            raise ProvisionError(
                f"Akonadi {resource_id} /Settings.{setter} failed: {res.stderr.strip()}"
            )

    def get_imap_settings(self, resource_id: str) -> dict[str, Any]:
        return {
            "name": self._get_setting(resource_id, "name"),
            "imapServer": self._get_setting(resource_id, "imapServer"),
            "imapPort": int(self._get_setting(resource_id, "imapPort") or "993"),
            "userName": self._get_setting(resource_id, "userName"),
            "safety": self._get_setting(resource_id, "safety"),
            "authentication": int(self._get_setting(resource_id, "authentication") or "7"),
            "intervalCheckEnabled": _parse_qdbus_bool(
                self._get_setting(resource_id, "intervalCheckEnabled")
            ),
            "intervalCheckTime": int(
                self._get_setting(resource_id, "intervalCheckTime") or "5"
            ),
            "disconnectedModeEnabled": _parse_qdbus_bool(
                self._get_setting(resource_id, "disconnectedModeEnabled")
            ),
            "useDefaultIdentity": _parse_qdbus_bool(
                self._get_setting(resource_id, "useDefaultIdentity")
            ),
            "accountIdentity": int(self._get_setting(resource_id, "accountIdentity") or "0"),
        }

    def wait_for_resource_settings(self, resource_id: str, wait_seconds: int) -> None:
        deadline = time.monotonic() + max(wait_seconds, 1)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            probe = _run_qdbus(
                f"org.freedesktop.Akonadi.Resource.{resource_id}",
                "/Settings",
                f"{self._IMAP_IFACE}.imapServer",
                timeout=max(1, min(10, int(rem) + 1)),
            )
            if probe.returncode == 0:
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))
        raise SessionNotReadyError(
            f"Akonadi resource {resource_id} /Settings unavailable after {wait_seconds}s"
        )

    def create_imap_resource(
        self,
        wait_seconds: int,
        on_created: Callable[[str], None] | None = None,
    ) -> str:
        res_id = self._call_agent_mgr("createAgentInstance", "akonadi_imap_resource")
        if not res_id:
            raise ProvisionError("Akonadi createAgentInstance returned empty identifier")
        if on_created is not None:
            on_created(res_id)
        self.wait_for_resource_settings(res_id, wait_seconds)
        return res_id

    def apply_imap_settings(self, resource_id: str, settings: dict[str, Any]) -> None:
        setter_map: list[tuple[str, str]] = [
            ("name", "setName"),
            ("imapServer", "setImapServer"),
            ("imapPort", "setImapPort"),
            ("userName", "setUserName"),
            ("safety", "setSafety"),
            ("authentication", "setAuthentication"),
            ("intervalCheckEnabled", "setIntervalCheckEnabled"),
            ("intervalCheckTime", "setIntervalCheckTime"),
            ("disconnectedModeEnabled", "setDisconnectedModeEnabled"),
            ("useDefaultIdentity", "setUseDefaultIdentity"),
            ("accountIdentity", "setAccountIdentity"),
        ]
        for key, setter in setter_map:
            if key not in settings:
                continue
            val = settings[key]
            if isinstance(val, bool):
                arg = "true" if val else "false"
            else:
                arg = str(val)
            self._set_setting(resource_id, setter, arg)
        self._set_setting(resource_id, "save")

    def _probe_resource_dbus_owner(
        self, resource_id: str, timeout: int = 5
    ) -> tuple[bool, str | None]:
        """Return (probe_ok, owner_or_none). Distinguishes NameHasNoOwner from probe failures."""
        res = _run_qdbus(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.GetNameOwner",
            f"org.freedesktop.Akonadi.Resource.{resource_id}",
            timeout=timeout,
        )
        if res.returncode == 0:
            owner = res.stdout.strip()
            return (True, owner) if owner else (False, None)
        combined = f"{res.stdout}\n{res.stderr}"
        if "NameHasNoOwner" in combined or "does not have an owner" in combined:
            return (True, None)
        return (False, None)

    def _get_agent_status(self, resource_id: str, timeout: int = 5) -> int | None:
        res = _run_qdbus(
            self._CONTROL,
            self._AGENT_MGR_PATH,
            f"{self._AGENT_MGR_IFACE}.agentInstanceStatus",
            resource_id,
            timeout=timeout,
        )
        if res.returncode != 0:
            return None
        raw = res.stdout.strip()
        try:
            return int(raw)
        except ValueError:
            return None

    def restart_resource(self, resource_id: str, wait_seconds: int = 30) -> None:
        # Akonadi's AgentProcessInstance::restartWhenIdle() silently ignores
        # restartAgentInstance() when status() == 1 (Running/busy). Establish a
        # reliable D-Bus owner baseline, wait until idle, and confirm a new owner.
        deadline = time.monotonic() + max(wait_seconds, 1)
        baseline_known = False
        owner_before: str | None = None
        restart_requested = False
        last_restart_at = 0.0

        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            step_timeout = max(1, min(5, math.ceil(rem)))

            if not baseline_known:
                ok_base, owner_before = self._probe_resource_dbus_owner(
                    resource_id, timeout=step_timeout
                )
                if not ok_base:
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))
                    continue
                baseline_known = True

            ok_now = False
            owner_now: str | None = None
            if restart_requested:
                ok_now, owner_now = self._probe_resource_dbus_owner(
                    resource_id, timeout=step_timeout
                )
                if ok_now:
                    if owner_before is not None:
                        if owner_now is not None and owner_now != owner_before:
                            return
                    elif owner_now is not None:
                        return

            rem_status = deadline - time.monotonic()
            if rem_status <= 0:
                break
            status = self._get_agent_status(
                resource_id, timeout=max(1, min(5, math.ceil(rem_status)))
            )
            if status != 1:
                rem_restart = deadline - time.monotonic()
                if rem_restart <= 0:
                    break
                now = time.monotonic()
                if not restart_requested or (
                    now - last_restart_at >= 1.5
                    and ok_now
                    and (owner_before is None or owner_now == owner_before)
                ):
                    self._call_agent_mgr(
                        "restartAgentInstance",
                        resource_id,
                        timeout=max(1, math.ceil(rem_restart)),
                    )
                    restart_requested = True
                    last_restart_at = time.monotonic()

            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))

        raise SessionNotReadyError(
            f"Akonadi resource {resource_id} did not restart within {wait_seconds}s"
        )

    def set_resource_online(self, resource_id: str, online: bool) -> None:
        self._call_agent_mgr(
            "setAgentInstanceOnline", resource_id, "true" if online else "false"
        )

    def remove_resource(self, resource_id: str) -> None:
        self._call_agent_mgr("removeAgentInstance", resource_id)
