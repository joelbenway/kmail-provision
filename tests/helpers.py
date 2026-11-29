# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Shared test doubles and fixture payload builders."""

from __future__ import annotations

import json
from pathlib import Path

import kmail_provision as kp


def _write_json(tmp_path: Path, data: dict, name: str = "kmail.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


class FakeAkonadiClient:
    def __init__(self, *, ready_error: Exception | None = None) -> None:
        self.ready_error = ready_error
        self.resources: dict[str, dict[str, object]] = {}
        self.counter = 0
        self.created: list[str] = []
        self.applied: list[tuple[str, dict[str, object]]] = []
        self.restarted: list[str] = []
        self.online_calls: list[tuple[str, bool]] = []
        self.removed: list[str] = []

    def is_ready(self, timeout: int = 5) -> bool:
        return self.ready_error is None

    def ensure_ready(self, wait_seconds: int) -> None:
        if self.ready_error is not None:
            raise self.ready_error

    def wait_for_resource_settings(self, resource_id: str, wait_seconds: int) -> None:
        if resource_id not in self.resources:
            raise kp.SessionNotReadyError(f"resource {resource_id} /Settings not ready")

    def list_imap_resources(self) -> list[str]:
        return list(self.resources.keys())

    def get_imap_settings(self, resource_id: str) -> dict[str, object]:
        return dict(self.resources[resource_id])

    def create_imap_resource(self, wait_seconds: int, on_created=None) -> str:
        res_id = f"akonadi_imap_resource_{self.counter}"
        self.counter += 1
        self.resources[res_id] = {
            "name": "",
            "imapServer": "",
            "imapPort": 993,
            "userName": "",
            "safety": "SSL",
            "authentication": 7,
            "intervalCheckEnabled": False,
            "intervalCheckTime": 5,
            "disconnectedModeEnabled": False,
            "useDefaultIdentity": True,
            "accountIdentity": 0,
        }
        self.created.append(res_id)
        if on_created is not None:
            on_created(res_id)
        return res_id

    def apply_imap_settings(self, resource_id: str, settings: dict[str, object]) -> None:
        self.resources[resource_id].update(settings)
        self.applied.append((resource_id, dict(settings)))

    def restart_resource(self, resource_id: str, wait_seconds: int = 30) -> None:
        self.restarted.append(resource_id)

    def set_resource_online(self, resource_id: str, online: bool) -> None:
        self.online_calls.append((resource_id, online))

    def remove_resource(self, resource_id: str) -> None:
        self.resources.pop(resource_id, None)
        self.removed.append(resource_id)

    def reset_counters(self) -> None:
        self.created.clear()
        self.applied.clear()
        self.restarted.clear()
        self.online_calls.clear()
        self.removed.clear()


class FakeKeychainClient:
    def __init__(self, *, ready_error: Exception | None = None) -> None:
        self.ready_error = ready_error
        self.secrets: dict[tuple[str, str], str] = {}
        self.writes: list[tuple[str, str, str]] = []

    def is_ready(self, timeout: int = 5) -> bool:
        return self.ready_error is None

    def ensure_ready(self, wait_seconds: int) -> None:
        if self.ready_error is not None:
            raise self.ready_error

    def wait_for_resource_settings(self, resource_id: str, wait_seconds: int) -> None:
        if resource_id not in self.resources:
            raise kp.SessionNotReadyError(f"resource {resource_id} /Settings not ready")

    def set_password(self, service: str, key: str, password: str) -> bool:
        if self.secrets.get((service, key)) == password:
            return False
        self.secrets[(service, key)] = password
        self.writes.append((service, key, password))
        return True

    def reset_counters(self) -> None:
        self.writes.clear()


def _gmail_with_aliases_payload() -> dict:
    return {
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
                "password": "s3cr 3tpa sswd 9999",
                "aliases": [
                    {
                        "id": "domain",
                        "name": "Alice (Custom Domain)",
                        "email": "alice@custom.example",
                        "realName": "Alice Example",
                    },
                    {
                        "id": "duck",
                        "name": "Alice (Duck)",
                        "email": "alt@duck.example",
                        "realName": "Alt Name",
                    },
                ],
            }
        ],
    }


def _mock_gpg_for_three_identities() -> tuple[dict[str, str], object]:
    fprs = {
        "alice@gmail.example": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "alice@custom.example": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "alt@duck.example": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
    }
    colons = "\n".join(
        [
            "sec:u:255:22:K1:1700000000:::u:::scESC:::+:::23::0:",
            f"fpr:::::::::{fprs['alice@gmail.example']}:",
            "uid:u::::1700000000::H1::Alice Example <alice@gmail.example>::::::::::0:",
            "sec:u:255:22:K2:1700000000:::u:::scESC:::+:::23::0:",
            f"fpr:::::::::{fprs['alice@custom.example']}:",
            "uid:u::::1700000000::H2::Alice Example <alice@custom.example>::::::::::0:",
            "sec:u:255:22:K3:1700000000:::u:::scESC:::+:::23::0:",
            f"fpr:::::::::{fprs['alt@duck.example']}:",
            "uid:u::::1700000000::H3::Alt Name <alt@duck.example>::::::::::0:",
        ]
    )
    return fprs, lambda _args: colons
