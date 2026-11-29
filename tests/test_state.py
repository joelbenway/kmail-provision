# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Unit tests (test_state.py)."""

from __future__ import annotations

from pathlib import Path

import kmail_provision as kp
from tests.helpers import (
    FakeAkonadiClient,
    FakeKeychainClient,
    _gmail_with_aliases_payload,
    _mock_gpg_for_three_identities,
    _write_json,
)


def test_state_file_contains_no_passwords_and_has_0600_mode(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    state_file = tmp_path / "state.json"
    cfg_path = _write_json(tmp_path, _gmail_with_aliases_payload())
    _, gpg_runner = _mock_gpg_for_three_identities()

    kp.provision(
        config_path=cfg_path,
        config_dir=cfg_dir,
        state_file=state_file,
        akonadi=FakeAkonadiClient(),
        keychain=FakeKeychainClient(),
        gpg_runner=gpg_runner,
    )

    assert (state_file.stat().st_mode & 0o777) == 0o600
    raw = state_file.read_text(encoding="utf-8")
    assert "s3cr" not in raw
    assert "3tpa" not in raw
    assert "alice@gmail.example" not in raw


def test_state_store_load_missing_and_corrupt_returns_empty_manifest(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.json"
    assert kp.StateStore.load(missing) == {"version": 1, "managed": {}}

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    assert kp.StateStore.load(corrupt) == {"version": 1, "managed": {}}

    wrong_shape = tmp_path / "wrong.json"
    wrong_shape.write_text('{"version": 1, "managed": []}', encoding="utf-8")
    assert kp.StateStore.load(wrong_shape) == {"version": 1, "managed": {}}

    saved = tmp_path / "nested" / "state.json"
    kp.StateStore.save(saved, {"version": 1, "managed": {"acc": {"transport_id": 42}}})
    assert (saved.stat().st_mode & 0o777) == 0o600
    assert kp.StateStore.load(saved) == {"version": 1, "managed": {"acc": {"transport_id": 42}}}
