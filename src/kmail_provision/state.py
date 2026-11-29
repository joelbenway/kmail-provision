# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Managed ID manifest storage (mode 0600, no secrets)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .exceptions import LOG


class StateStore:
    """Persists managed account/resource/transport/identity IDs (mode 0600, zero secrets)."""

    @staticmethod
    def load(path: Path) -> dict[str, Any]:
        if not path.exists():
            return {"version": 1, "managed": {}}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            LOG.warning("State file %s unreadable (%s); starting fresh", path, exc)
            return {"version": 1, "managed": {}}
        if not isinstance(data, dict) or not isinstance(data.get("managed"), dict):
            return {"version": 1, "managed": {}}
        return data

    @staticmethod
    def save(path: Path, state: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
