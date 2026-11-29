# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""GPG secret-key fingerprint resolution."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable

from .config import GpgConfig
from .exceptions import LOG, GpgLookupError

_EMAIL_RE = re.compile(r"<([^<>]+@[^<>]+)>")
_INVALID_GPG_VALIDITY = frozenset({"r", "e", "d", "i"})


def _default_gpg_runner(args: list[str]) -> str | None:
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        LOG.warning("gpg command failed while resolving keys: %s", exc)
        return None
    if res.returncode != 0:
        LOG.warning("gpg command exited %d while resolving keys", res.returncode)
        return None
    return res.stdout


def resolve_gpg_fingerprint(
    email: str,
    gpg_cfg: GpgConfig | None,
    gpg_runner: Callable[[list[str]], str | None] | None = None,
) -> str | None:
    """Resolve the GPG fingerprint to bind to an identity.

    Raises GpgLookupError when the gpg command itself fails transiently so callers
    preserve existing bindings instead of clearing them.
    """
    if gpg_cfg is None or not gpg_cfg.enable:
        return None
    if gpg_cfg.key != "auto":
        return gpg_cfg.key.upper()

    runner = gpg_runner or _default_gpg_runner
    output = runner(["gpg", "--list-secret-keys", "--with-colons"])
    if output is None:
        raise GpgLookupError("gpg --list-secret-keys failed")
    if not output:
        return None

    target = email.strip().lower()
    matched_fprs: list[str] = []

    current_sec_valid = False
    current_primary_fpr: str | None = None
    in_subkey = False
    current_matched = False

    for line in output.splitlines():
        fields = line.split(":")
        if not fields:
            continue
        rec = fields[0]
        if rec == "sec":
            validity = fields[1] if len(fields) > 1 else ""
            current_sec_valid = validity not in _INVALID_GPG_VALIDITY
            current_primary_fpr = None
            in_subkey = False
            current_matched = False
        elif rec == "ssb":
            in_subkey = True
        elif rec == "fpr" and not in_subkey and current_primary_fpr is None:
            if len(fields) > 9 and fields[9]:
                current_primary_fpr = fields[9].strip().upper()
        elif rec == "uid" and current_sec_valid and current_primary_fpr and not current_matched:
            uid_validity = fields[1] if len(fields) > 1 else ""
            if uid_validity in _INVALID_GPG_VALIDITY:
                continue
            uid_text = fields[9] if len(fields) > 9 else ""
            match = _EMAIL_RE.search(uid_text)
            uid_email = match.group(1).strip().lower() if match else uid_text.strip().lower()
            if uid_email == target:
                matched_fprs.append(current_primary_fpr)
                current_matched = True

    if len(matched_fprs) == 1:
        return matched_fprs[0]
    if len(matched_fprs) > 1:
        LOG.warning(
            "Multiple (%d) valid GPG secret keys match %s; skipping auto-bind (set gpg.key explicitly)",
            len(matched_fprs),
            email,
        )
    return None
