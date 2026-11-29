# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Shared exit codes, logger, and exception types for kmail-provision."""

from __future__ import annotations

import logging

LOG = logging.getLogger("kmail-provision")

EXIT_OK = 0
EXIT_CONFIG_ERROR = 1
EXIT_SESSION_NOT_READY = 2
EXIT_PROVISION_ERROR = 3


class ConfigError(Exception):
    """Raised when the JSON account specification is invalid."""


class SessionNotReadyError(Exception):
    """Raised when Akonadi or QtKeychain/KWallet is unavailable or locked."""


class ProvisionError(Exception):
    """Raised when a provisioning step fails."""


class GpgLookupError(Exception):
    """Raised when gpg --list-secret-keys fails transiently."""

