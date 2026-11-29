# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Idempotent declarative KMail provisioner for KDE Plasma 6 / Akonadi / QtKeychain."""

from __future__ import annotations

__version__ = "0.1.0"

from .akonadi import AkonadiClient, AkonadiProtocol
from .config import (
    IMAP_AUTH_ENUM,
    VALID_IMAP_AUTH,
    VALID_IMAP_SAFETY,
    VALID_PROVIDERS,
    VALID_SMTP_AUTH,
    VALID_SMTP_ENCRYPTION,
    AccountSpec,
    GpgConfig,
    IdentitySpec,
    ImapConfig,
    ProvisionConfig,
    SmtpConfig,
    load_config,
    stable_identity_uoid,
    stable_transport_id,
)
from .exceptions import (
    EXIT_CONFIG_ERROR,
    EXIT_OK,
    EXIT_PROVISION_ERROR,
    EXIT_SESSION_NOT_READY,
    ConfigError,
    GpgLookupError,
    ProvisionError,
    SessionNotReadyError,
)
from .gpg import resolve_gpg_fingerprint
from .kconfig import KConfigFile
from .keychain import KeychainClient, KeychainProtocol
from .reconcile import (
    provision,
    reconcile_emailidentities,
    reconcile_imap_resources,
    reconcile_mailtransports,
    status,
)
from .state import StateStore

__all__ = [
    "EXIT_CONFIG_ERROR",
    "EXIT_OK",
    "EXIT_PROVISION_ERROR",
    "EXIT_SESSION_NOT_READY",
    "IMAP_AUTH_ENUM",
    "VALID_IMAP_AUTH",
    "VALID_IMAP_SAFETY",
    "VALID_PROVIDERS",
    "VALID_SMTP_AUTH",
    "VALID_SMTP_ENCRYPTION",
    "AccountSpec",
    "AkonadiClient",
    "AkonadiProtocol",
    "ConfigError",
    "GpgConfig",
    "GpgLookupError",
    "IdentitySpec",
    "ImapConfig",
    "KConfigFile",
    "KeychainClient",
    "KeychainProtocol",
    "ProvisionConfig",
    "ProvisionError",
    "SessionNotReadyError",
    "SmtpConfig",
    "StateStore",
    "__version__",
    "load_config",
    "provision",
    "reconcile_emailidentities",
    "reconcile_imap_resources",
    "reconcile_mailtransports",
    "resolve_gpg_fingerprint",
    "stable_identity_uoid",
    "stable_transport_id",
    "status",
]
