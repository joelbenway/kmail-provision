# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Command-line interface for kmail-provision."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .exceptions import (
    EXIT_CONFIG_ERROR,
    EXIT_PROVISION_ERROR,
    EXIT_SESSION_NOT_READY,
    ConfigError,
    ProvisionError,
    SessionNotReadyError,
)
from .reconcile import provision, status


def _default_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg)
    return Path.home() / ".config"


def _default_state_file() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "kmail-provision" / "state.json"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kmail-provision",
        description="Idempotently provision KMail/Akonadi/QtKeychain accounts from JSON.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to decrypted KMail JSON configuration (e.g. /run/agenix/joel-kmail.json)",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="KDE config directory (default: $XDG_CONFIG_HOME or ~/.config)",
    )
    parser.add_argument(
        "--state-file",
        type=Path,
        default=None,
        help="Managed ID state manifest path (default: ~/.local/share/kmail-provision/state.json)",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Show non-mutating status of managed KMail accounts without starting Akonadi",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned operations with secrets redacted without making changes",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Remove previously managed accounts no longer present in config",
    )
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=30,
        help="Seconds to wait for Akonadi and Secret Service/KWallet readiness (default: 30)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    config_dir = args.config_dir or _default_config_dir()
    state_file = args.state_file or _default_state_file()

    if not args.status and args.config is None:
        parser.error("--config is required unless --status is specified")

    try:
        if args.status:
            return status(
                config_path=args.config,
                config_dir=config_dir,
                state_file=state_file,
            )
        return provision(
            config_path=args.config,
            config_dir=config_dir,
            state_file=state_file,
            dry_run=args.dry_run,
            prune=args.prune,
            wait_seconds=args.wait_seconds,
        )
    except ConfigError as exc:
        print(f"kmail-provision config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except SessionNotReadyError as exc:
        print(f"kmail-provision session not ready: {exc}", file=sys.stderr)
        return EXIT_SESSION_NOT_READY
    except ProvisionError as exc:
        print(f"kmail-provision error: {exc}", file=sys.stderr)
        return EXIT_PROVISION_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
