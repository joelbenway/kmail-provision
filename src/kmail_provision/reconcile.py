# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Idempotent reconciliation for mailtransports, identities, and Akonadi IMAP resources."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from .akonadi import AkonadiClient, AkonadiProtocol
from .config import (
    IMAP_AUTH_ENUM,
    AccountSpec,
    IdentitySpec,
    ProvisionConfig,
    SmtpConfig,
    _load_config_with_digest,
    load_config,
)
from .exceptions import (
    EXIT_OK,
    LOG,
    GpgLookupError,
    ProvisionError,
)
from .gpg import resolve_gpg_fingerprint
from .kconfig import KConfigFile, _merge_kconfig_atomic
from .keychain import KeychainClient, KeychainProtocol
from .state import StateStore

_NUMERIC_IDENTITY_RE = re.compile(r"^Identity #(\d+)$")


def _bool_str(val: bool) -> str:
    return "true" if val else "false"


def _iter_managed_transports(cfg: ProvisionConfig) -> list[tuple[str, str, int, SmtpConfig]]:
    result: list[tuple[str, str, int, SmtpConfig]] = []
    for acc in cfg.accounts:
        result.append((acc.id, acc.name, acc.transport_id, acc.smtp))
        for alias in acc.aliases:
            if alias.smtp is not None:
                result.append((alias.id, alias.name, alias.transport_id, alias.smtp))
    return result


def _iter_managed_identities(cfg: ProvisionConfig) -> list[IdentitySpec]:
    result: list[IdentitySpec] = []
    for acc in cfg.accounts:
        result.append(acc.identity)
        result.extend(acc.aliases)
    return result


def reconcile_mailtransports(
    cfg: ProvisionConfig,
    config_dir: Path,
    state: dict[str, Any],
    keychain: KeychainProtocol,
    dry_run: bool,
    prune: bool,
) -> list[str]:
    actions: list[str] = []
    mt_path = config_dir / "mailtransports"
    desired_transports = _iter_managed_transports(cfg)
    desired_tids = {tid for _, _, tid, _ in desired_transports}

    # Write wallet secrets BEFORE reading/merging mailtransports so manual edits
    # made while wallet calls are pending are never overwritten by a stale snapshot.
    for _slug, _name, tid, smtp in desired_transports:
        if dry_run:
            actions.append(f"keychain: ensure password for (mailtransports, {tid}) [redacted]")
        else:
            if keychain.set_password("mailtransports", str(tid), smtp.password):
                actions.append(f"keychain: updated password for (mailtransports, {tid})")

    prev_tids: set[int] = set()
    if prune:
        for entry in state.get("managed", {}).values():
            if isinstance(entry.get("transport_id"), int):
                prev_tids.add(entry["transport_id"])
            for alias_entry in entry.get("aliases", {}).values():
                if isinstance(alias_entry.get("transport_id"), int):
                    prev_tids.add(alias_entry["transport_id"])
        for retired_tid in state.get("retired_transport_ids", []):
            if isinstance(retired_tid, int):
                prev_tids.add(retired_tid)

    def _apply_transports(kc: KConfigFile) -> tuple[bool, list[str]]:
        changed = False
        file_actions: list[str] = []

        if kc.set("General", "default", str(cfg.default_transport_id)):
            changed = True
            file_actions.append(f"mailtransports: set General.default={cfg.default_transport_id}")

        for slug, name, tid, smtp in desired_transports:
            grp = f"Transport {tid}"
            fields = {
                "id": str(tid),
                "name": name,
                "identifier": "SMTP",
                "host": smtp.host,
                "port": str(smtp.port),
                "user": smtp.username,
                "auth": "true",
                "storepass": "true",
                "encryption": smtp.encryption,
                "authtype": smtp.auth,
            }
            grp_changed = False
            for k, v in fields.items():
                if kc.set(grp, k, v):
                    grp_changed = True
                    changed = True
            if grp_changed:
                file_actions.append(
                    f"mailtransports: upsert {grp} ({slug}: {smtp.host}:{smtp.port})"
                )

        if prune:
            for old_tid in sorted(prev_tids - desired_tids):
                if kc.remove_group(f"Transport {old_tid}"):
                    changed = True
                    file_actions.append(f"mailtransports: pruned Transport {old_tid}")

        return changed, file_actions

    actions.extend(
        _merge_kconfig_atomic(
            mt_path, _apply_transports, dry_run=dry_run, label="mailtransports"
        )
    )
    return actions


def _numeric_identity_groups(kc: KConfigFile) -> list[tuple[int, str]]:
    """Return (index, group_name) for numeric KIdentityManagement groups only."""
    found: list[tuple[int, str]] = []
    for grp in kc.groups():
        m = _NUMERIC_IDENTITY_RE.match(grp)
        if m:
            found.append((int(m.group(1)), grp))
    return found


_FIRSTRUN_ALLOWED_KEYS = frozenset(
    {
        "Default Domain",
        "Disable Fcc",
        "Disable Spam",
        "Email Address",
        "Identity",
        "Image Location",
        "Inline Signature",
        "Name",
        "Override Encryption Defaults",
        "Signature Enabled",
        "uoid",
    }
)


def _is_firstrun_placeholder_identity(
    kc: KConfigFile, grp: str, default_uoid: str | None
) -> bool:
    """Positively identify KDE's autogenerated blank first-run identity.

    Preserves any identity that is not the current default or carries any user
    customization (signature, reply-to, organization, transport, PGP keys, etc.).
    """
    uoid = (kc.get(grp, "uoid") or "").strip()
    if not default_uoid or uoid != default_uoid:
        return False
    if (kc.get(grp, "Email Address") or "").strip():
        return False
    if (kc.get(grp, "Default Domain") or "").strip() == "":
        return False

    sec = kc._find_section(grp)
    if sec is None:
        return False
    for line in sec.lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        if k not in _FIRSTRUN_ALLOWED_KEYS:
            return False
        if k in ("Image Location", "Inline Signature") and v.strip():
            return False
        if k in ("Disable Fcc", "Disable Spam", "Override Encryption Defaults", "Signature Enabled"):
            if v.strip().lower() != "false":
                return False
    return True


def reconcile_emailidentities(
    cfg: ProvisionConfig,
    config_dir: Path,
    state: dict[str, Any],
    gpg_runner: Callable[[list[str]], str | None] | None,
    dry_run: bool,
    prune: bool,
    on_identities_saved: Callable[[], None] | None = None,
) -> tuple[list[str], dict[str, int]]:
    actions: list[str] = []
    ei_path = config_dir / "emailidentities"
    desired_identities = _iter_managed_identities(cfg)
    desired_uoids = {ident.uoid for ident in desired_identities}
    slug_to_uoid: dict[str, int] = {ident.id: ident.uoid for ident in desired_identities}

    # Resolve GPG fingerprints BEFORE loading emailidentities so slow gpg
    # subprocesses never hold a stale KConfig snapshot across manual edits.
    gpg_results: dict[str, tuple[str | None, bool]] = {}
    for ident in desired_identities:
        try:
            gpg_results[ident.id] = (
                resolve_gpg_fingerprint(ident.email, ident.gpg, gpg_runner=gpg_runner),
                False,
            )
        except GpgLookupError:
            gpg_results[ident.id] = (None, True)

    prev_uoids: set[int] = set()
    if prune:
        for entry in state.get("managed", {}).values():
            if isinstance(entry.get("identity_uoid"), int):
                prev_uoids.add(entry["identity_uoid"])
            for alias_entry in entry.get("aliases", {}).values():
                if isinstance(alias_entry.get("identity_uoid"), int):
                    prev_uoids.add(alias_entry["identity_uoid"])

    def _apply_identities(kc: KConfigFile) -> tuple[bool, list[str]]:
        changed = False
        file_actions: list[str] = []

        # Remove only when the file contains solely KDE's untouched first-run placeholder identity
        numeric_groups = _numeric_identity_groups(kc)
        default_uoid = (kc.get("General", "Default Identity") or "").strip() or None
        if len(numeric_groups) == 1:
            _idx, grp = numeric_groups[0]
            if _is_firstrun_placeholder_identity(kc, grp, default_uoid):
                kc.remove_group(grp)
                changed = True
                file_actions.append(f"emailidentities: removed blank default {grp}")

        if prune:
            to_remove = prev_uoids - desired_uoids
            for _idx, grp in list(_numeric_identity_groups(kc)):
                raw_uoid = kc.get(grp, "uoid")
                if raw_uoid and raw_uoid.isdigit() and int(raw_uoid) in to_remove:
                    kc.remove_group(grp)
                    changed = True
                    file_actions.append(f"emailidentities: pruned {grp} (uoid={raw_uoid})")

        # Map existing numeric groups (leaving existing indices and non-numeric groups untouched)
        uoid_to_group: dict[int, str] = {}
        used_indices: set[int] = set()
        for idx, grp in _numeric_identity_groups(kc):
            used_indices.add(idx)
            raw_uoid = kc.get(grp, "uoid")
            if raw_uoid and raw_uoid.isdigit():
                uoid_to_group[int(raw_uoid)] = grp

        def allocate_identity_group() -> str:
            idx = 0
            while idx in used_indices:
                idx += 1
            used_indices.add(idx)
            return f"Identity #{idx}"

        if kc.set("General", "Default Identity", str(cfg.default_identity_uoid)):
            changed = True
            file_actions.append(
                f"emailidentities: set General.Default Identity={cfg.default_identity_uoid}"
            )

        for ident in desired_identities:
            grp = uoid_to_group.get(ident.uoid)
            if grp is None:
                grp = allocate_identity_group()
                uoid_to_group[ident.uoid] = grp

            existing_email = (kc.get(grp, "Email Address") or "").strip().lower()
            address_matches_existing = bool(existing_email) and existing_email == ident.email.lower()
            fpr, gpg_lookup_failed = gpg_results[ident.id]
            if gpg_lookup_failed:
                if address_matches_existing:
                    LOG.warning(
                        "GPG key lookup failed for %s; preserving existing PGP settings",
                        ident.id,
                    )
                else:
                    LOG.warning(
                        "GPG key lookup failed for %s after email change; clearing stale PGP binding",
                        ident.id,
                    )

            preserve_existing_gpg = gpg_lookup_failed and address_matches_existing

            base_fields: dict[str, str] = {
                "Identity": ident.name,
                "Name": ident.real_name,
                "Email Address": ident.email,
                "Transport": str(ident.transport_id),
                "Disable Fcc": _bool_str(ident.disable_fcc),
                "uoid": str(ident.uoid),
            }
            if not preserve_existing_gpg:
                override_encryption_defaults = bool(
                    fpr
                    and ident.gpg is not None
                    and (ident.gpg.sign_by_default or ident.gpg.encrypt_by_default)
                )
                base_fields["Override Encryption Defaults"] = _bool_str(
                    override_encryption_defaults
                )

            grp_changed = False
            for k, v in base_fields.items():
                if kc.set(grp, k, v):
                    grp_changed = True
                    changed = True

            if not preserve_existing_gpg:
                if fpr and ident.gpg is not None:
                    gpg_fields = {
                        "PGP Signing Key": fpr,
                        "PGP Encryption Key": fpr,
                        "Pgp Auto Sign": _bool_str(ident.gpg.sign_by_default),
                        "Pgp Auto Encrypt": _bool_str(ident.gpg.encrypt_by_default),
                        "Preferred Crypto Message Format": "openpgp/mime",
                        "Autocrypt": _bool_str(ident.gpg.autocrypt),
                    }
                    for k, v in gpg_fields.items():
                        if kc.set(grp, k, v):
                            grp_changed = True
                            changed = True
                else:
                    for k in (
                        "PGP Signing Key",
                        "PGP Encryption Key",
                        "Pgp Auto Sign",
                        "Pgp Auto Encrypt",
                        "Preferred Crypto Message Format",
                        "Autocrypt",
                    ):
                        if kc.remove_key(grp, k):
                            grp_changed = True
                            changed = True

            if grp_changed:
                gpg_status = "preserved" if preserve_existing_gpg else ("bound" if fpr else "none")
                file_actions.append(
                    f"emailidentities: upsert {grp} ({ident.id}, gpg={gpg_status})"
                )

        return changed, file_actions

    actions.extend(
        _merge_kconfig_atomic(
            ei_path, _apply_identities, dry_run=dry_run, label="emailidentities"
        )
    )
    if not dry_run and on_identities_saved is not None:
        on_identities_saved()

    # Also update emaildefaults
    ed_path = config_dir / "emaildefaults"

    def _apply_emaildefaults(ed: KConfigFile) -> tuple[bool, list[str]]:
        ed_changed = False
        if ed.set("Defaults", "Profile", "Default"):
            ed_changed = True
        if ed.set("PROFILE_Default", "EmailAddress", cfg.default_identity_spec.email):
            ed_changed = True
        if ed.set("PROFILE_Default", "FullName", cfg.default_identity_spec.real_name):
            ed_changed = True
        ed_actions = (
            [f"emaildefaults: updated PROFILE_Default for {cfg.default_identity_id}"]
            if ed_changed
            else []
        )
        return ed_changed, ed_actions

    actions.extend(
        _merge_kconfig_atomic(
            ed_path, _apply_emaildefaults, dry_run=dry_run, label="emaildefaults"
        )
    )

    return actions, slug_to_uoid


def reconcile_imap_resources(
    cfg: ProvisionConfig,
    state: dict[str, Any],
    akonadi: AkonadiProtocol,
    keychain: KeychainProtocol,
    dry_run: bool,
    prune: bool,
    wait_seconds: int,
    state_file: Path | None = None,
) -> tuple[list[str], dict[str, str]]:
    actions: list[str] = []
    live_resources = set(akonadi.list_imap_resources())
    live_settings_cache: dict[str, dict[str, Any]] = {}

    def get_settings(res_id: str) -> dict[str, Any]:
        if res_id not in live_settings_cache:
            live_settings_cache[res_id] = akonadi.get_imap_settings(res_id)
        return live_settings_cache[res_id]

    prev_managed = state.setdefault("managed", {})

    # Reserve live recorded resources for all current accounts before fallback endpoint matching
    reserved_by_account: dict[str, str] = {}
    claimed_resources: set[str] = set()
    for acc in cfg.accounts:
        prev_entry = prev_managed.get(acc.id, {})
        recorded_id = prev_entry.get("resource_id") if isinstance(prev_entry, dict) else None
        if (
            isinstance(recorded_id, str)
            and recorded_id in live_resources
            and recorded_id not in claimed_resources
        ):
            reserved_by_account[acc.id] = recorded_id
            claimed_resources.add(recorded_id)

    assigned: dict[str, str] = {}

    def persist_checkpoint(
        acc: AccountSpec,
        res_id: str,
        *,
        pending_save: bool | None = None,
        pending_restart: bool | None = None,
        pending_online: bool | None = None,
    ) -> None:
        if dry_run or state_file is None:
            return
        # Transfer ownership atomically: remove res_id from any former owner entry
        for other_slug, other_entry in prev_managed.items():
            if other_slug != acc.id and isinstance(other_entry, dict):
                if other_entry.get("resource_id") == res_id:
                    other_entry.pop("resource_id", None)
                    other_entry.pop("pending_save", None)
                    other_entry.pop("pending_restart", None)
                    other_entry.pop("pending_online", None)
        entry = prev_managed.get(acc.id)
        if not isinstance(entry, dict):
            entry = {}
            prev_managed[acc.id] = entry
        entry["resource_id"] = res_id
        entry["transport_id"] = acc.transport_id
        entry["identity_uoid"] = acc.identity.uoid
        if pending_save is True:
            entry["pending_save"] = True
        elif pending_save is False:
            entry.pop("pending_save", None)
        if pending_restart is True:
            entry["pending_restart"] = True
        elif pending_restart is False:
            entry.pop("pending_restart", None)
        if pending_online is True:
            entry["pending_online"] = True
        elif pending_online is False:
            entry.pop("pending_online", None)
        StateStore.save(state_file, state)

    for acc in cfg.accounts:
        res_id: str | None = reserved_by_account.get(acc.id)
        prev_entry = prev_managed.get(acc.id, {})
        prior_pending_save = bool(
            isinstance(prev_entry, dict) and prev_entry.get("pending_save")
        )
        prior_pending_restart = bool(
            isinstance(prev_entry, dict) and prev_entry.get("pending_restart")
        )
        prior_pending_online = bool(
            isinstance(prev_entry, dict) and prev_entry.get("pending_online")
        )

        if res_id is None:
            # Fallback match by (imapServer, userName) to recover from missing state.json
            for candidate in sorted(live_resources - claimed_resources):
                cand_cfg = get_settings(candidate)
                if (
                    cand_cfg.get("imapServer") == acc.imap.host
                    and cand_cfg.get("userName") == acc.imap.username
                ):
                    res_id = candidate
                    actions.append(
                        f"akonadi: matched existing resource {res_id} for {acc.id}"
                    )
                    break

        created_new = False
        if res_id is None:
            if dry_run:
                res_id = f"<new-akonadi_imap_resource:{acc.id}>"
                actions.append(f"akonadi: would create IMAP resource for {acc.id}")
            else:
                def _on_created(new_id: str, _acc: AccountSpec = acc) -> None:
                    persist_checkpoint(
                        _acc,
                        new_id,
                        pending_save=True,
                        pending_restart=True,
                        pending_online=True,
                    )

                res_id = akonadi.create_imap_resource(
                    wait_seconds, on_created=_on_created
                )
                live_resources.add(res_id)
                created_new = True
                actions.append(f"akonadi: created IMAP resource {res_id} for {acc.id}")

        claimed_resources.add(res_id)
        assigned[acc.id] = res_id

        desired_settings: dict[str, Any] = {
            "name": acc.name,
            "imapServer": acc.imap.host,
            "imapPort": acc.imap.port,
            "userName": acc.imap.username,
            "safety": acc.imap.safety,
            "authentication": IMAP_AUTH_ENUM[acc.imap.auth],
            "intervalCheckEnabled": acc.imap.interval_check_minutes > 0,
            "intervalCheckTime": acc.imap.interval_check_minutes,
            "disconnectedModeEnabled": acc.imap.disconnected_mode,
            "useDefaultIdentity": False,
            "accountIdentity": acc.identity.uoid,
        }

        if dry_run:
            if res_id.startswith("<new-"):
                actions.append(
                    f"akonadi: would configure {res_id} ({acc.imap.host}:{acc.imap.port})"
                )
            else:
                current = get_settings(res_id)
                diffs = {k: v for k, v in desired_settings.items() if current.get(k) != v}
                if diffs or prior_pending_save:
                    actions.append(
                        f"akonadi: would update {res_id} fields={sorted(diffs.keys())}"
                    )
                if prior_pending_restart:
                    actions.append(f"akonadi: would retry pending restart on {res_id}")
                if prior_pending_online:
                    actions.append(f"akonadi: would bring {res_id} online")
            actions.append(f"keychain: ensure password for (imap, {res_id}rc) [redacted]")
            continue

        if not created_new and prior_pending_save:
            wait_fn = getattr(akonadi, "wait_for_resource_settings", None)
            if callable(wait_fn):
                wait_fn(res_id, wait_seconds)

        current = get_settings(res_id)
        diffs = {k: v for k, v in desired_settings.items() if current.get(k) != v}
        settings_changed = created_new or bool(diffs) or prior_pending_save
        if settings_changed:
            persist_checkpoint(acc, res_id, pending_save=True, pending_restart=True)
            akonadi.apply_imap_settings(res_id, desired_settings)
            live_settings_cache[res_id] = dict(desired_settings)
            persist_checkpoint(acc, res_id, pending_save=False, pending_restart=True)
            actions.append(
                f"akonadi: applied IMAP settings on {res_id} ({acc.imap.host}:{acc.imap.port})"
            )

        # Persist pending_restart BEFORE the keychain write can commit so an interruption
        # right after commit still triggers a restart on the next run.
        persist_checkpoint(acc, res_id, pending_restart=True)
        pw_changed = keychain.set_password("imap", f"{res_id}rc", acc.imap.password)
        if pw_changed:
            actions.append(f"keychain: updated password for (imap, {res_id}rc)")

        if settings_changed or pw_changed or prior_pending_restart:
            akonadi.restart_resource(res_id, wait_seconds)
            persist_checkpoint(acc, res_id, pending_save=False, pending_restart=False)
            actions.append(f"akonadi: restarted {res_id}")
        else:
            persist_checkpoint(acc, res_id, pending_restart=False)

        if created_new or prior_pending_online:
            online_fn = getattr(akonadi, "set_resource_online", None)
            if callable(online_fn):
                online_fn(res_id, True)
            persist_checkpoint(acc, res_id, pending_online=False)
            actions.append(f"akonadi: brought {res_id} online")

    if prune:
        desired_slugs = {acc.id for acc in cfg.accounts}
        for old_slug, old_entry in sorted(prev_managed.items()):
            if old_slug in desired_slugs or not isinstance(old_entry, dict):
                continue
            old_res = old_entry.get("resource_id")
            if isinstance(old_res, str) and old_res in live_resources and old_res not in claimed_resources:
                if dry_run:
                    actions.append(f"akonadi: would prune resource {old_res} ({old_slug})")
                else:
                    akonadi.remove_resource(old_res)
                    actions.append(f"akonadi: pruned resource {old_res} ({old_slug})")

    return actions, assigned


@contextlib.contextmanager
def _provision_lock(state_file: Path, *, enabled: bool) -> Iterator[None]:
    if not enabled:
        yield
        return
    lock_path = state_file.with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _config_digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _sync_managed_state(
    cfg: ProvisionConfig,
    state: dict[str, Any],
    state_file: Path,
    *,
    prune: bool,
    include_identities: bool,
    assigned_resources: dict[str, str] | None = None,
) -> None:
    """Update and save managed ID manifest (checkpoint or post-IMAP finalization)."""
    prev_managed = state.get("managed")
    if not isinstance(prev_managed, dict):
        prev_managed = {}
    retired_tids: set[int] = {
        t for t in state.get("retired_transport_ids", []) if isinstance(t, int)
    }
    desired_tids = {tid for _, _, tid, _ in _iter_managed_transports(cfg)}
    active_resource_ids = (
        set(assigned_resources.values()) if assigned_resources is not None else set()
    )

    updated_managed: dict[str, Any] = {}
    for acc in cfg.accounts:
        prev_acc = prev_managed.get(acc.id)
        prev_acc_dict = prev_acc if isinstance(prev_acc, dict) else {}
        prev_aliases = (
            prev_acc_dict.get("aliases")
            if isinstance(prev_acc_dict.get("aliases"), dict)
            else {}
        )

        alias_map: dict[str, Any] = {}
        if not include_identities or not prune:
            for prev_aid, prev_aentry in prev_aliases.items():
                if isinstance(prev_aentry, dict):
                    copied = dict(prev_aentry)
                    if prune and not include_identities:
                        # Keep identity_uoid for upcoming identity pruning; drop pruned transport_id
                        copied.pop("transport_id", None)
                    alias_map[prev_aid] = copied

        for alias in acc.aliases:
            prev_alias = prev_aliases.get(alias.id)
            if (
                not prune
                and alias.smtp is None
                and isinstance(prev_alias, dict)
                and isinstance(prev_alias.get("transport_id"), int)
            ):
                retired_tids.add(prev_alias["transport_id"])
            a_entry: dict[str, Any] = (
                {"identity_uoid": alias.uoid}
                if include_identities
                else (dict(alias_map[alias.id]) if alias.id in alias_map else {})
            )
            if alias.smtp is not None:
                a_entry["transport_id"] = alias.transport_id
            else:
                a_entry.pop("transport_id", None)
            if a_entry:
                alias_map[alias.id] = a_entry

        if assigned_resources is not None:
            if acc.id in assigned_resources:
                updated_managed[acc.id] = {
                    "resource_id": assigned_resources[acc.id],
                    "transport_id": acc.transport_id,
                    "identity_uoid": acc.identity.uoid,
                    "aliases": alias_map,
                }
        else:
            entry = dict(prev_acc_dict)
            entry["transport_id"] = acc.transport_id
            if include_identities:
                entry["identity_uoid"] = acc.identity.uoid
            entry["aliases"] = alias_map
            updated_managed[acc.id] = entry

    for prev_slug, prev_entry in prev_managed.items():
        if prev_slug in updated_managed or not isinstance(prev_entry, dict):
            continue
        if assigned_resources is None:
            # Intermediate checkpoint: preserve retired accounts for upcoming identity/IMAP pruning
            updated_managed[prev_slug] = dict(prev_entry)
        elif not prune:
            copied = dict(prev_entry)
            if copied.get("resource_id") in active_resource_ids:
                copied.pop("resource_id", None)
                copied.pop("pending_save", None)
                copied.pop("pending_restart", None)
                copied.pop("pending_online", None)
            updated_managed[prev_slug] = copied

    if prune:
        retired_tids.clear()
    else:
        retired_tids -= desired_tids

    state_out: dict[str, Any] = {"version": 1, "managed": updated_managed}
    if retired_tids:
        state_out["retired_transport_ids"] = sorted(retired_tids)

    state.clear()
    state.update(state_out)
    StateStore.save(state_file, state_out)


def provision(
    config_path: Path,
    config_dir: Path,
    state_file: Path,
    dry_run: bool = False,
    prune: bool = False,
    wait_seconds: int = 30,
    akonadi: AkonadiProtocol | None = None,
    keychain: KeychainProtocol | None = None,
    gpg_runner: Callable[[list[str]], str | None] | None = None,
) -> int:
    """Reconcile KMail/Akonadi/QtKeychain state from a declarative JSON config."""
    # Validate early so malformed config fails fast before readiness polling
    cfg = load_config(config_path)

    akonadi_client: AkonadiProtocol = akonadi if akonadi is not None else AkonadiClient()
    keychain_client: KeychainProtocol = keychain if keychain is not None else KeychainClient()

    akonadi_available = False
    if not dry_run:
        keychain_client.ensure_ready(wait_seconds)
        akonadi_client.ensure_ready(wait_seconds)
        akonadi_available = True
    else:
        # Never call ensure_ready() during --dry-run; only use a read-only probe
        is_ready_fn = getattr(akonadi_client, "is_ready", None)
        if callable(is_ready_fn):
            akonadi_available = bool(is_ready_fn(timeout=min(5, max(1, wait_seconds))))

    all_actions: list[str] = []
    with _provision_lock(state_file, enabled=not dry_run):
        max_passes = 1 if dry_run else 5
        for _pass_idx in range(max_passes):
            digest_before: str | None = None
            if not dry_run:
                # Reload and hash exact parsed bytes under the lock
                cfg, digest_before = _load_config_with_digest(config_path)
            state = StateStore.load(state_file)

            all_actions.extend(
                reconcile_mailtransports(
                    cfg, config_dir, state, keychain_client, dry_run=dry_run, prune=prune
                )
            )
            if not dry_run:
                _sync_managed_state(
                    cfg, state, state_file, prune=prune, include_identities=False
                )

            id_actions, _ = reconcile_emailidentities(
                cfg,
                config_dir,
                state,
                gpg_runner=gpg_runner,
                dry_run=dry_run,
                prune=prune,
                on_identities_saved=(
                    None
                    if dry_run
                    else lambda: _sync_managed_state(
                        cfg, state, state_file, prune=prune, include_identities=True
                    )
                ),
            )
            all_actions.extend(id_actions)

            assigned_resources: dict[str, str] = {}
            if akonadi_available:
                imap_actions, assigned_resources = reconcile_imap_resources(
                    cfg,
                    state,
                    akonadi_client,
                    keychain_client,
                    dry_run=dry_run,
                    prune=prune,
                    wait_seconds=wait_seconds,
                    state_file=state_file,
                )
                all_actions.extend(imap_actions)
            else:
                all_actions.append(
                    "akonadi: Akonadi is not running; skipping live IMAP diff without starting it"
                )

            if not dry_run:
                _sync_managed_state(
                    cfg,
                    state,
                    state_file,
                    prune=prune,
                    include_identities=True,
                    assigned_resources=assigned_resources,
                )
                digest_after = _config_digest(config_path)
                if digest_after is None or digest_after == digest_before:
                    break
            else:
                break
        else:
            if not dry_run:
                raise ProvisionError(
                    f"config file {config_path} changed during the final pass ({max_passes} reconciliation passes exhausted)"
                )

    if all_actions:
        prefix = "[dry-run] " if dry_run else ""
        for act in all_actions:
            print(f"{prefix}{act}")
    else:
        LOG.info("KMail configuration already up to date")

    return EXIT_OK


def status(
    *,
    config_path: Path | None,
    config_dir: Path,
    state_file: Path,
    akonadi: AkonadiProtocol | None = None,
) -> int:
    """Print a non-mutating status summary of managed KMail accounts and session state.

    Never starts Akonadi, never unlocks or writes to the keychain, never mutates
    KConfig or state files, and never outputs secrets.
    """
    cfg = load_config(config_path) if config_path is not None else None
    state = StateStore.load(state_file)
    managed = state.get("managed", {})
    if not isinstance(managed, dict):
        managed = {}

    ako = akonadi or AkonadiClient()
    is_ready_probe = getattr(ako, "is_ready", None)
    akonadi_running = bool(is_ready_probe(timeout=5)) if callable(is_ready_probe) else False
    live_resources: dict[str, dict[str, Any]] = {}
    if akonadi_running:
        try:
            for ident in ako.list_imap_resources():
                live_resources[ident] = ako.get_imap_settings(ident)
        except Exception as exc:  # noqa: BLE001
            LOG.warning("Failed to inspect live Akonadi IMAP resources: %s", exc)

    mt_file = KConfigFile.load(config_dir / "mailtransports")
    id_file = KConfigFile.load(config_dir / "emailidentities")
    existing_uoids: set[int] = set()
    for _, grp in _numeric_identity_groups(id_file):
        raw_uoid = (id_file.get(grp, "uoid") or "").strip()
        if raw_uoid.isdigit():
            existing_uoids.add(int(raw_uoid))

    print(f"state_file: {state_file} ({'present' if state_file.exists() else 'absent'})")
    print(f"config_dir: {config_dir}")
    print(f"akonadi: {'running' if akonadi_running else 'stopped'}")
    print(f"managed_accounts: {len(managed)}")

    managed_slugs: set[str] = set()
    for slug in sorted(managed):
        entry = managed[slug]
        if not isinstance(entry, dict):
            continue
        managed_slugs.add(slug)
        parts: list[str] = []
        tid = entry.get("transport_id")
        if isinstance(tid, int):
            present = mt_file.has_group(f"Transport {tid}")
            parts.append(f"transport={tid}({'ok' if present else 'missing'})")
        uoid = entry.get("identity_uoid")
        if isinstance(uoid, int):
            present = uoid in existing_uoids
            parts.append(f"identity={uoid}({'ok' if present else 'missing'})")
        res = entry.get("resource_id")
        if isinstance(res, str) and res:
            if akonadi_running:
                res_state = "ok" if res in live_resources else "missing"
            else:
                res_state = "unverified"
            parts.append(f"imap={res}({res_state})")
        if entry.get("pending_restart"):
            parts.append("pending_restart=true")
        if entry.get("pending_save"):
            parts.append("pending_save=true")
        if entry.get("pending_online"):
            parts.append("pending_online=true")
        summary = ", ".join(parts) if parts else "no tracked resources"
        print(f"  {slug}: {summary}")

        aliases = entry.get("aliases")
        if isinstance(aliases, dict):
            for alias_slug in sorted(aliases):
                a_entry = aliases[alias_slug]
                if not isinstance(a_entry, dict):
                    continue
                managed_slugs.add(alias_slug)
                a_parts: list[str] = []
                a_tid = a_entry.get("transport_id")
                if isinstance(a_tid, int):
                    a_present = mt_file.has_group(f"Transport {a_tid}")
                    a_parts.append(f"transport={a_tid}({'ok' if a_present else 'missing'})")
                a_uoid = a_entry.get("identity_uoid")
                if isinstance(a_uoid, int):
                    a_present = a_uoid in existing_uoids
                    a_parts.append(f"identity={a_uoid}({'ok' if a_present else 'missing'})")
                a_summary = ", ".join(a_parts) if a_parts else "no tracked resources"
                print(f"    alias {alias_slug}: {a_summary}")

    retired_tids = state.get("retired_transport_ids")
    if isinstance(retired_tids, list) and retired_tids:
        print(f"retired_transport_ids: {', '.join(str(t) for t in retired_tids)}")

    if cfg is not None:
        declared_slugs: list[str] = []
        for acc in cfg.accounts:
            declared_slugs.append(acc.id)
            for alias in acc.aliases:
                declared_slugs.append(alias.id)
        unprovisioned = [s for s in declared_slugs if s not in managed_slugs]
        orphaned = [s for s in sorted(managed_slugs) if s not in declared_slugs]
        print(f"declared_entries: {len(declared_slugs)}")
        if unprovisioned:
            print(f"pending_provision: {', '.join(unprovisioned)}")
        if orphaned:
            print(f"prunable_entries: {', '.join(orphaned)}")

    return EXIT_OK
