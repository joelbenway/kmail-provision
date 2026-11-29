# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
"""Line-preserving KConfig parser and atomic merge helpers."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .exceptions import SessionNotReadyError


@dataclass
class _KConfigSection:
    name: str
    lines: list[str] = field(default_factory=list)


class KConfigFile:
    """Line-preserving KConfig reader/writer that preserves key casing, comments, and [$e] suffixes."""

    def __init__(
        self,
        preamble: list[str] | None = None,
        sections: list[_KConfigSection] | None = None,
    ) -> None:
        self._preamble: list[str] = list(preamble or [])
        self._sections: list[_KConfigSection] = list(sections or [])

    @classmethod
    def load(cls, path: Path) -> KConfigFile:
        if not path.exists():
            return cls()
        text = path.read_text(encoding="utf-8")
        preamble: list[str] = []
        sections: list[_KConfigSection] = []
        current: _KConfigSection | None = None

        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("[") and stripped.endswith("]") and len(stripped) >= 2:
                group_name = stripped[1:-1]
                current = _KConfigSection(name=group_name)
                sections.append(current)
            elif current is None:
                preamble.append(raw_line)
            else:
                current.lines.append(raw_line)

        return cls(preamble=preamble, sections=sections)

    def _find_section(self, group: str) -> _KConfigSection | None:
        for sec in self._sections:
            if sec.name == group:
                return sec
        return None

    def groups(self) -> list[str]:
        return [sec.name for sec in self._sections]

    def has_group(self, group: str) -> bool:
        return self._find_section(group) is not None

    def get(self, group: str, key: str, default: str | None = None) -> str | None:
        sec = self._find_section(group)
        if sec is None:
            return default
        prefix = f"{key}="
        for line in sec.lines:
            if line.startswith(prefix):
                return line[len(prefix) :]
        return default

    def set(self, group: str, key: str, value: str) -> bool:
        sec = self._find_section(group)
        new_line = f"{key}={value}"
        if sec is None:
            sec = _KConfigSection(name=group, lines=[new_line])
            self._sections.append(sec)
            return True

        prefix = f"{key}="
        for idx, line in enumerate(sec.lines):
            if line.startswith(prefix):
                if line == new_line:
                    return False
                sec.lines[idx] = new_line
                return True

        # Insert before trailing blank lines so formatting stays clean
        insert_at = len(sec.lines)
        while insert_at > 0 and sec.lines[insert_at - 1].strip() == "":
            insert_at -= 1
        sec.lines.insert(insert_at, new_line)
        return True

    def remove_key(self, group: str, key: str) -> bool:
        sec = self._find_section(group)
        if sec is None:
            return False
        prefix = f"{key}="
        new_lines = [line for line in sec.lines if not line.startswith(prefix)]
        if len(new_lines) == len(sec.lines):
            return False
        sec.lines = new_lines
        return True

    def remove_group(self, group: str) -> bool:
        before = len(self._sections)
        self._sections = [sec for sec in self._sections if sec.name != group]
        return len(self._sections) != before

    def rename_group(self, old_name: str, new_name: str) -> bool:
        sec = self._find_section(old_name)
        if sec is None or old_name == new_name:
            return False
        sec.name = new_name
        return True

    def dumps(self) -> str:
        out: list[str] = []
        if self._preamble:
            out.extend(self._preamble)
        for idx, sec in enumerate(self._sections):
            if out and out[-1].strip() != "":
                out.append("")
            out.append(f"[{sec.name}]")
            lines = list(sec.lines)
            while lines and lines[-1].strip() == "":
                lines.pop()
            out.extend(lines)
            if idx < len(self._sections) - 1:
                out.append("")
        return ("\n".join(out) + "\n") if out else ""

    def save_atomic(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        content = self.dumps()
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def _file_stat_sig(path: Path) -> tuple[int, int, int, int] | None:
    try:
        st = path.stat()
        return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    except FileNotFoundError:
        return None


def _merge_kconfig_atomic(
    path: Path,
    apply_fn: Callable[[KConfigFile], tuple[bool, list[str]]],
    *,
    dry_run: bool,
    label: str,
    max_attempts: int = 5,
) -> list[str]:
    """Load, merge, check stat signature for concurrent edits, and atomically save a KConfig file."""
    attempts = 1 if dry_run else max_attempts
    for _ in range(attempts):
        stat_before = _file_stat_sig(path)
        kc = KConfigFile.load(path)
        changed, file_actions = apply_fn(kc)
        if dry_run:
            return file_actions
        if _file_stat_sig(path) != stat_before:
            continue
        if not changed:
            return file_actions
        kc.save_atomic(path)
        return file_actions
    raise SessionNotReadyError(
        f"{label} changed concurrently across merge retries; retrying later"
    )
