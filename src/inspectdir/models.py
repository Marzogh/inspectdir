"""Inventory records and scan configuration."""

from __future__ import annotations

import platform
from dataclasses import dataclass, field, fields
from datetime import datetime
from typing import Callable

VERSION = "1.0.0rc5"
SCHEMA_VERSION = 1


@dataclass
class Entry:
    """One filesystem entry; paths are relative to the inventory root."""

    path: str
    kind: str
    size: int | None = None
    allocated: int | None = None
    hardlink_count: int | None = None
    storage_key: str | None = None
    folder_allocated: int | None = None
    folder_unique: int | None = None
    folder_allocated_complete: bool = False
    created: float | None = None
    added: float | None = None
    modified: float | None = None
    accessed: float | None = None
    modified_ns: int | None = None
    permissions: str | None = None
    owner: str | None = None
    target: str | None = None
    hidden: bool = False
    digest: str | None = None
    folder_size: int | None = None
    folder_size_complete: bool = False
    limited: bool = False
    physically_empty: bool = False
    error: str | None = None
    children: list[Entry] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    def record(self) -> dict:
        """Return the flat representation used by CSV and JSON."""
        return {
            item.name: getattr(self, item.name) for item in fields(self) if item.name != "children"
        }


@dataclass
class ScanOptions:
    depth: int | None = 2
    hidden: bool = False
    exclude: tuple[str, ...] = ()
    ignore_lines: tuple[str, ...] = ()
    folder_sizes: bool = False
    hash_algorithm: str | None = None
    date_added: bool = False
    one_filesystem: bool = False

    def scope(self) -> dict:
        """Describe the traversal scope for snapshot compatibility checks."""
        return {
            "depth": self.depth,
            "hidden": self.hidden,
            "exclude": list(self.exclude),
            "ignore_lines": list(self.ignore_lines),
            "one_filesystem": self.one_filesystem,
        }


@dataclass
class Inventory:
    root: str
    options: ScanOptions
    entries: list[Entry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    excluded: int = 0
    visited: int = 0
    bytes_seen: int = 0
    elapsed: float = 0.0
    ignore_engine: str = "none"
    root_size: int | None = None
    root_size_complete: bool = False
    root_allocated: int | None = None
    root_allocated_complete: bool = False
    root_unique: int | None = None
    captured_at: str = field(default_factory=lambda: datetime.now().astimezone().isoformat())
    host_platform: str = field(default_factory=platform.system)
    excluded_paths: list[str] = field(default_factory=list)
    boundary_paths: list[str] = field(default_factory=list)
    source_filtered: bool = False
    source_incomplete: bool = False
    exclusions_recorded: bool = True

    def warn(self, path: str, message: str) -> None:
        self.warnings.append(f"{path}: {message}")


ProgressCallback = Callable[[Inventory], None]
