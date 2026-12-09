"""Selection, sorting, summaries and versioned snapshot comparison."""

from __future__ import annotations

import fnmatch
import json
import math
import re
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator

from .models import SCHEMA_VERSION, VERSION, Entry, Inventory, ScanOptions


def flatten(entries: list[Entry]) -> Iterator[Entry]:
    stack = list(reversed(entries))
    while stack:
        entry = stack.pop()
        yield entry
        stack.extend(reversed(entry.children))


def parse_size(value: str) -> int:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmgtpe]?i?b)?\s*", value, re.I)
    if not match:
        raise ValueError("size must be bytes or a value such as 100MB or 2GiB")
    unit = (match[2] or "B").upper()
    power = "BKMGTPE".index(unit[0])
    return int(float(match[1]) * (1024 if "I" in unit else 1000) ** power)


def parse_since(value: str) -> float:
    return datetime.fromisoformat(value).timestamp()


def parse_within(value: str) -> float:
    match = re.fullmatch(r"(\d+)([dhmsw])", value.lower())
    if not match:
        raise ValueError("duration must use d, h, m, s or w, e.g. 7d")
    seconds = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[match[2]]
    return (datetime.now() - timedelta(seconds=int(match[1]) * seconds)).timestamp()


def effective_size(entry: Entry) -> int | None:
    return entry.folder_size if entry.kind == "directory" else entry.size


def select_entries(entries: list[Entry], args) -> list[Entry]:
    """Retain matching entries and their ancestors; do not mutate inventory."""
    selected: dict[str, Entry] = {}
    minimum = parse_size(args.min_size) if args.min_size else None
    dates = [
        date
        for date in (
            parse_since(args.modified_since) if args.modified_since else None,
            parse_within(args.modified_within) if args.modified_within else None,
        )
        if date is not None
    ]
    for entry in reversed(list(flatten(entries))):
        children = [selected[child.path] for child in entry.children if child.path in selected]
        matches = not args.dirs_only or entry.kind == "directory"
        if args.empty:
            # A truncated or unreadable directory cannot be declared empty.
            matches &= entry.kind == "directory" and entry.physically_empty and not entry.error
        if args.match:
            matches &= any(
                fnmatch.fnmatchcase(entry.name, pattern) or fnmatch.fnmatchcase(entry.path, pattern)
                for pattern in args.match
            )
        if args.extensions:
            matches &= entry.kind == "file" and Path(entry.name).suffix.lower() in {
                ext.lower() if ext.startswith(".") else "." + ext.lower() for ext in args.extensions
            }
        if minimum is not None:
            size = effective_size(entry)
            matches &= size is not None and size >= minimum
        if dates:
            matches &= entry.modified is not None and entry.modified >= max(dates)
        if matches or children:
            selected[entry.path] = replace(
                entry, children=sort_entries(children, args.sort, args.descending)
            )
    return sort_entries(
        [selected[entry.path] for entry in entries if entry.path in selected],
        args.sort,
        args.descending,
    )


def sort_entries(entries: list[Entry], field: str, descending: bool) -> list[Entry]:
    def key(entry: Entry):
        if field == "name":
            return entry.name.casefold()
        return effective_size(entry) if field == "size" else getattr(entry, field)

    result = []
    for group in (
        [entry for entry in entries if entry.kind == "directory"],
        [entry for entry in entries if entry.kind != "directory"],
    ):
        group.sort(key=lambda entry: (entry.name.casefold(), entry.name))
        known = [entry for entry in group if key(entry) is not None]
        unknown = [entry for entry in group if key(entry) is None]
        result.extend(sorted(known, key=key, reverse=descending) + unknown)
    return result


def summary(entries: list[Entry]) -> dict:
    counts = {"directory": 0, "file": 0, "link": 0, "special": 0}
    total = 0
    limited = 0
    extensions: dict[str, dict[str, int]] = {}
    for entry in flatten(entries):
        counts[entry.kind] += 1
        limited += int(entry.limited)
        if entry.kind == "file":
            size = entry.size or 0
            total += size
            ext = Path(entry.name).suffix.lower() or "(none)"
            group = extensions.setdefault(ext, {"count": 0, "bytes": 0})
            group["count"] += 1
            group["bytes"] += size
    return {"counts": counts, "bytes": total, "limited": limited, "extensions": extensions}


def snapshot(inventory: Inventory, entries: list[Entry], filtered: bool = False) -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "version": VERSION,
        "root": inventory.root,
        "captured_at": inventory.captured_at,
        "host_platform": inventory.host_platform,
        "excluded_paths": inventory.excluded_paths,
        "exclusions_recorded": inventory.exclusions_recorded,
        "boundary_paths": inventory.boundary_paths,
        "complete_within_scope": not (
            inventory.warnings
            or inventory.source_incomplete
            or filtered
            or inventory.source_filtered
        ),
        "root_allocated": inventory.root_allocated,
        "root_allocated_complete": inventory.root_allocated_complete,
        "root_unique": inventory.root_unique,
        "scope": inventory.options.scope(),
        "hash_algorithm": inventory.options.hash_algorithm,
        "ignore_engine": inventory.ignore_engine,
        "filtered": filtered or inventory.source_filtered,
        "warnings": inventory.warnings,
        "excluded": inventory.excluded,
        "root_size": inventory.root_size,
        "root_size_complete": inventory.root_size_complete,
        "summary": summary(entries),
        "entries": [entry.record() for entry in flatten(entries)],
    }


def load_snapshot(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(data, dict)
        or type(data.get("schema")) is not int
        or data.get("schema") != SCHEMA_VERSION
    ):
        raise ValueError("unsupported snapshot schema")
    if not isinstance(data.get("entries"), list) or not isinstance(data.get("scope"), dict):
        raise ValueError("invalid snapshot structure")
    validate_snapshot(data)
    return data


def validate_snapshot(data: dict) -> None:
    """Reject malformed or internally inconsistent inventories before use.

    Fields introduced after the original schema-1 candidate remain optional.
    Validation never opens any path recorded in an inventory.
    """
    if (
        type(data.get("schema")) is not int
        or data["schema"] != SCHEMA_VERSION
        or not isinstance(data.get("entries"), list)
        or not isinstance(data.get("scope"), dict)
    ):
        raise ValueError("invalid or unsupported snapshot structure")
    for key in ("root", "captured_at", "host_platform", "ignore_engine", "version"):
        if key in data and not isinstance(data[key], str):
            raise ValueError(f"invalid snapshot text: {key}")
    scope = data["scope"]
    depth = scope.get("depth")
    if depth is not None and (type(depth) is not int or depth < 0):
        raise ValueError("invalid snapshot depth")
    for key in ("hidden", "one_filesystem"):
        if key in scope and type(scope[key]) is not bool:
            raise ValueError(f"invalid snapshot scope field: {key}")
    for record, names in (
        (scope, ("exclude", "ignore_lines")),
        (data, ("warnings", "excluded_paths", "boundary_paths")),
    ):
        for name in names:
            if name in record and (
                not isinstance(record[name], list)
                or not all(isinstance(v, str) for v in record[name])
            ):
                raise ValueError(f"invalid snapshot list: {name}")
    for key in (
        "filtered",
        "complete_within_scope",
        "root_size_complete",
        "root_allocated_complete",
        "exclusions_recorded",
    ):
        if key in data and type(data[key]) is not bool:
            raise ValueError(f"invalid snapshot flag: {key}")
    for key in ("root_size", "root_allocated", "root_unique", "excluded"):
        value = data.get(key)
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError(f"invalid snapshot size or count: {key}")
    algorithm = data.get("hash_algorithm")
    digest_lengths = {"sha256": 64, "sha512": 128, "blake2b": 128}
    if algorithm is not None and (
        not isinstance(algorithm, str) or algorithm not in digest_lengths
    ):
        raise ValueError("unsupported snapshot hash algorithm")
    seen: dict[str, str] = {}
    for entry in data["entries"]:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or entry.get("kind") not in ("file", "directory", "link", "special")
        ):
            raise ValueError("invalid snapshot entry")
        if "\x00" in entry["path"] or any(
            part in ("", ".", "..") for part in entry["path"].split("/")
        ):
            raise ValueError("invalid relative snapshot path")
        if entry["path"] in seen:
            raise ValueError("duplicate snapshot path")
        seen[entry["path"]] = entry["kind"]
        if depth is not None and entry["path"].count("/") + 1 > depth:
            raise ValueError("snapshot entry exceeds capture depth")
        for key in (
            "size",
            "allocated",
            "hardlink_count",
            "folder_size",
            "folder_allocated",
            "folder_unique",
        ):
            value = entry.get(key)
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError(f"invalid entry size or count: {key}")
        for key in ("created", "added", "modified", "accessed"):
            value = entry.get(key)
            if value is not None and (type(value) not in (int, float) or not math.isfinite(value)):
                raise ValueError(f"invalid entry timestamp: {key}")
        if entry.get("modified_ns") is not None and type(entry["modified_ns"]) is not int:
            raise ValueError("invalid entry timestamp: modified_ns")
        for key in (
            "hidden",
            "limited",
            "physically_empty",
            "folder_size_complete",
            "folder_allocated_complete",
        ):
            if key in entry and type(entry[key]) is not bool:
                raise ValueError(f"invalid entry flag: {key}")
        for key in ("permissions", "owner", "target", "storage_key", "error", "digest"):
            if entry.get(key) is not None and not isinstance(entry[key], str):
                raise ValueError(f"invalid entry text: {key}")
        digest = entry.get("digest")
        if digest is not None and (
            algorithm is None
            or len(digest) != digest_lengths[algorithm]
            or re.fullmatch(r"[0-9a-f]+", digest) is None
        ):
            raise ValueError("invalid entry checksum")
    for path in seen:
        parent, separator, _ = path.rpartition("/")
        if separator and seen.get(parent) != "directory":
            raise ValueError(f"snapshot parent missing or invalid: {path}")


def restore_inventory(data: dict) -> Inventory:
    """Reconstruct a saved tree without opening its original filesystem."""
    validate_snapshot(data)
    scope = data["scope"]
    options = ScanOptions(
        depth=scope.get("depth"),
        hidden=scope.get("hidden", False),
        exclude=tuple(scope.get("exclude", [])),
        ignore_lines=tuple(scope.get("ignore_lines", [])),
        hash_algorithm=data.get("hash_algorithm"),
        one_filesystem=scope.get("one_filesystem", False),
        folder_sizes=data.get("root_size") is not None,
    )
    inventory = Inventory(str(data.get("root", "(unknown root)")), options)
    for key in (
        "warnings",
        "excluded",
        "ignore_engine",
        "root_size",
        "root_size_complete",
        "root_allocated",
        "root_allocated_complete",
        "root_unique",
        "captured_at",
        "host_platform",
        "excluded_paths",
        "boundary_paths",
    ):
        if key in data:
            setattr(inventory, key, data[key])
    inventory.exclusions_recorded = data.get("exclusions_recorded", False)
    inventory.source_filtered = bool(data.get("filtered"))
    inventory.source_incomplete = data.get("complete_within_scope") is False
    nodes = {}
    for record in data["entries"]:
        path = record["path"]
        if any(part in ("", ".", "..") for part in path.split("/")):
            raise ValueError("invalid relative snapshot path")
        node = Entry(
            **{
                key: value
                for key, value in record.items()
                if key in Entry.__dataclass_fields__ and key != "children"
            }
        )
        nodes[path] = node
    for path, node in nodes.items():
        parent, separator, _ = path.rpartition("/")
        if not separator:
            inventory.entries.append(node)
        elif parent in nodes and nodes[parent].kind == "directory":
            nodes[parent].children.append(node)
        else:
            raise ValueError(f"snapshot parent missing or invalid: {path}")
    return inventory


def limit_entries(entries: list[Entry], depth: int | None) -> list[Entry]:
    """Limit an offline view without pretending that more entries were captured."""
    if depth is None:
        return entries
    selected: dict[str, Entry] = {}
    for entry in reversed(list(flatten(entries))):
        level = entry.path.count("/") + 1
        if level <= depth:
            selected[entry.path] = replace(
                entry,
                children=[selected[c.path] for c in entry.children if c.path in selected],
                limited=entry.limited
                or (entry.kind == "directory" and level == depth and bool(entry.children)),
            )
    return [selected[e.path] for e in entries if e.path in selected]


def compare(old: dict, new: dict, mode: str = "default") -> list[tuple[str, str]]:
    """Compare equal scan scopes. Refuse incomplete inventories."""
    for data in (old, new):
        validate_snapshot(data)
        if (
            data.get("filtered")
            or data.get("warnings")
            or data.get("complete_within_scope") is False
        ):
            raise ValueError("comparison requires unfiltered snapshots without scan warnings")
        if data.get("hash_algorithm") and any(
            e["kind"] == "file" and not e.get("digest") for e in data["entries"]
        ):
            raise ValueError("comparison requires all captured file checksums")
        if any(
            e["kind"] == "file"
            and (
                e.get("size") is None
                or (not data.get("hash_algorithm") and e.get("modified_ns") is None)
            )
            for e in data["entries"]
        ):
            raise ValueError("comparison requires file size and checksum or modification metadata")
        if any(e.get("error") for e in data["entries"]):
            raise ValueError("comparison requires entries without scan errors")

    def normal_scope(data: dict) -> dict:
        return {"one_filesystem": False, **data["scope"]}

    if normal_scope(old) != normal_scope(new) or old.get("ignore_engine") != new.get(
        "ignore_engine"
    ):
        raise ValueError("snapshot traversal scopes differ")
    if old.get("boundary_paths", []) != new.get("boundary_paths", []):
        raise ValueError(
            "filesystem boundary exclusions differ; comparison could misreport missing paths"
        )
    if old.get("hash_algorithm") != new.get("hash_algorithm"):
        raise ValueError("snapshot checksum algorithms differ")
    if mode in ("content", "all") and not old.get("hash_algorithm"):
        raise ValueError("content verification requires matching checksummed inventories")
    before = {entry["path"]: entry for entry in old["entries"]}
    after = {entry["path"]: entry for entry in new["entries"]}
    changes = []
    for path in sorted(before.keys() | after.keys()):
        if path not in before:
            status = "added"
        elif path not in after:
            status = "removed"
        else:
            a, b = before[path], after[path]
            if a["kind"] != b["kind"]:
                status = "modified"
            elif a["kind"] == "file":
                fields = (
                    ("size", "digest") if old.get("hash_algorithm") else ("size", "modified_ns")
                )
                if old.get("hash_algorithm") and (not a.get("digest") or not b.get("digest")):
                    raise ValueError(f"missing checksum for {path}")
                different = any(a.get(field) != b.get(field) for field in fields)
                if mode in ("content", "all"):
                    metadata = any(
                        a.get(field) != b.get(field)
                        for field in ("modified_ns", "permissions", "created")
                    )
                    status = (
                        "content-changed"
                        if different
                        else "metadata-changed"
                        if mode == "all" and metadata
                        else "verified"
                    )
                else:
                    status = "modified" if different else "unchanged"
            else:
                if a["kind"] == "link" and (a.get("target") is None or b.get("target") is None):
                    raise ValueError(f"cannot compare unknown link target: {path}")
                status = "modified" if a.get("target") != b.get("target") else "unchanged"
        changes.append((status, path))
    return changes


def rename_candidates(
    old: dict, new: dict, changes: list[tuple[str, str]]
) -> list[tuple[list[str], list[str]]]:
    """Group removed and added files with equal checksums; never assert a move."""
    if not old.get("hash_algorithm") or old.get("hash_algorithm") != new.get("hash_algorithm"):
        raise ValueError("rename candidates require matching checksum algorithms")
    removed = {path for status, path in changes if status == "removed"}
    added = {path for status, path in changes if status == "added"}

    def groups(data: dict, paths: set[str]) -> dict[tuple[int | None, str], list[str]]:
        result: dict[tuple[int | None, str], list[str]] = {}
        for entry in data["entries"]:
            if entry["path"] in paths and entry["kind"] == "file":
                if not entry.get("digest"):
                    raise ValueError("rename candidates require all relevant file checksums")
                key = (entry.get("size"), entry["digest"])
                result.setdefault(key, []).append(entry["path"])
        return result

    before, after = groups(old, removed), groups(new, added)
    return [
        (sorted(before[key]), sorted(after[key])) for key in sorted(before.keys() & after.keys())
    ]


def redact_inventory(inventory: Inventory, entries: list[Entry]) -> tuple[Inventory, list[Entry]]:
    """Remove absolute root, owners, link targets and raw diagnostic details.

    Relative names and timestamps remain visible. A redacted inventory is
    marked filtered, because its omitted link targets prevent verification.
    """
    copies: dict[str, Entry] = {}
    for entry in reversed(list(flatten(entries))):
        copies[entry.path] = replace(
            entry,
            owner=None,
            target=None,
            storage_key=None,
            error="Unavailable" if entry.error else None,
            children=[copies[child.path] for child in entry.children],
        )
    options = replace(inventory.options, exclude=(), ignore_lines=())
    result = replace(
        inventory,
        root="[root withheld]",
        options=options,
        warnings=["Scan warning (details withheld)"] * len(inventory.warnings),
        excluded_paths=[],
        boundary_paths=[],
        exclusions_recorded=False,
        source_filtered=True,
    )
    return result, [copies[entry.path] for entry in entries]
