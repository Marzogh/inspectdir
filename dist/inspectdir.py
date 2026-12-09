#!/usr/bin/env python3
"""inspectdir portable edition.
Generated from the readable package modules; see scripts/build_portable.py.
"""
from __future__ import annotations


# ====================================================================
# MODELS
# ====================================================================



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


# ====================================================================
# SCANNER
# ====================================================================



import fnmatch
import hashlib
import os
import stat

# Only the system mdls utility is used to query macOS metadata.
import subprocess  # nosec B404
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path



def creation_time(info: os.stat_result) -> float | None:
    """Never interpret Unix metadata change time as creation time."""
    birth = getattr(info, "st_birthtime", None)
    if birth is not None:
        return birth
    return info.st_ctime if sys.platform == "win32" else None


def date_added(path: Path) -> float | None:
    """Read Finder's date-added metadata when Spotlight supplies it."""
    if sys.platform != "darwin":
        return None
    try:
        # The system executable is fixed and an absolute filename is never an option.
        result = subprocess.run(  # nosec B603
            ["/usr/bin/mdls", "-raw", "-name", "kMDItemDateAdded", str(path.absolute())],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if result.returncode == 0:
            return datetime.strptime(result.stdout.strip(), "%Y-%m-%d %H:%M:%S %z").timestamp()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def is_hidden(name: str, info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return (
        name.startswith(".")
        or bool(attributes & getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 2))
        or bool(getattr(info, "st_flags", 0) & getattr(stat, "UF_HIDDEN", 0))
    )


def owner_name(info: os.stat_result) -> str | None:
    if sys.platform == "win32":
        return None
    try:
        import pwd

        return pwd.getpwuid(info.st_uid).pw_name
    except (ImportError, KeyError, OSError):
        return str(info.st_uid)


def entry_kind(info: os.stat_result) -> str:
    # All Windows reparse points are conservatively treated as links. Some
    # represent cloud placeholders rather than conventional symbolic links.
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024
    ):
        return "link"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode):
        return "file"
    return "special"


def windows_allocated_size(path: Path, expected: os.stat_result) -> int | None:
    """Query allocation through a metadata-only Windows file handle.

    FILE_STANDARD_INFO reports allocated bytes, rather than the logical end
    of the file. Open the reparse point itself and verify the size before
    accepting the result. A driver or filesystem may not support this query.
    """
    if sys.platform != "win32":
        return None

    import ctypes
    from ctypes import wintypes

    class FileStandardInfo(ctypes.Structure):
        _fields_ = [
            ("allocation_size", ctypes.c_int64),
            ("end_of_file", ctypes.c_int64),
            ("number_of_links", wintypes.DWORD),
            ("delete_pending", ctypes.c_ubyte),
            ("directory", ctypes.c_ubyte),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create.restype = wintypes.HANDLE
    query = kernel.GetFileInformationByHandleEx
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    query.restype = wintypes.BOOL
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL

    file_read_attributes = 0x80
    share_read_write_delete = 0x07
    open_existing = 3
    open_reparse_point = 0x00200000
    open_no_recall = 0x00100000
    file_standard_info = 1
    invalid_handle = ctypes.c_void_p(-1).value

    # Extended-length paths also support UNC shares. Do not resolve links.
    filename = str(path.absolute())
    prefix = "\\\\?\\"
    if not filename.startswith(prefix):
        if filename.startswith("\\\\"):
            filename = prefix + "UNC\\" + filename[2:]
        else:
            filename = prefix + filename
    handle = create(
        filename,
        file_read_attributes,
        share_read_write_delete,
        None,
        open_existing,
        open_reparse_point | open_no_recall,
        None,
    )
    if handle is None or handle == invalid_handle:
        return None
    try:
        info = FileStandardInfo()
        if not query(handle, file_standard_info, ctypes.byref(info), ctypes.sizeof(info)):
            return None
        if info.directory or info.delete_pending or info.end_of_file != expected.st_size:
            return None
        # Reject a path replaced or converted to a reparse point mid-scan.
        current = path.lstat()
        if entry_kind(current) != "file" or file_identity(current) != file_identity(expected):
            return None
        return info.allocation_size if info.allocation_size >= 0 else None
    except OSError:
        return None
    finally:
        close(handle)


def allocated_size(path: Path, info: os.stat_result) -> int | None:
    """Return allocated bytes for an ordinary file, or None if unavailable."""
    if entry_kind(info) != "file":
        return None
    blocks = getattr(info, "st_blocks", None)
    if blocks is not None:
        return blocks * 512
    if sys.platform == "win32":
        return windows_allocated_size(path, info)
    return None


def file_identity(info: os.stat_result) -> tuple[int, int, int, int]:
    """Identity and content metadata used to detect concurrent changes."""
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def checksum(path: Path, algorithm: str, expected: os.stat_result) -> str:
    """Hash a regular file, checking its identity and modification metadata."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or file_identity(before) != file_identity(expected):
            raise OSError("file changed before hashing")
        digest = hashlib.new(algorithm)
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        if file_identity(os.fstat(stream.fileno())) != file_identity(before):
            raise OSError("file changed during hashing")
    return digest.hexdigest()


class IgnoreRules:
    """Portable wildcard exclusions, or Git-style rules via Pathspec."""

    def __init__(self, options: ScanOptions, enhanced: bool) -> None:
        self.patterns = options.exclude
        self.git = None
        if options.ignore_lines:
            # Partial Git semantics would silently change the scan scope.
            # Reject this operation in portable mode instead.
            if not enhanced:
                raise ValueError("--exclude-from requires the installed edition with Pathspec")
            try:
                from pathspec import GitIgnoreSpec
            except ImportError as error:
                raise ValueError("--exclude-from requires Pathspec") from error
            self.git = GitIgnoreSpec.from_lines(options.ignore_lines)

    def matches(self, relative: str, directory: bool) -> bool:
        name = relative.rsplit("/", 1)[-1]
        if any(
            fnmatch.fnmatchcase(relative, pattern) or fnmatch.fnmatchcase(name, pattern)
            for pattern in self.patterns
        ):
            return True
        return bool(self.git and self.git.match_file(relative + ("/" if directory else "")))


def scan(
    root: Path,
    options: ScanOptions,
    enhanced: bool = False,
    progress: ProgressCallback | None = None,
) -> Inventory:
    """Traverse iteratively, without following links or scanning past depth.

    Recursive size calculation extends the same traversal without retaining
    entries beyond the visible depth. Sizes are logical bytes, not disk blocks.
    """
    start = time.monotonic()
    root = root.absolute()
    if not root.is_dir() or entry_kind(root.lstat()) != "directory":
        raise ValueError(f"Not an ordinary directory: {root}")
    root_device = root.stat().st_dev
    rules = IgnoreRules(options, enhanced)
    result = Inventory(str(root), options, ignore_engine="pathspec" if rules.git else "none")
    if options.depth == 0 and not options.folder_sizes:
        return result

    # A stack of directory frames avoids Python recursion limits and allows
    # child totals to propagate to the parent when the frame is finished.
    @dataclass
    class Frame:
        path: Path
        relative: str
        level: int
        output: list[Entry] | None
        node: Entry | None
        items: list[os.DirEntry] = field(default_factory=list)
        index: int = 0
        total: int = 0
        allocated: int = 0
        allocated_complete: bool = True
        unique: int = 0
        hardlinks: dict[tuple[int, int], tuple[int, int | None]] = field(default_factory=dict)
        complete: bool = True

    def make_frame(
        path: Path, relative: str, level: int, output: list[Entry] | None, node: Entry | None
    ) -> Frame:
        frame = Frame(path, relative, level, output, node)
        try:
            # Recheck directory type before opening a pending directory.
            if entry_kind(path.lstat()) != "directory":
                raise OSError("entry is no longer an ordinary directory")
            with os.scandir(path) as iterator:
                frame.items = list(iterator)
                if node is not None:
                    node.physically_empty = not frame.items
        except OSError as error:
            frame.complete = False
            result.warn(relative or ".", str(error))
            if node:
                node.error = str(error)
        return frame

    stack = [make_frame(root, "", 0, result.entries if options.depth != 0 else None, None)]
    last_progress = start
    while stack:
        frame = stack[-1]
        if frame.index >= len(frame.items):
            stack.pop()
            if frame.node is not None and options.folder_sizes:
                frame.node.folder_size = frame.total
                frame.node.folder_size_complete = frame.complete
                frame.node.folder_unique = frame.unique + sum(
                    size for size, _ in frame.hardlinks.values()
                )
                frame.node.folder_allocated = (
                    frame.allocated + sum(blocks or 0 for _, blocks in frame.hardlinks.values())
                    if frame.allocated_complete
                    else None
                )
                frame.node.folder_allocated_complete = frame.complete and frame.allocated_complete
            if stack:
                stack[-1].total += frame.total
                parent = stack[-1]
                parent.complete &= frame.complete
                parent.allocated += frame.allocated
                parent.allocated_complete &= frame.allocated_complete
                parent.unique += frame.unique
                # Merge hard-link identities, counting each inode once per subtree.
                if len(parent.hardlinks) < len(frame.hardlinks):
                    parent.hardlinks, frame.hardlinks = frame.hardlinks, parent.hardlinks
                parent.hardlinks.update(frame.hardlinks)
            elif options.folder_sizes:
                result.root_size = frame.total
                result.root_size_complete = frame.complete
                result.root_unique = frame.unique + sum(
                    size for size, _ in frame.hardlinks.values()
                )
                result.root_allocated = (
                    frame.allocated + sum(blocks or 0 for _, blocks in frame.hardlinks.values())
                    if frame.allocated_complete
                    else None
                )
                result.root_allocated_complete = frame.complete and frame.allocated_complete
            continue
        item = frame.items[frame.index]
        frame.index += 1
        relative = f"{frame.relative}/{item.name}" if frame.relative else item.name
        path = Path(item.path)
        try:
            # DirEntry.stat on Windows can omit inode, device and link count.
            info = path.lstat() if sys.platform == "win32" else item.stat(follow_symlinks=False)
        except OSError as error:
            frame.complete = False
            result.warn(relative, str(error))
            continue
        kind = entry_kind(info)
        hidden = is_hidden(item.name, info)
        if (hidden and not options.hidden) or rules.matches(relative, kind == "directory"):
            result.excluded += 1
            result.excluded_paths.append(relative)
            continue
        if options.one_filesystem and info.st_dev != root_device:
            result.excluded += 1
            result.boundary_paths.append(relative)
            continue
        level = frame.level + 1
        visible = frame.output is not None and (options.depth is None or level <= options.depth)
        result.visited += 1
        allocated = None
        if kind == "file":
            frame.total += info.st_size
            result.bytes_seen += info.st_size
            allocated = allocated_size(path, info)
            frame.allocated_complete &= allocated is not None
            if info.st_nlink > 1 and info.st_ino:
                frame.hardlinks[(info.st_dev, info.st_ino)] = (info.st_size, allocated)
            else:
                frame.unique += info.st_size
                frame.allocated += allocated or 0
        node = None
        if visible and frame.output is not None:
            node = Entry(
                path=relative,
                kind=kind,
                size=info.st_size if kind == "file" else None,
                allocated=allocated if kind == "file" else None,
                hardlink_count=info.st_nlink if kind == "file" else None,
                storage_key=f"{info.st_dev}:{info.st_ino}"
                if kind == "file" and info.st_nlink > 1 and info.st_ino
                else None,
                created=creation_time(info),
                modified=info.st_mtime,
                accessed=info.st_atime,
                modified_ns=info.st_mtime_ns,
                permissions=stat.filemode(info.st_mode),
                owner=owner_name(info),
                hidden=hidden,
                added=date_added(path) if options.date_added else None,
            )
            frame.output.append(node)
            if kind == "link":
                try:
                    node.target = os.readlink(path)
                except OSError:
                    pass
            if kind == "file" and options.hash_algorithm:
                try:
                    node.digest = checksum(path, options.hash_algorithm, info)
                except OSError as error:
                    node.error = str(error)
                    result.warn(relative, str(error))
        if kind == "directory":
            descend = options.depth is None or level < options.depth
            if node:
                node.limited = not descend
            if descend or options.folder_sizes:
                stack.append(
                    make_frame(
                        path, relative, level, node.children if node and descend else None, node
                    )
                )
        now = time.monotonic()
        if progress and now - last_progress >= 0.15:
            progress(result)
            last_progress = now
    result.elapsed = time.monotonic() - start
    return result


# ====================================================================
# INVENTORY
# ====================================================================



import fnmatch
import json
import math
import re
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator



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


# ====================================================================
# RENDER
# ====================================================================



import os
import shutil
import sys
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Iterator


COLUMNS = (
    "size",
    "allocated",
    "unique",
    "created",
    "added",
    "modified",
    "accessed",
    "permissions",
    "owner",
    "extension",
    "target",
    "hidden",
    "digest",
)
DEFAULT_COLUMNS = ("size", "created", "modified")


def safe_text(value: str) -> str:
    """Escape terminal control characters, including filename escape codes."""
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in value)


def human_size(size: int | None, exact: bool = False) -> str:
    if size is None:
        return "N/A"
    if exact or size < 1000:
        return f"{size:,} B"
    value = float(size)
    for unit in ("kB", "MB", "GB", "TB", "PB", "EB"):
        value /= 1000
        if value < 1000 or unit == "EB":
            return f"{value:,.2f}".rstrip("0").rstrip(".") + " " + unit
    return str(size)


def format_column(entry: Entry, column: str, args) -> str:
    if column in ("allocated", "unique"):
        if entry.kind == "directory":
            value = entry.folder_allocated if column == "allocated" else entry.folder_unique
            complete = (
                entry.folder_allocated_complete
                if column == "allocated"
                else entry.folder_size_complete
            )
            return human_size(value, args.bytes) + (
                " (partial)" if value is not None and not complete else ""
            )
        return human_size(entry.allocated if column == "allocated" else entry.size, args.bytes)
    if column == "size":
        size = effective_size(entry)
        if entry.kind == "directory" and size is not None and not entry.folder_size_complete:
            return human_size(size, args.bytes) + " (partial)"
        return human_size(size, args.bytes)
    if column in ("created", "added", "modified", "accessed"):
        value = getattr(entry, column)
        if value is None:
            return "N/A"
        try:
            return datetime.fromtimestamp(value).strftime(args.date_format)
        except (ValueError, OverflowError, OSError):
            return "N/A"
    if column == "extension":
        return safe_text(Path(entry.name).suffix) or "N/A"
    if column == "hidden":
        return "yes" if entry.hidden else "no"
    return safe_text(str(getattr(entry, column) or "N/A"))


def tree_rows(entries: list[Entry], ascii_only: bool = False) -> Iterator[tuple[str, Entry]]:
    tee, elbow, vertical = ("|-- ", "`-- ", "|   ") if ascii_only else ("├── ", "└── ", "│   ")
    stack = [
        (entry, "", index == len(entries) - 1)
        for index, entry in reversed(list(enumerate(entries)))
    ]
    while stack:
        entry, prefix, last = stack.pop()
        yield prefix + (elbow if last else tee), entry
        child_prefix = prefix + ("    " if last else vertical)
        stack.extend(
            (child, child_prefix, index == len(entry.children) - 1)
            for index, child in reversed(list(enumerate(entry.children)))
        )


def display_name(entry: Entry, root: str, args) -> str:
    name = str(Path(root) / entry.path) if args.absolute else entry.name
    suffix = (
        "/"
        if entry.kind == "directory"
        else "@"
        if entry.kind == "link"
        else " [special]"
        if entry.kind == "special"
        else ""
    )
    marker = (" ..." if args.ascii else " …") if entry.limited else ""
    if entry.error:
        marker += " [warning]"
    return safe_text(name) + suffix + marker


def cell_width(value: str) -> int:
    return sum(
        0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in "WF" else 1
        for char in value
    )


def pad(value: str, width: int, right: bool = False) -> str:
    spaces = " " * max(0, width - cell_width(value))
    return spaces + value if right else value + spaces


def summary_text(entries: list[Entry], inventory: Inventory) -> str:
    stats = summary(entries)
    counts = stats["counts"]
    parts = [
        f"{counts['directory']:,} directories",
        f"{counts['file']:,} files",
        f"{human_size(stats['bytes'])} displayed file bytes",
    ]
    if counts["link"]:
        parts.append(f"{counts['link']:,} links")
    if counts["special"]:
        parts.append(f"{counts['special']:,} special entries")
    if stats["limited"]:
        parts.append(f"{stats['limited']:,} depth-limited")
    if inventory.excluded:
        parts.append(f"{inventory.excluded:,} excluded entries")
    if inventory.source_filtered:
        parts.append("filtered source snapshot")
    if inventory.warnings:
        parts.append(f"{len(inventory.warnings):,} warnings; incomplete scan")
    return " | ".join(parts)


def basic_lines(
    inventory: Inventory, entries: list[Entry], columns: tuple[str, ...], args, color: bool = False
) -> Iterator[str]:
    yield safe_text(inventory.root)
    rows = [
        (prefix, entry, [format_column(entry, column, args) for column in columns])
        for prefix, entry in tree_rows(entries, args.ascii)
    ]
    widths = [
        max([len(column.upper())] + [cell_width(values[index]) for _, _, values in rows])
        for index, column in enumerate(columns)
    ]
    wide = sum(widths) + 2 * len(widths) + 24 <= (
        args.width or shutil.get_terminal_size((100, 24)).columns
    )
    if columns and wide:
        yield (
            "  ".join(
                pad(column.upper(), width, column == "size")
                for column, width in zip(columns, widths)
            )
            + "  NAME"
        )
    for prefix, entry, values in rows:
        name = display_name(entry, inventory.root, args)
        if color and entry.kind in ("directory", "link"):
            name = ("\x1b[36m" if entry.kind == "directory" else "\x1b[35m") + name + "\x1b[0m"
        if columns and wide:
            yield (
                "  ".join(
                    pad(value, width, column == "size")
                    for value, width, column in zip(values, widths, columns)
                )
                + "  "
                + prefix
                + name
            )
        else:
            yield prefix + name
            if columns:
                yield (
                    " " * cell_width(prefix)
                    + "  "
                    + " | ".join(f"{column}: {value}" for column, value in zip(columns, values))
                )
    yield ""
    yield summary_text(entries, inventory)


def color_enabled(args) -> bool:
    if args.plain or args.no_color or args.color == "never":
        return False
    if args.color == "always":
        return True
    return (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
        and (os.name != "nt" or bool(os.environ.get("WT_SESSION") or os.environ.get("ANSICON")))
    )


def render_tree(
    inventory: Inventory, entries: list[Entry], columns: tuple[str, ...], args, enhanced: bool
) -> None:
    if not enhanced or args.plain:
        for line in basic_lines(inventory, entries, columns, args, color_enabled(args)):
            print(line)
        return
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    console = Console(
        width=args.width,
        no_color=not color_enabled(args),
        force_terminal=True if args.color == "always" and not args.no_color else None,
        markup=False,
        highlight=False,
    )
    console.print(Text(safe_text(inventory.root), style="bold"))
    table = Table.grid(padding=(0, 2))
    for column in columns:
        table.add_column(
            justify="right" if column == "size" else "left", no_wrap=True, style="default"
        )
    table.add_column(ratio=1, overflow="fold")
    wide = console.width >= 25 + sum(
        16 if column in ("created", "added", "modified", "accessed") else 13 for column in columns
    )
    if columns and wide:
        table.add_row(
            *(Text(column.upper(), style="dim bold") for column in columns),
            Text("NAME", style="dim bold"),
        )
    for prefix, entry in tree_rows(entries, args.ascii):
        name = Text(prefix, style="dim")
        name.append(
            display_name(entry, inventory.root, args),
            style="cyan"
            if entry.kind == "directory"
            else "magenta"
            if entry.kind == "link"
            else "default",
        )
        values = [
            Text(format_column(entry, column, args), style="yellow" if column == "size" else "dim")
            for column in columns
        ]
        if columns and wide:
            table.add_row(*values, name)
        else:
            console.print(name)
            if columns:
                console.print(
                    Text(
                        " " * cell_width(prefix)
                        + "  "
                        + " | ".join(
                            f"{column}: {value.plain}" for column, value in zip(columns, values)
                        ),
                        style="dim",
                    )
                )
    if columns and wide:
        console.print(table)
    console.print()
    console.print(Text(summary_text(entries, inventory), style="dim"))


def render_usage(inventory: Inventory, entries: list[Entry], args) -> None:
    if inventory.root_size is None:
        raise ValueError("usage requires a snapshot with recursive folder sizes")
    total = inventory.root_size
    print(safe_text(inventory.root))
    print(
        f"Logical size: {human_size(total)}"
        + (" (partial)" if not inventory.root_size_complete else "")
    )
    print(f"Unique logical bytes (hard links counted once): {human_size(inventory.root_unique)}")
    print(
        f"Allocated file bytes (hard links counted once): {human_size(inventory.root_allocated)}"
        + (
            " (partial)"
            if inventory.root_allocated is not None and not inventory.root_allocated_complete
            else ""
        )
    )
    width = min(32, max(8, (args.width or shutil.get_terminal_size((80, 24)).columns) // 3))
    for entry in sorted(entries, key=lambda item: effective_size(item) or 0, reverse=True):
        value = effective_size(entry) or 0
        ratio = value / total if total else 0
        filled = round(ratio * width)
        bar = ("#" if args.ascii else "█") * filled + ("." if args.ascii else "░") * (
            width - filled
        )
        print(
            f"{bar}  {ratio:6.1%}  {human_size(value):>12}  {safe_text(entry.name)}"
            + (" [partial]" if entry.kind == "directory" and not entry.folder_size_complete else "")
        )


# ====================================================================
# EXPORTERS
# ====================================================================



import csv
import html
import io
import json
import os
import tempfile
from pathlib import Path


HTML_STYLE = """
:root{color-scheme:light dark;--bg:#fcfcf8;--ink:#222720;--muted:#566055;--rule:#c9d0c5;--accent:#285b43;--hover:#edf2e9}
@media(prefers-color-scheme:dark){:root{--bg:#161b17;--ink:#e5e8e0;--muted:#aeb9aa;--rule:#3c4940;--accent:#9bd8ad;--hover:#242d26}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--ink);margin:0;font:15px/1.55 system-ui,sans-serif}
main{max-width:1440px;margin:auto;padding:clamp(20px,5vw,64px)}header{display:flex;justify-content:space-between;align-items:baseline;gap:20px;border-bottom:1px solid var(--rule);padding-bottom:14px}
.brand{font:600 20px Georgia,serif;letter-spacing:.01em}h1{font:normal clamp(25px,4vw,42px)/1.2 Georgia,serif;overflow-wrap:anywhere;margin:32px 0 8px}p{margin:8px 0}.muted,small{color:var(--muted)}
.stats{display:flex;flex-wrap:wrap;gap:16px 48px;margin:30px 0;border-bottom:1px solid var(--rule);padding-bottom:24px}.stats strong{display:block;font:normal 28px Georgia,serif;font-variant-numeric:tabular-nums}.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:16px 0}input,button,select{font:inherit;color:inherit;background:var(--bg);border:1px solid var(--rule);border-radius:0;padding:7px 12px}input{flex:1;min-width:180px}button,select{cursor:pointer}button:hover,button:focus-visible{background:var(--hover)}:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--rule);vertical-align:top}th{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);white-space:nowrap}th button{border:none;padding:0;color:inherit;font-size:inherit;letter-spacing:inherit;text-transform:inherit}td.num{text-align:right;white-space:nowrap}td.meta{color:var(--muted);white-space:nowrap}td.name{min-width:240px;overflow-wrap:anywhere}tr:hover{background:var(--hover)}.dir{color:var(--accent);font-weight:600}button.branch{padding:0 5px 0 0;border:0;background:transparent;min-width:20px;text-align:left}.file-spacer{display:inline-block;width:20px}.warn{border-left:3px solid #b77827;padding-left:12px;margin:16px 0}footer{margin-top:30px;color:var(--muted);font-size:12px}.hidden{display:none}@media print{.controls{display:none}main{padding:0}}
"""
HTML_SCRIPT = """
const entries = JSON.parse(document.getElementById('inventory').textContent);
const children = new Map();
for (const e of entries) {
    const i = e.path.lastIndexOf('/');
    e.parent = i < 0 ? '' : e.path.slice(0, i);
    if (!children.has(e.parent))
        children.set(e.parent, []);
    children.get(e.parent).push(e);
}
const byPath = new Map(entries.map(e => [e.path, e]));
const open = new Set(entries.filter(e => e.kind === 'directory' && !e.parent).map(e => e.path));
const body = document.querySelector('tbody'), search = document.querySelector('#search'), kind = document.querySelector('#kind');
let sort = 'original', descending = false;
function cell(row, text, cls) { const td = document.createElement('td'); td.className = cls; td.textContent = text; row.append(td); return td; }
function draw() {
    const term = search.value.toLocaleLowerCase();
    const filtering = !!term || kind.value !== 'all';
    const keep = new Set();
    if (filtering) {
        for (const e of entries) {
            if ((!term || e.path.toLocaleLowerCase().includes(term)) && (kind.value === 'all' || e.kind === kind.value)) {
                let p = e.path;
                while (p && !keep.has(p)) {
                    keep.add(p);
                    p = byPath.get(p)?.parent || '';
                }
            }
        }
    }
    const ordered = (parent) => { const a = [...(children.get(parent) || [])]; if (sort === 'original')
        return a; return a.sort((x, y) => { if ((x.kind === 'directory') !== (y.kind === 'directory'))
        return x.kind === 'directory' ? -1 : 1; const v = x.raw[sort], w = y.raw[sort]; if (v == null)
        return w == null ? 0 : 1; if (w == null)
        return -1; const cmp = typeof v === 'number' && typeof w === 'number' ? v - w : String(v).localeCompare(String(w)); return descending ? -cmp : cmp; }); };
    const fragment = document.createDocumentFragment();
    const stack = ordered('').reverse().map(e => [e, 0]);
    let count = 0;
    while (stack.length) {
        const [e, level] = stack.pop();
        if (filtering && !keep.has(e.path))
            continue;
        const row = document.createElement('tr');
        const td = cell(row, '', 'name');
        td.style.paddingLeft = (12 + Math.min(level, 40) * 16) + 'px';
        if (e.kind === 'directory' && children.has(e.path)) {
            const b = document.createElement('button');
            b.className = 'branch';
            b.textContent = open.has(e.path) || filtering ? '▾' : '▸';
            b.setAttribute('aria-label', 'Toggle ' + e.name);
            b.dataset.path = e.path;
            b.setAttribute('aria-expanded', String(open.has(e.path) || filtering));
            b.onclick = () => { const wasOpen = open.has(e.path); if (wasOpen)
                open.delete(e.path);
            else
                open.add(e.path); draw(); const next = [...body.querySelectorAll('button')].find(x => x.dataset.path === e.path); next?.focus(); };
            td.append(b);
        }
        else {
            const s = document.createElement('span');
            s.className = 'file-spacer';
            td.append(s);
        }
        const label = document.createElement('span');
        label.className = e.kind === 'directory' ? 'dir' : '';
        label.textContent = e.name;
        td.append(label);
        td.title = e.path;
        for (const [key, val] of Object.entries(e.display))
            cell(row, val, key === 'size' ? 'num' : 'meta');
        fragment.append(row);
        count++;
        if (open.has(e.path) || filtering) {
            for (const child of ordered(e.path).reverse())
                stack.push([child, level + 1]);
        }
    }
    body.replaceChildren(fragment);
    document.querySelector('#count').textContent = count.toLocaleString() + ' rows visible';
}
search.addEventListener('input', draw);
kind.addEventListener('change', draw);
document.querySelector('#expand').onclick = () => { for (const e of entries)
    if (e.kind === 'directory')
        open.add(e.path); draw(); };
document.querySelector('#collapse').onclick = () => { open.clear(); draw(); };
document.querySelectorAll('th button').forEach(b => b.onclick = () => { const key = b.dataset.sort; descending = sort === key ? !descending : false; sort = key; document.querySelectorAll('th').forEach(th => th.removeAttribute('aria-sort')); b.parentElement.setAttribute('aria-sort', descending ? 'descending' : 'ascending'); draw(); });
draw();
"""


def html_report(inventory: Inventory, entries: list[Entry], columns: tuple[str, ...], args) -> str:
    stats = summary(entries)
    rows = []
    for entry in flatten(entries):
        raw = entry.record()
        raw["name"] = entry.name.casefold()
        raw["size"] = entry.folder_size if entry.kind == "directory" else entry.size
        raw["allocated"] = entry.folder_allocated if entry.kind == "directory" else entry.allocated
        raw["unique"] = entry.folder_unique if entry.kind == "directory" else entry.size
        # Include only metadata needed by visible sort columns.
        raw = {key: value for key, value in raw.items() if key in (*columns, "name")}
        rows.append(
            {
                "path": entry.path,
                "kind": entry.kind,
                "name": display_name(entry, inventory.root, args),
                "raw": raw,
                "display": {column: format_column(entry, column, args) for column in columns},
            }
        )
    # Escape '<' in embedded JSON, preventing a filename from ending the script.
    payload = json.dumps(rows, ensure_ascii=True).replace("<", "\\u003c")
    esc = html.escape
    headers = "".join(
        f'<th scope="col"><button data-sort="{column}">{column}</button></th>' for column in columns
    )
    warnings = "".join(f"<li>{esc(warning)}</li>" for warning in inventory.warnings)
    warning_block = (
        f'<details class="warn"><summary>{len(inventory.warnings)} warnings: inventory incomplete</summary><ul>{warnings}</ul></details>'
        if warnings
        else ""
    )
    if inventory.source_incomplete and not inventory.source_filtered and not inventory.warnings:
        warning_block = '<p class="warn">Saved inventory is marked incomplete.</p>'
    depth = "all" if inventory.options.depth is None else str(inventory.options.depth)
    provenance = f"Captured {inventory.captured_at} | {inventory.host_platform} | " + (
        "filtered source" if inventory.source_filtered else "capture scope recorded"
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="author" content="Prajwal Bhattaram"><title>inspectdir | Inventory</title><style>{HTML_STYLE}</style></head><body><main><header><span class="brand">inspectdir</span><small>Directory inventory</small></header><h1>{esc(inventory.root)}</h1><p class="muted">Depth {depth} | {stats["limited"]} depth-limited branches | {inventory.excluded} excluded entries</p><div class="stats"><div><strong>{stats["counts"]["directory"]:,}</strong>Directories</div><div><strong>{stats["counts"]["file"]:,}</strong>Files</div><div><strong>{human_size(stats["bytes"])}</strong>Displayed file bytes</div></div><p class="muted">{esc(provenance)}</p>{warning_block}<div class="controls"><input id="search" type="search" aria-label="Search inventory" placeholder="Search names and paths"><select id="kind" aria-label="Entry type"><option value="all">All types</option><option value="directory">Directories</option><option value="file">Files</option><option value="link">Links</option><option value="special">Special entries</option></select><button id="expand">Expand all</button><button id="collapse">Collapse all</button></div><p class="muted" id="count" aria-live="polite"></p><div class="table-wrap"><table><thead><tr><th scope="col"><button data-sort="name">Name</button></th>{headers}</tr></thead><tbody></tbody></table></div><noscript>Enable JavaScript to browse this offline inventory.</noscript><footer>inspectdir | Offline report | Logical file sizes; unavailable metadata is marked N/A.</footer></main><script id="inventory" type="application/json">{payload}</script><script>{HTML_SCRIPT}</script></body></html>"""


def atomic_write(path: Path, content: str, overwrite: bool) -> None:
    """Publish an export without silently overwriting a pre-existing file."""
    if not path.parent.is_dir():
        raise ValueError(f"output parent does not exist: {path.parent}")
    if not overwrite:
        # Exclusive creation avoids replacing another file if it appears
        # between checking the destination and opening it.
        with path.open("x", encoding="utf-8", newline="") as stream:
            stream.write(content)
        return
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def export_inventory(
    path: Path,
    inventory: Inventory,
    entries: list[Entry],
    columns: tuple[str, ...],
    args,
    filtered: bool,
) -> None:
    extension = path.suffix.lower()
    if extension == ".json":
        content = (
            json.dumps(snapshot(inventory, entries, filtered), ensure_ascii=True, indent=2) + "\n"
        )
    elif extension == ".csv":
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(
            ["path", "kind", *("size_bytes" if column == "size" else column for column in columns)]
        )
        for entry in flatten(entries):
            # Protect spreadsheet users against formula interpretation of paths
            # and other filesystem-controlled text fields.
            values = [entry.path, entry.kind]
            for column in columns:
                if column == "size":
                    size = effective_size(entry)
                    complete = entry.kind != "directory" or entry.folder_size_complete
                    values.append(str(size) if size is not None and complete else "")
                else:
                    values.append(format_column(entry, column, args))
            writer.writerow(
                [
                    "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value
                    for value in values
                ]
            )
        content = buffer.getvalue()
    elif extension == ".html":
        content = html_report(inventory, entries, columns, args)
    elif extension == ".md":
        text = "\n".join(basic_lines(inventory, entries, columns, args))
        # An indented code block cannot be closed by a malicious filename.
        content = (
            "# Directory inventory\n\n"
            + "\n".join("    " + line for line in text.splitlines())
            + "\n"
        )
    elif extension == ".txt":
        content = "\n".join(basic_lines(inventory, entries, columns, args)) + "\n"
    else:
        raise ValueError("export extension must be .txt, .html, .csv, .json or .md")
    atomic_write(path, content, args.overwrite)


def export_comparison(
    path: Path, changes: list[tuple[str, str]], counts: dict, old: dict, result: Inventory, args
) -> None:
    """Publish a comparison with explicit verification mode and status labels."""
    if path.suffix.lower() != ".html":
        raise ValueError("comparison export requires an .html destination")
    esc = html.escape
    rows = "".join(
        f"<tr><td>{esc(status)}</td><td>{esc(name)}</td></tr>" for status, name in changes
    )
    totals = " | ".join(f"{count:,} {status}" for status, count in counts.items())
    report = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="author" content="Prajwal Bhattaram"><title>inspectdir | Comparison</title><style>{HTML_STYLE}</style></head><body><main><header>inspectdir | Comparison</header><h1>Inventory comparison</h1><p>Before: {esc(str(old.get("root", "unknown")))}</p><p>After: {esc(result.root)}</p><p>Mode: {esc(args.compare_mode)} | Hash: {esc(str(old.get("hash_algorithm") or "none"))}</p><p>{esc(totals)}</p><table><thead><tr><th>Status</th><th>Path</th></tr></thead><tbody>{rows}</tbody></table></main></body></html>"""
    atomic_write(path, report, args.overwrite)


# ====================================================================
# DOCUMENTATION
# ====================================================================



import argparse

EXAMPLES = """inspectdir . -d 2
inspectdir ~/Projects -d all --details --folder-sizes
inspectdir . -d 3 --columns size,created,modified,added
inspectdir . -d all --match '*.pdf' --min-size 10MB
inspectdir . -d all --modified-within 7d
inspectdir . --usage
inspectdir . -d all --hash sha256 -o before.json
inspectdir . --compare before.json
inspectdir . --details -o inventory.html
inspectdir . --exclude .git node_modules --summary"""

MANUAL_NOTES = """Depth 0 displays only the root; depth 1 displays immediate children.
The default is 2. A trailing ellipsis marks a depth-limited directory, not
necessarily a nonempty directory. Hidden entries are excluded unless --hidden
is supplied. Exclusions prune subtrees. Symbolic links and Windows reparse
points are never followed. The root itself must be an ordinary directory.

Logical sizes count each path; unique sizes count hard links once per subtree.
Allocated sizes use filesystem-reported file blocks on Unix or allocation
metadata on Windows (N/A if unavailable). They exclude directory overhead and
may count shared copy-on-write blocks more than once. Recursive folder
sizes include eligible descendants beyond the display depth, and exclude
hidden or excluded entries. They can be partial after an error.

Created means filesystem birth time where exposed by Python. Unix ctime is
not creation time. Added means macOS Finder/Spotlight date added when available;
elsewhere it is N/A. Access timestamps may be disabled, delayed, or updated by
reading file contents. Windows mode bits are not an ACL; owner is unavailable.
Dates are displayed in local time; JSON stores epoch seconds and mtime ns.

A snapshot is a versioned inventory of relative paths. Comparison inherits
its traversal scope when none is specified. A different scope, filtered
snapshot or scan warnings cause rejection. Default file comparison uses size
and mtime; checksummed comparison uses size and digest, ignoring timestamp-only
changes by default. --compare-mode all separates file metadata differences
from content changes; content and all require checksums. --from opens an
inventory offline; combine with --compare to compare two snapshots. Links compare by target. Directories compare by presence/type.
Snapshots are not atomic filesystem snapshots: concurrent changes can affect
results. Never treat a metadata-only comparison as proof of equal content.

Filters retain ancestor directories for context. --empty means physically
empty (including hidden entries) and fully inspected. --exclude-from uses
Pathspec in the installed edition; the file is interpreted relative to the
scan root. Nested ignore files are not discovered automatically.

TXT, Markdown and HTML preserve the tree; CSV is flat and protects formula-like text.
JSON preserves raw metadata, scope and warnings. Exports require an explicit
path and refuse to overwrite existing files unless --overwrite is supplied.
Keep snapshots outside the scanned tree to avoid inventorying the export.

Exit codes: 0 success; 1 input, installation or I/O error; 2 argument syntax;
3 incomplete scan; 4 comparison differences; 130 interrupted.

Portable mode needs Python 3.10 or newer. Installed mode adds Rich, Pathspec,
Platformdirs and Pyperclip. No network is used for scanning. Installation can
use the network to obtain dependencies. Native help and PATH integration may
require a new shell. See --doctor and installation documentation.
"""


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="inspectdir",
        description="Inspect directory trees, metadata, storage and snapshots.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Use --manual for the full reference and --examples for worked commands.",
    )
    parser.add_argument("path", nargs="?", help="directory to inspect (interactive if omitted)")
    traversal = parser.add_argument_group("Traversal")
    traversal.add_argument(
        "-d", "--depth", metavar="N|all", help="maximum displayed depth (default 2)"
    )
    traversal.add_argument(
        "--one-filesystem", action="store_true", help="skip entries on other filesystem devices"
    )
    traversal.add_argument("--hidden", action="store_true", help="include hidden entries")
    traversal.add_argument(
        "--exclude",
        nargs="+",
        default=[],
        metavar="PATTERN",
        help="exclude wildcard names or relative paths",
    )
    traversal.add_argument(
        "--exclude-from",
        metavar="FILE",
        help="Git-style exclusions from one file (installed edition)",
    )
    selection = parser.add_argument_group("Selection and sorting")
    selection.add_argument("--dirs-only", action="store_true", help="display directories only")
    selection.add_argument("--empty", action="store_true", help="find verified empty directories")
    selection.add_argument(
        "--match",
        nargs="+",
        default=[],
        metavar="PATTERN",
        help="match filenames or relative paths",
    )
    selection.add_argument(
        "--extensions", nargs="+", default=[], metavar="EXT", help="include file extensions"
    )
    selection.add_argument("--min-size", help="minimum logical size (e.g. 100MB, 2GiB)")
    selection.add_argument(
        "--modified-since", metavar="DATE", help="ISO date or datetime, local time"
    )
    selection.add_argument(
        "--modified-within", metavar="DURATION", help="recent changes, e.g. 7d or 12h"
    )
    selection.add_argument(
        "--sort",
        choices=("name", "size", "created", "added", "modified", "accessed"),
        default="name",
        help="sort within directories",
    )
    selection.add_argument(
        "--descending", action="store_true", help="reverse sort order within entry types"
    )
    metadata = parser.add_argument_group("Metadata and inspection")
    metadata.add_argument("--sizes", action="store_true", help="display file sizes")
    metadata.add_argument(
        "--details", action="store_true", help="display size, created and modified dates"
    )
    metadata.add_argument(
        "--columns",
        metavar="LIST",
        help="comma-separated metadata fields: size, allocated, unique, created, added, modified, accessed, permissions, owner, extension, target, hidden, digest",
    )
    metadata.add_argument(
        "--folder-sizes", action="store_true", help="calculate full eligible descendant sizes"
    )
    metadata.add_argument("--bytes", action="store_true", help="show exact byte counts")
    metadata.add_argument(
        "--date-format", default="%Y-%m-%d %H:%M", help="strftime format for displayed dates"
    )
    metadata.add_argument(
        "--hash",
        choices=("sha256", "sha512", "blake2b"),
        help="calculate content checksums for displayed files",
    )
    metadata.add_argument(
        "--summary", action="store_true", help="append counts and size breakdown by extension"
    )
    metadata.add_argument("--usage", action="store_true", help="show storage by top-level entry")
    metadata.add_argument(
        "--from", dest="from_snapshot", metavar="SNAPSHOT", help="inspect a saved inventory offline"
    )
    metadata.add_argument(
        "--compare-mode",
        choices=("default", "content", "all"),
        default="default",
        help="verify content or report metadata differences separately (requires hashes)",
    )
    metadata.add_argument(
        "--rename-candidates",
        action="store_true",
        help="show possible moves based on equal checksums",
    )
    metadata.add_argument("--compare", metavar="SNAPSHOT", help="compare against a JSON inventory")
    output = parser.add_argument_group("Output")
    output.add_argument(
        "-o", "--output", metavar="FILE", help="export .txt, .html, .csv, .json or .md"
    )
    output.add_argument(
        "--overwrite", action="store_true", help="allow replacing the explicitly named export"
    )
    output.add_argument(
        "--share-safe",
        action="store_true",
        help="omit root, owners, link targets and raw diagnostics from exports; names remain visible",
    )
    output.add_argument("--absolute", action="store_true", help="display absolute paths")
    output.add_argument(
        "--clipboard", action="store_true", help="copy plain-text tree (where available)"
    )
    output.add_argument("--ascii", action="store_true", help="use ASCII branches")
    output.add_argument("--plain", action="store_true", help="use basic renderer without colour")
    output.add_argument("--no-color", action="store_true", help="disable colour")
    output.add_argument(
        "--color", choices=("auto", "always", "never"), default="auto", help="colour policy"
    )
    output.add_argument(
        "--renderer",
        choices=("auto", "basic", "rich"),
        default="auto",
        help="select terminal renderer",
    )
    output.add_argument("--width", type=int, help="override terminal layout width")
    output.add_argument("--no-progress", action="store_true", help="suppress scan progress")
    management = parser.add_argument_group("Help and installation")
    management.add_argument("--manual", action="store_true", help="show full user manual")
    management.add_argument("--examples", action="store_true", help="show example commands")
    management.add_argument("--version", action="store_true", help="show version")
    management.add_argument(
        "--doctor", action="store_true", help="inspect runtime and installation"
    )
    management.add_argument(
        "--install", action="store_true", help="install enhanced edition for this user"
    )
    management.add_argument(
        "--uninstall", action="store_true", help="remove the self-installed edition"
    )
    management.add_argument(
        "--update", action="store_true", help="display supported update instructions"
    )
    management.add_argument(
        "--native-help",
        action="store_true",
        help="install native help and completion for this user",
    )
    return parser


def manual(parser: argparse.ArgumentParser) -> str:
    return (
        parser.format_help()
        + "\nBEHAVIOUR AND LIMITATIONS\n\n"
        + MANUAL_NOTES
        + "\nEXAMPLES\n\n"
        + EXAMPLES
        + "\n"
    )


# ====================================================================
# INSTALLATION
# ====================================================================



import os
import shlex
import shutil
import stat

# Subprocess execution is limited to pip in the owned virtual environment.
import subprocess  # nosec B404
import sys
import venv
from pathlib import Path


DEPENDENCIES = ("rich>=13,<16", "pathspec>=0.12,<2", "platformdirs>=4,<5", "pyperclip>=1.8,<2")
BEGIN = "# BEGIN INSPECTDIR MANAGED PATH"
END = "# END INSPECTDIR MANAGED PATH"


def install_paths() -> tuple[Path, Path]:
    if os.name == "nt":
        base = (
            Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "inspectdir"
        )
        return base, base / "bin"
    return Path.home() / ".local/share/inspectdir", Path.home() / ".local/bin"


def reject_redirected_path(path: Path, anchor: Path) -> None:
    """Reject symlinks and reparse points below the trusted user directory.

    The home directory itself may be redirected by the operating system.
    Never write through an unexpected link beneath it.
    """
    relative = path.absolute().relative_to(anchor.absolute())
    current = anchor
    for part in relative.parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
            raise ValueError(f"refusing redirected installation path: {current}")


def validate_install_paths(base: Path, bin_dir: Path) -> None:
    """Check fixed installation paths before altering any user files."""
    anchor = base.parent if os.name == "nt" else Path.home()
    for path in (
        base,
        bin_dir,
        base / "venv",
        base / "inspectdir.py",
        base / ".inspectdir-owned",
        base / ".inspectdir-path-added",
    ):
        reject_redirected_path(path, anchor)
    for path in native_files():
        reject_redirected_path(path, anchor)
    if os.name != "nt":
        for profile in profile_paths():
            reject_redirected_path(profile, anchor)
            if profile.exists():
                text = profile.read_text(encoding="utf-8")
                if text.count(BEGIN) != text.count(END) or text.count(BEGIN) > 1:
                    raise ValueError(f"invalid inspectdir PATH markers in {profile}")
                if BEGIN in text and text.index(BEGIN) > text.index(END):
                    raise ValueError(f"invalid inspectdir PATH marker order in {profile}")
        fish = Path.home() / ".config/fish/conf.d/inspectdir-path.fish"
        reject_redirected_path(fish, anchor)
        check_managed_destination(fish)


def is_managed(path: Path) -> bool:
    """Recognise only ordinary files with our explicit ownership marker."""
    if path.is_symlink() or not path.is_file():
        return False
    return any(
        line.strip()
        in ("# INSPECTDIR MANAGED", "rem INSPECTDIR MANAGED", '.\\" INSPECTDIR MANAGED')
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
    )


def check_managed_destination(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not is_managed(path)):
        raise ValueError(f"refusing to replace an existing unmanaged file: {path}")


def managed_file(path: Path, content: str) -> None:
    """Never replace an unmanaged file or follow a launcher symlink."""
    check_managed_destination(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def profile_paths() -> list[Path]:
    home = Path.home()
    profiles = [home / name for name in (".profile", ".bashrc", ".zshrc")]
    # Bash login shells use the first existing file in this order.
    for name in (".bash_profile", ".bash_login"):
        profile = home / name
        if profile.exists():
            profiles.append(profile)
            break
    return profiles


def notify_windows_environment() -> None:
    """Tell Explorer that the user environment changed; existing shells retain it."""
    if sys.platform != "win32":
        return

    import ctypes
    from ctypes import wintypes

    send = ctypes.WinDLL("user32", use_last_error=True).SendMessageTimeoutW
    send.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        ctypes.c_size_t,
        wintypes.LPCWSTR,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    send.restype = ctypes.c_ssize_t
    result = ctypes.c_size_t()
    # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG.
    if not send(0xFFFF, 0x001A, 0, "Environment", 0x0002, 1000, ctypes.byref(result)):
        print("PATH changed; sign out and in if a new terminal cannot find inspectdir.")


def change_path(bin_dir: Path, remove: bool = False) -> None:
    if sys.platform == "win32":
        import winreg

        ownership = bin_dir.parent / ".inspectdir-path-added"
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE
        ) as key:
            try:
                value, value_type = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                value, value_type = "", winreg.REG_EXPAND_SZ
            if not isinstance(value, str):
                raise ValueError("Windows user PATH is not a string; edit it manually")
            parts = value.split(";") if value else []
            expected = os.path.normcase(os.path.normpath(str(bin_dir)))

            def matches(part: str) -> bool:
                expanded = os.path.expandvars(part.strip().strip('"'))
                return os.path.normcase(os.path.normpath(expanded)) == expected

            if remove:
                # Do not remove PATH entries that existed before installation.
                if not ownership.is_file():
                    return
                parts = [part for part in parts if not matches(part)]
            elif not any(matches(part) for part in parts):
                parts.append(str(bin_dir))
                ownership.write_text("inspectdir added this PATH entry\n", encoding="utf-8")
            else:
                return
            winreg.SetValueEx(key, "Path", 0, value_type, ";".join(parts))
            if remove:
                ownership.unlink(missing_ok=True)
        notify_windows_environment()
        return
    for profile in profile_paths():
        content = profile.read_text(encoding="utf-8") if profile.exists() else ""
        if BEGIN in content and END in content:
            # An existing complete stanza is already suitable; no rewrite.
            if not remove:
                continue
            start = content.index(BEGIN)
            end = content.index(END, start) + len(END)
            content = content[:start] + content[end:].lstrip("\n")
        elif BEGIN in content or END in content:
            raise ValueError(f"incomplete inspectdir PATH marker in {profile}")
        elif not remove:
            content += "" if not content or content.endswith("\n") else "\n"
            content += (
                f'{BEGIN}\ncase ":$PATH:" in *":$HOME/.local/bin:"*) ;; '
                f'*) export PATH="$HOME/.local/bin:$PATH" ;; esac\n{END}\n'
            )
        else:
            continue
        profile.write_text(content, encoding="utf-8")
    fish = Path.home() / ".config/fish/conf.d/inspectdir-path.fish"
    if remove:
        remove_managed(fish)
    elif (Path.home() / ".config/fish").exists():
        managed_file(fish, '# INSPECTDIR MANAGED\nfish_add_path "$HOME/.local/bin"\n')


def remove_managed(path: Path) -> None:
    if is_managed(path):
        path.unlink()


def native_files() -> dict[Path, str]:
    base, bin_dir = install_paths()
    parser = make_parser()
    options = sorted({flag for action in parser._actions for flag in action.option_strings})
    if os.name == "nt":
        # A script wrapper provides comment-based Get-Help in PowerShell.
        text = manual(parser).replace("#>", "# >")
        wrapper = f'<#\n.SYNOPSIS\nInspect directory trees and metadata.\n.DESCRIPTION\n{text}\n#>\n# INSPECTDIR MANAGED\n& "$PSScriptRoot\\inspectdir.cmd" @args\nexit $LASTEXITCODE\n'
        completion = (
            "# INSPECTDIR MANAGED\nRegister-ArgumentCompleter -Native -CommandName inspectdir -ScriptBlock {\n    param($wordToComplete, $commandAst, $cursorPosition)\n    @("
            + ", ".join("'" + option + "'" for option in options)
            + ") | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_) }\n}\n"
        )
        return {bin_dir / "inspectdir.ps1": wrapper, base / "completion.ps1": completion}
    man_text = manual(parser).replace("\\", r"\e").replace("-", r"\-")
    man_lines = [
        r"\&" + line if line.startswith((".", "'")) else line for line in man_text.splitlines()
    ]
    man = (
        '.\\" INSPECTDIR MANAGED\n.TH INSPECTDIR 1\n.SH NAME\ninspectdir \\- inspect directory trees\n.SH SYNOPSIS\n.nf\n'
        + "\n".join(man_lines)
        + "\n.fi\n"
    )
    bash = (
        '# INSPECTDIR MANAGED\n_inspectdir() { COMPREPLY=( $(compgen -W "'
        + " ".join(options)
        + '" -- "${COMP_WORDS[COMP_CWORD]}") ); }\ncomplete -o default -F _inspectdir inspectdir\n'
    )
    zsh = (
        "#compdef inspectdir\n# INSPECTDIR MANAGED\n_arguments "
        + " ".join(shlex.quote(flag) for flag in options)
        + " '*:directory:_files -/'\n"
    )
    fish = (
        "# INSPECTDIR MANAGED\n"
        + "\n".join(
            "complete -c inspectdir -l " + flag[2:] for flag in options if flag.startswith("--")
        )
        + "\n"
    )
    home = Path.home()
    return {
        home / ".local/share/man/man1/inspectdir.1": man,
        home / ".local/share/bash-completion/completions/inspectdir": bash,
        home / ".local/share/zsh/site-functions/_inspectdir": zsh,
        home / ".config/fish/completions/inspectdir.fish": fish,
    }


def install_native_help() -> None:
    if os.name == "nt" and not (install_paths()[1] / "inspectdir.cmd").exists():
        raise ValueError("PowerShell wrapper requires the self-installed command")
    base, bin_dir = install_paths()
    validate_install_paths(base, bin_dir)
    files = native_files()
    for path in files:
        check_managed_destination(path)
    for path, content in files.items():
        managed_file(path, content)
    print(
        "Native help files installed. Shell completion discovery depends on your shell configuration."
    )
    if os.name != "nt":
        print(
            "If needed, add ~/.local/share/zsh/site-functions to fpath before compinit; see docs/INSTALL.md."
        )


def install_application() -> None:
    base, bin_dir = install_paths()
    if __package__ or getattr(sys, "frozen", False):
        raise ValueError(
            "Already running the packaged edition; use pipx install/upgrade and --native-help"
        )
    validate_install_paths(base, bin_dir)
    source = Path(__file__).resolve()
    marker = base / ".inspectdir-owned"
    if base.is_symlink() or (base.exists() and not owned_installation(base)):
        raise ValueError(f"unmanaged installation directory: {base}")
    # Reject launcher/help conflicts before creating or changing an environment.
    launcher = bin_dir / ("inspectdir.cmd" if os.name == "nt" else "inspectdir")
    for path in (launcher, *native_files()):
        check_managed_destination(path)
    if marker.is_symlink():
        raise ValueError(f"unmanaged installation marker: {marker}")
    new_installation = not base.exists()
    base.mkdir(parents=True, exist_ok=True)
    marker.write_text("inspectdir self-installation\n", encoding="utf-8")
    environment = base / "venv"
    interpreter = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    try:
        venv.EnvBuilder(with_pip=True).create(environment)
        # Invoke the just-created interpreter with fixed pip arguments and no shell.
        subprocess.run(  # nosec B603
            [str(interpreter), "-I", "-m", "pip", "install", *DEPENDENCIES], check=True
        )
        subprocess.run(  # nosec B603
            [str(interpreter), "-I", "-m", "pip", "check"], check=True
        )
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        # No launcher or PATH changes have occurred at this stage. Remove only
        # a newly created installation, never an existing working environment.
        if new_installation and owned_installation(base):
            shutil.rmtree(base)
        raise
    destination = base / "inspectdir.py"
    if source != destination:
        shutil.copy2(source, destination)
    bin_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        launcher = bin_dir / "inspectdir.cmd"
        # Percent signs in literal paths must survive CMD expansion.
        python_path = str(interpreter).replace("%", "%%")
        script_path = str(destination).replace("%", "%%")
        managed_file(
            launcher,
            f'@echo off\nrem INSPECTDIR MANAGED\nsetlocal DisableDelayedExpansion\nset "INSPECTDIR_INSTALLED=1"\n"{python_path}" -I "{script_path}" %*\nexit /b %errorlevel%\n',
        )
    else:
        launcher = bin_dir / "inspectdir"
        managed_file(
            launcher,
            f'#!/bin/sh\n# INSPECTDIR MANAGED\nINSPECTDIR_INSTALLED=1 exec {shlex.quote(str(interpreter))} -I {shlex.quote(str(destination))} "$@"\n',
        )
        launcher.chmod(0o755)
    change_path(bin_dir)
    install_native_help()
    print(f"Installed inspectdir {VERSION}. Open a new terminal and run inspectdir --doctor.")


def owned_installation(base: Path) -> bool:
    """Require the exact ownership marker before recursive removal."""
    marker = base / ".inspectdir-owned"
    return (
        not base.is_symlink()
        and not marker.is_symlink()
        and marker.is_file()
        and marker.read_text(encoding="utf-8") == "inspectdir self-installation\n"
    )


def uninstall_application() -> None:
    base, bin_dir = install_paths()
    owner = installation_owner()
    if owner not in ("self-installed", "portable"):
        raise ValueError(manager_instructions(owner, "uninstall"))
    validate_install_paths(base, bin_dir)
    if not owned_installation(base):
        raise ValueError(
            "No self-managed installation found; use pipx uninstall for a packaged installation"
        )
    for path in [bin_dir / "inspectdir", bin_dir / "inspectdir.cmd", *native_files()]:
        remove_managed(path)
    # ~/.local/bin is shared by other applications: leave its PATH entry alone.
    if os.name == "nt":
        change_path(bin_dir, remove=True)
    # Windows cannot delete a running interpreter. Offer a safe external command.
    if os.name == "nt" and Path(sys.executable).parent.resolve().is_relative_to(base.resolve()):
        print(
            f"Launchers removed. The running interpreter cannot remove its own environment: {base}"
        )
        print(
            "To finish safely, run the original portable inspectdir.py with --uninstall using your normal Python."
        )
    else:
        shutil.rmtree(base)
        print("inspectdir self-installation removed. Shared Unix PATH configuration retained.")


def doctor(enhanced: bool) -> None:
    import importlib.util

    print(
        f"inspectdir {VERSION}\nPython: {sys.version.split()[0]}\nPlatform: {sys.platform}\nEdition: {'installed' if enhanced else 'portable'}"
    )
    print(f"Installation owner: {installation_owner()}")
    print(f"Command on PATH: {shutil.which('inspectdir') or 'not found'}")
    for module in ("rich", "pathspec", "platformdirs", "pyperclip"):
        print(f"{module}: {'available' if importlib.util.find_spec(module) else 'not installed'}")
    for path in native_files():
        print(f"{'present' if path.exists() else 'missing'}: {path}")


def installation_owner() -> str:
    """Identify installation provenance conservatively; never infer ownership from PATH alone."""
    base, _ = install_paths()
    if os.environ.get("INSPECTDIR_INSTALLED") == "1":
        expected = base / "venv" / ("Scripts" if os.name == "nt" else "bin")
        # Resolve directory aliases such as /var on macOS without following
        # the virtual environment's Python symlink into the system installation.
        if Path(sys.executable).parent.resolve() == expected.resolve():
            return "self-installed"
    if getattr(sys, "frozen", False):
        return "native-executable (manager unknown)"
    if not __package__:
        return "portable"
    prefix = Path(sys.prefix)
    if (prefix / "pipx_metadata.json").is_file():
        return "pipx"
    if (prefix / "uv-receipt.toml").is_file():
        return "uv"
    # A generic Homebrew Python interpreter is not evidence that Homebrew
    # owns this application. Look for the formula's own installation prefix.
    for candidate in (prefix, prefix.resolve()):
        parts = candidate.parts
        if any(
            parts[index : index + 2] == ("Cellar", "inspectdir") for index in range(len(parts) - 1)
        ):
            return "homebrew"
    return "python-package (manager unknown)"


def manager_instructions(owner: str, operation: str) -> str:
    """Leave package-manager-owned files to the package manager."""
    update = operation == "update"
    commands = {
        "pipx": "pipx upgrade inspectdir" if update else "pipx uninstall inspectdir",
        "uv": "uv tool upgrade inspectdir" if update else "uv tool uninstall inspectdir",
        "homebrew": "brew upgrade inspectdir" if update else "brew uninstall inspectdir",
        "self-installed": "Run --install with a newer verified portable release."
        if update
        else "Run inspectdir --uninstall.",
        "portable": "Replace the script with a newer verified portable release."
        if update
        else "Remove the portable script manually.",
    }
    return commands.get(
        owner,
        "Use the package manager that installed inspectdir. Ownership could not be determined safely.",
    )


# ====================================================================
# CLI
# ====================================================================



import importlib.util
import os
import shutil

# Subprocess execution is used only for explicit clipboard requests.
import subprocess  # nosec B404
import sys
from pathlib import Path



def depth_value(text: str) -> int | None:
    if text.lower() == "all":
        return None
    if not text.isdecimal():
        raise ValueError("depth must be a nonnegative integer or all")
    return int(text)


def copy_text(text: str, enhanced: bool) -> None:
    if enhanced:
        try:
            import pyperclip

            pyperclip.copy(text)
            return
        except (ImportError, RuntimeError):
            pass
    for command in (
        ["clip.exe"],
        ["pbcopy"],
        ["wl-copy"],
        ["xclip", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--input"],
    ):
        provider = shutil.which(command[0])
        if provider:
            # The provider is selected by name from PATH. Report text goes only to stdin.
            subprocess.run(  # nosec B603
                [str(Path(provider).absolute()), *command[1:]], input=text, text=True, check=True
            )
            return
    raise ValueError("no usable clipboard provider found")


def print_help_text(value: str, enhanced: bool) -> None:
    """Use the same canonical help text in both terminal renderers."""
    if not enhanced:
        print(value)
        return
    from rich.console import Console
    from rich.text import Text

    console = Console(highlight=False)
    for line in value.splitlines():
        if line and not line[0].isspace() and (line.endswith(":") or line.isupper()):
            style = "bold cyan"
        elif line.lstrip().startswith("inspectdir "):
            style = "green"
        else:
            style = "default"
        console.print(Text(line, style=style))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["/?"]:
        argv = ["--help"]
    parser = make_parser()
    installed = bool(__package__) or os.environ.get("INSPECTDIR_INSTALLED") == "1"
    rich_available = importlib.util.find_spec("rich") is not None
    if argv in (["--help"], ["-h"]) and installed and rich_available and sys.stdout.isatty():
        print_help_text(parser.format_help(), enhanced=True)
        return 0
    args = parser.parse_args(argv)
    enhanced = installed or args.renderer == "rich"
    rich_enabled = (
        enhanced
        and rich_available
        and args.renderer != "basic"
        and not args.plain
        and (sys.stdout.isatty() or args.color == "always")
    )
    try:
        if args.version:
            print(f"inspectdir {VERSION} ({'installed' if installed else 'portable'})")
            return 0
        if args.manual or args.examples:
            text = manual(parser) if args.manual else EXAMPLES
            print_help_text(text, rich_enabled)
            return 0
        if args.doctor:
            doctor(installed)
            return 0
        if args.install:
            install_application()
            return 0
        if args.uninstall:
            uninstall_application()
            return 0
        if args.native_help:
            install_native_help()
            return 0
        if args.update:
            print(manager_instructions(installation_owner(), "update"))
            return 0
        if args.renderer == "rich" and not rich_available:
            raise ValueError(
                "Rich is not installed; use --renderer basic or install the enhanced edition"
            )
        if args.width is not None and args.width < 20:
            raise ValueError("width must be at least 20")
        if args.min_size:
            parse_size(args.min_size)
        if args.modified_since:
            parse_since(args.modified_since)
        if args.modified_within:
            parse_within(args.modified_within)
        if args.path is None and not argv and sys.stdin.isatty():
            args.path = input("Directory [current]: ").strip() or "."
            args.depth = input("Depth [2; or all]: ").strip() or "2"
        root = Path(args.path or ".").expanduser()
        filtered = bool(
            args.dirs_only
            or args.empty
            or args.match
            or args.extensions
            or args.min_size
            or args.modified_since
            or args.modified_within
        )
        if args.compare and (
            filtered
            or args.usage
            or args.clipboard
            or args.depth is not None
            and args.from_snapshot
        ):
            raise ValueError(
                "comparison cannot be combined with selection filters, usage, clipboard or an offline depth override"
            )
        if args.usage and args.output:
            raise ValueError(
                "usage view cannot be exported directly; use --folder-sizes -d 1 -o FILE"
            )
        if args.usage and filtered:
            raise ValueError("usage cannot be combined with selection filters")
        if args.from_snapshot and (
            args.path
            or args.hidden
            or args.exclude
            or args.exclude_from
            or args.one_filesystem
            or args.hash
        ):
            raise ValueError("offline viewing cannot change capture scope or calculate new hashes")
        if args.share_safe and (
            not args.output or args.absolute or args.compare or args.clipboard or args.summary
        ):
            raise ValueError(
                "--share-safe requires an inventory export without absolute paths, comparison, clipboard or summary"
            )
        if args.rename_candidates and (not args.compare or args.output):
            raise ValueError("--rename-candidates requires a terminal comparison")
        if args.compare_mode != "default" and not args.compare:
            raise ValueError("--compare-mode requires --compare")
        old = load_snapshot(Path(args.compare).expanduser()) if args.compare else None
        scope = old["scope"] if old else {}
        depth = depth_value(args.depth) if args.depth is not None else scope.get("depth", 2)
        if depth is not None and (not isinstance(depth, int) or depth < 0):
            raise ValueError("invalid snapshot depth")
        if args.usage:
            depth = 1
        ignore_lines = (
            tuple(Path(args.exclude_from).expanduser().read_text(encoding="utf-8-sig").splitlines())
            if args.exclude_from
            else tuple(scope.get("ignore_lines", []))
        )
        columns = (
            tuple(part.strip().lower() for part in args.columns.split(","))
            if args.columns
            else DEFAULT_COLUMNS
            if args.details
            else ("size",)
            if args.sizes or args.folder_sizes
            else ()
        )
        if any(column not in COLUMNS for column in columns) or len(set(columns)) != len(columns):
            raise ValueError("unknown or repeated metadata column")
        if args.hash and "digest" not in columns:
            columns += ("digest",)
        if args.output and Path(args.output).suffix.lower() in (".html", ".csv") and not columns:
            columns = DEFAULT_COLUMNS
        options = ScanOptions(
            depth=depth,
            hidden=args.hidden or scope.get("hidden", False),
            exclude=tuple(args.exclude or scope.get("exclude", [])),
            ignore_lines=ignore_lines,
            folder_sizes=args.folder_sizes or args.usage,
            hash_algorithm=args.hash or (old.get("hash_algorithm") if old else None),
            date_added="added" in columns or args.sort == "added",
            one_filesystem=args.one_filesystem or scope.get("one_filesystem", False),
        )
        if options.hash_algorithm not in (None, "sha256", "sha512", "blake2b"):
            raise ValueError("unsupported snapshot hash algorithm")
        if not args.ascii:
            try:
                "├── … █".encode(sys.stdout.encoding or "utf-8")
            except UnicodeEncodeError:
                args.ascii = True
        # Backslash replacement prevents a legacy console encoding from aborting
        # the scan when a filename cannot be represented on that console.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")
        progress = None
        if sys.stderr.isatty() and not args.no_progress and not args.plain:

            def show_progress(inventory):
                print(
                    f"\rScanning: {inventory.visited:,} entries | {human_size(inventory.bytes_seen)}",
                    end="",
                    file=sys.stderr,
                    flush=True,
                )

            progress = show_progress
        try:
            if args.from_snapshot:
                result = restore_inventory(load_snapshot(Path(args.from_snapshot).expanduser()))
            elif progress and rich_enabled:
                from rich.console import Console
                from rich.live import Live
                from rich.text import Text

                console = Console(stderr=True, highlight=False)
                with Live(
                    Text("Scanning directories..."),
                    console=console,
                    transient=True,
                    refresh_per_second=8,
                ) as live:
                    result = scan(
                        root,
                        options,
                        enhanced,
                        lambda inventory: live.update(
                            Text(
                                f"Scanning: {inventory.visited:,} entries | {human_size(inventory.bytes_seen)}",
                                style="cyan",
                            )
                        ),
                    )
            else:
                result = scan(root, options, enhanced, progress)
        finally:
            if progress and not rich_enabled:
                print("\r" + " " * 78 + "\r", end="", file=sys.stderr, flush=True)
        entries = select_entries(result.entries, args)
        if args.from_snapshot and not old:
            view_depth = (
                1 if args.usage else depth_value(args.depth) if args.depth is not None else None
            )
            if view_depth is not None and (
                result.options.depth is None or view_depth < result.options.depth
            ):
                entries = limit_entries(entries, view_depth)
                filtered = True
            if args.usage and result.options.depth == 0:
                raise ValueError("snapshot contains no top-level inventory")
        if result.source_incomplete and not result.source_filtered and not result.warnings:
            print("warning: saved inventory is marked incomplete", file=sys.stderr)
        for warning in result.warnings:
            print(
                "warning: " + ("details withheld" if args.share_safe else safe_text(warning)),
                file=sys.stderr,
            )
        if old:
            changes = compare(old, snapshot(result, entries), args.compare_mode)
            counts = {status: 0 for status in ("added", "removed", "modified", "unchanged")}
            if args.compare_mode != "default":
                counts.update(
                    {status: 0 for status in ("verified", "content-changed", "metadata-changed")}
                )
            marks = {
                "added": "+",
                "removed": "-",
                "modified": "~",
                "unchanged": " ",
                "verified": "=",
                "content-changed": "!",
                "metadata-changed": "~",
            }
            for status, path in changes:
                counts[status] += 1
                if status not in ("unchanged", "verified") and not args.output:
                    label = f" [{status}]" if args.compare_mode != "default" else ""
                    print(f"{marks[status]} {safe_text(path)}{label}")
            if args.rename_candidates:
                for before, after in rename_candidates(old, snapshot(result, entries), changes):
                    print(
                        "Possible rename group (not proven): "
                        + ", ".join(map(safe_text, before))
                        + " -> "
                        + ", ".join(map(safe_text, after))
                    )
            if args.output:
                export_comparison(
                    Path(args.output).expanduser(), changes, counts, old, result, args
                )
            else:
                print(" | ".join(f"{count:,} {status}" for status, count in counts.items()))
            return (
                4
                if any(
                    count
                    for status, count in counts.items()
                    if status not in ("unchanged", "verified")
                )
                else 0
            )
        if args.output:
            output = Path(args.output).expanduser()
            if args.share_safe:
                result, entries = redact_inventory(result, entries)
                filtered = True
            export_inventory(output, result, entries, columns, args, filtered)
            print(f"Exported {safe_text(str(output))}", file=sys.stderr)
        elif args.usage:
            render_usage(result, entries, args)
        else:
            render_tree(result, entries, columns, args, rich_enabled)
        if args.summary:
            for extension, values in sorted(
                summary(entries)["extensions"].items(),
                key=lambda item: (-item[1]["bytes"], item[0]),
            ):
                print(
                    f"{safe_text(extension):15} {values['count']:8,} {human_size(values['bytes']):>14}",
                    file=sys.stderr if args.output else sys.stdout,
                )
        if args.clipboard:
            copy_text("\n".join(basic_lines(result, entries, columns, args)) + "\n", enhanced)
        return (
            3 if result.warnings or (result.source_incomplete and not result.source_filtered) else 0
        )
    except KeyboardInterrupt:
        print("\nInterrupted; no complete inventory produced.", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0
    except (
        OSError,
        ValueError,
        subprocess.SubprocessError,
        EOFError,
        RuntimeError,
        OverflowError,
    ) as error:
        print(f"inspectdir: {safe_text(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
