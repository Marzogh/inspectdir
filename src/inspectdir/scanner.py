"""Read-only traversal and platform-aware filesystem metadata."""

from __future__ import annotations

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

from .models import Entry, Inventory, ProgressCallback, ScanOptions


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
