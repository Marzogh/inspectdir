"""Terminal rendering, shared column definitions and safe text formatting."""

from __future__ import annotations

import os
import shutil
import sys
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Iterator

from .inventory import effective_size, summary
from .models import Entry, Inventory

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
