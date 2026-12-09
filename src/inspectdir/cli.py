"""Shared argument processing and application orchestration."""

from __future__ import annotations

import importlib.util
import os
import shutil

# Subprocess execution is used only for explicit clipboard requests.
import subprocess  # nosec B404
import sys
from pathlib import Path

from .documentation import EXAMPLES, make_parser, manual
from .exporters import export_comparison, export_inventory
from .installation import (
    doctor,
    install_application,
    install_native_help,
    installation_owner,
    manager_instructions,
    uninstall_application,
)
from .inventory import (
    compare,
    limit_entries,
    load_snapshot,
    parse_since,
    parse_size,
    parse_within,
    redact_inventory,
    rename_candidates,
    restore_inventory,
    select_entries,
    snapshot,
    summary,
)
from .models import VERSION, ScanOptions
from .render import (
    COLUMNS,
    DEFAULT_COLUMNS,
    basic_lines,
    human_size,
    render_tree,
    render_usage,
    safe_text,
)
from .scanner import scan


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
