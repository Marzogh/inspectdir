"""Shared help text, examples and native manual generation."""

from __future__ import annotations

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
