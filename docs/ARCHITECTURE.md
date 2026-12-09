# Architecture

The canonical source is `src/inspectdir`. The standalone script is generated
by `scripts/build_portable.py`, which reads modules in dependency order and
removes only relative imports, module-level future imports and module
 docstrings (the section headings preserve module boundaries). It does not
encode, minify or execute an embedded payload. Rebuild after modifying source.

| Module | Responsibility |
|---|---|
| `models.py` | Dataclasses representing scan options, entries and inventory |
| `scanner.py` | Iterative traversal, metadata, exclusions and checksums |
| `inventory.py` | Selection, sorting, summaries, snapshot validation/comparison |
| `render.py` | Basic and Rich output, columns, safe terminal text |
| `exporters.py` | Offline HTML, CSV, JSON and text |
| `documentation.py` | Shared argparse definitions, manual and examples |
| `installation.py` | Per-user launcher, native help and completion generation |
| `cli.py` | Argument validation and application orchestration |

The scanner uses a stack of directory frames to avoid recursive Python calls.
The displayed depth limits the retained entry tree, while recursive folder
sizes can inspect eligible descendants beyond that boundary. Each directory
frame propagates its logical byte total and completeness to its parent. The
scanner captures raw timestamps, nanosecond modification time and optional
content digest. A scan warning is retained in the inventory and changes its
exit status. Exclusion counts describe pruned entries rather than the number
of inaccessible descendants inside pruned subtrees.

Display selection happens after scanning, preserving ancestor context. Sorting
is applied among siblings, with directories first and missing metadata last.
Basic output uses Unicode width estimates (combining and East Asian characters);
Rich handles more sophisticated terminal layout. Neither renderer changes the
inventory. Redirected output defaults to basic rendering. HTML is an offline
report with DOM text insertion and escaped embedded JSON. CSV uses numeric
`size_bytes` and protects formula-like strings. JSON contains raw metadata.

Dependencies are restricted to installed enhancements. Pathspec is used for
Git-style patterns; the portable edition refuses these patterns rather than
silently applying different semantics. The installer uses standard-library
virtual environments, and clipboard support detects providers. Platformdirs is
reserved in the dependency set for subsequent platform-specific path integration;
the self-installer currently uses explicit, documented per-user paths.

Read-only scope is not an operating-system sandbox: concurrent renames, mount
changes and replaced directory paths can race a scan. File hashing checks the
opened file's type and identity before and after reading; it does not establish
an atomic snapshot. Do not point the tool at an actively hostile filesystem
and treat the results as authoritative.
