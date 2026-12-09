# inspectdir command reference

```text
usage: inspectdir [-h] [-d N|all] [--one-filesystem] [--hidden]
                  [--exclude PATTERN [PATTERN ...]] [--exclude-from FILE]
                  [--dirs-only] [--empty] [--match PATTERN [PATTERN ...]]
                  [--extensions EXT [EXT ...]] [--min-size MIN_SIZE]
                  [--modified-since DATE] [--modified-within DURATION]
                  [--sort {name,size,created,added,modified,accessed}]
                  [--descending] [--sizes] [--details] [--columns LIST]
                  [--folder-sizes] [--bytes] [--date-format DATE_FORMAT]
                  [--hash {sha256,sha512,blake2b}] [--summary] [--usage]
                  [--from SNAPSHOT] [--compare-mode {default,content,all}]
                  [--rename-candidates] [--compare SNAPSHOT] [-o FILE]
                  [--overwrite] [--share-safe] [--absolute] [--clipboard]
                  [--ascii] [--plain] [--no-color]
                  [--color {auto,always,never}] [--renderer {auto,basic,rich}]
                  [--width WIDTH] [--no-progress] [--manual] [--examples]
                  [--version] [--doctor] [--install] [--uninstall] [--update]
                  [--native-help]
                  [path]

Inspect directory trees, metadata, storage and snapshots.

positional arguments:
  path                  directory to inspect (interactive if omitted)

options:
  -h, --help            show this help message and exit

Traversal:
  -d, --depth N|all     maximum displayed depth (default 2)
  --one-filesystem      skip entries on other filesystem devices
  --hidden              include hidden entries
  --exclude PATTERN [PATTERN ...]
                        exclude wildcard names or relative paths
  --exclude-from FILE   Git-style exclusions from one file (installed edition)

Selection and sorting:
  --dirs-only           display directories only
  --empty               find verified empty directories
  --match PATTERN [PATTERN ...]
                        match filenames or relative paths
  --extensions EXT [EXT ...]
                        include file extensions
  --min-size MIN_SIZE   minimum logical size (e.g. 100MB, 2GiB)
  --modified-since DATE
                        ISO date or datetime, local time
  --modified-within DURATION
                        recent changes, e.g. 7d or 12h
  --sort {name,size,created,added,modified,accessed}
                        sort within directories
  --descending          reverse sort order within entry types

Metadata and inspection:
  --sizes               display file sizes
  --details             display size, created and modified dates
  --columns LIST        comma-separated metadata fields: size, allocated,
                        unique, created, added, modified, accessed,
                        permissions, owner, extension, target, hidden, digest
  --folder-sizes        calculate full eligible descendant sizes
  --bytes               show exact byte counts
  --date-format DATE_FORMAT
                        strftime format for displayed dates
  --hash {sha256,sha512,blake2b}
                        calculate content checksums for displayed files
  --summary             append counts and size breakdown by extension
  --usage               show storage by top-level entry
  --from SNAPSHOT       inspect a saved inventory offline
  --compare-mode {default,content,all}
                        verify content or report metadata differences
                        separately (requires hashes)
  --rename-candidates   show possible moves based on equal checksums
  --compare SNAPSHOT    compare against a JSON inventory

Output:
  -o, --output FILE     export .txt, .html, .csv, .json or .md
  --overwrite           allow replacing the explicitly named export
  --share-safe          omit root, owners, link targets and raw diagnostics
                        from exports; names remain visible
  --absolute            display absolute paths
  --clipboard           copy plain-text tree (where available)
  --ascii               use ASCII branches
  --plain               use basic renderer without colour
  --no-color            disable colour
  --color {auto,always,never}
                        colour policy
  --renderer {auto,basic,rich}
                        select terminal renderer
  --width WIDTH         override terminal layout width
  --no-progress         suppress scan progress

Help and installation:
  --manual              show full user manual
  --examples            show example commands
  --version             show version
  --doctor              inspect runtime and installation
  --install             install enhanced edition for this user
  --uninstall           remove the self-installed edition
  --update              display supported update instructions
  --native-help         install native help and completion for this user

Use --manual for the full reference and --examples for worked commands.

BEHAVIOUR AND LIMITATIONS

Depth 0 displays only the root; depth 1 displays immediate children.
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

EXAMPLES

inspectdir . -d 2
inspectdir ~/Projects -d all --details --folder-sizes
inspectdir . -d 3 --columns size,created,modified,added
inspectdir . -d all --match '*.pdf' --min-size 10MB
inspectdir . -d all --modified-within 7d
inspectdir . --usage
inspectdir . -d all --hash sha256 -o before.json
inspectdir . --compare before.json
inspectdir . --details -o inventory.html
inspectdir . --exclude .git node_modules --summary

```
