# inspectdir

**A read-only command-line utility for directory inventories, file metadata,
storage inspection and snapshot comparison.**

Prajwal Bhattaram | Version 1.0.0rc4 | Python 3.10+

inspectdir has a dependency-free portable edition and an enhanced installed
edition. They use the same scanner, options, snapshot schema and export engine.
The installed edition uses Rich for terminal presentation and Pathspec for
Git-style exclusions. No account or network connection is needed for scanning.

## Quick start

Portable, with Python already installed:

```sh
python dist/inspectdir.py . -d 2
python dist/inspectdir.py . -d all --details --folder-sizes
python dist/inspectdir.py . --manual
```

On macOS/Linux use `python3` if that is the Python 3 command. On Windows,
`py -3` is also suitable if the Python launcher is installed.

Install the enhanced edition from a local copy of this repository:

```sh
python -m pip install --user pipx
python -m pipx ensurepath
pipx install .
```

Open a new terminal if PATH has changed. Alternatively, explicitly run the
portable script's installer (`python dist/inspectdir.py --install`), which
creates a per-user virtual environment, downloads dependencies and registers
the command. See [installation](docs/INSTALL.md) before using it. The package
has not been published; do not install an unverified public package of the same
name. A local wheel is also suitable for `pipx install PATH_TO_WHEEL`.

```sh
inspectdir . -d 3 --details
inspectdir . -d all --match '*.pdf' --min-size 10MB
inspectdir . --usage
inspectdir . -d all --hash sha256 -o ../before.json
inspectdir . --compare ../before.json
inspectdir --from ../before.json -d 2 --details
inspectdir --from ../before.json --compare ../other.json --compare-mode all
inspectdir . --folder-sizes --columns size,unique,allocated -d 1
inspectdir . --details -o ../inventory.html
```

Example terminal output:

```text
Projects
    SIZE  CREATED  MODIFIED          NAME
     N/A  N/A      2026-12-08 12:00  ├── docs/
 8.24 kB  N/A      2026-12-08 12:00  │   └── manual.pdf
     N/A  N/A      2026-12-08 12:00  ├── src/
  1.4 kB  N/A      2026-12-08 12:00  │   └── main.py
     90 B N/A      2026-12-08 12:00  └── README.md

2 directories | 3 files | 9.73 kB displayed file bytes
```

Dates and file sizes above are illustrative. Directory sizes are not calculated
unless explicitly requested. On Linux, Python does not generally expose birth
time; the created date is then N/A.

## Editions

| Capability | Portable | Installed |
|---|---|---|
| Scan, filters, sizes, metadata, hashes, comparisons | Yes | Yes |
| TXT, CSV, HTML, JSON, Markdown exports | Yes | Yes |
| Basic Unicode or ASCII tree | Yes | Yes |
| Rich renderer and live display | Optional if explicitly requested and available | Yes |
| Git-style exclusion file | No | Yes |
| Clipboard | System provider | System provider or Pyperclip |
| Native launcher and native help | Install explicitly | Self-install; see platform notes |

## Documentation

- [User manual](docs/MANUAL.md)
- [Installation and operating system integration](docs/INSTALL.md)
- [Architecture and implementation](docs/ARCHITECTURE.md)
- [Snapshot format](docs/SNAPSHOTS.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Safety and limitations

inspectdir never intentionally modifies the directory it scans. An explicitly
requested export or installation writes files; reading file contents for hashes
can update access timestamps. Links, junctions and Windows reparse points are
not traversed. Results are observations of a live filesystem and are not an
atomic snapshot or a backup verification guarantee. Logical sizes count every path. Unique logical size counts hard links once
per subtree; allocated file bytes are available where the filesystem exposes
allocation metadata. These are not guarantees of physical device consumption. Hidden entries and excluded subtrees are omitted by
default or by request. Use `--hidden` for a more complete inventory.

This release candidate was tested on Linux. Windows and macOS release acceptance,
terminal appearance in native shells, and actual installer runs on those
platforms remain unverified. External source-quality, fresh dependency installation
and native executable checks also remain outstanding.
