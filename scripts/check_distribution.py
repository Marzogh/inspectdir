"""Reject internal development records in public Python distribution archives."""

from __future__ import annotations

import argparse
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

PRIVATE_NAMES = frozenset(
    {
        ".git",
        ".development",
        "agents.md",
        "agents.override.md",
        "codex-handover.md",
        "handover.md",
        "validation.md",
        "acceptance.md",
        "publishing.md",
        "repository-policy.md",
        "reorganisation.md",
        "release-check.log",
    }
)


def private_members(archive: Path) -> list[str]:
    """Inspect member names without extracting potentially unsafe archive paths."""
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            names = source.namelist()
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as source:
            names = source.getnames()
    else:
        raise ValueError(f"Unsupported distribution archive: {archive}")
    return [
        name
        for name in names
        if PRIVATE_NAMES.intersection(
            part.casefold() for part in PurePosixPath(name.replace("\\", "/")).parts
        )
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing wheels and sdists")
    args = parser.parse_args()
    archives = sorted(
        path
        for path in args.directory.iterdir()
        if path.is_file() and (path.suffix == ".whl" or path.name.endswith(".tar.gz"))
    )
    if not archives:
        parser.error("No Python distribution archives found")
    failed = False
    for archive in archives:
        violations = private_members(archive)
        if violations:
            failed = True
            for name in violations:
                print(f"PRIVATE FILE: {archive.name}: {name}")
        else:
            print(f"PASS: {archive.name}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
