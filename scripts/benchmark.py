"""Reproducible synthetic scanner benchmark; never touches an existing archive."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from inspectdir.models import ScanOptions
from inspectdir.scanner import scan


def measure(root: Path, label: str, options: ScanOptions) -> None:
    start = time.perf_counter()
    inventory = scan(root, options)
    elapsed = time.perf_counter() - start
    if inventory.warnings:
        raise RuntimeError(inventory.warnings)
    print(f"{label}: {inventory.visited:,} entries, {elapsed:.3f} s")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="inspectdir-benchmark-") as directory:
        root = Path(directory)
        for number in range(50):
            branch = root / f"branch-{number:03d}"
            branch.mkdir()
            for index in range(100):
                (branch / f"file-{index:03d}.bin").write_bytes(b"x" * 4096)
        measure(root, "Shallow", ScanOptions(depth=1))
        measure(root, "Full metadata", ScanOptions(depth=None, folder_sizes=True))
        measure(root, "Full SHA-256", ScanOptions(depth=None, hash_algorithm="sha256"))
        deep = root / "deep"
        deep.mkdir()
        for _ in range(60):
            deep = deep / "d"
            deep.mkdir()
        (deep / "end.txt").write_text("end", encoding="utf-8")
        measure(root / "deep", "Deep tree", ScanOptions(depth=None))


if __name__ == "__main__":
    main()
