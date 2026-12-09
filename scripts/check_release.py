"""Run local release gates and retain all failures in a readable log.

Install the dev extra and build/twine first. Run --format explicitly to apply
Ruff's safe fixes and formatter before checking; it modifies source files.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--format", action="store_true", help="apply Ruff safe fixes and formatting"
    )
    args = parser.parse_args()
    python = sys.executable
    commands = []
    if args.format:
        commands.extend(
            [
                [python, "-m", "ruff", "check", "--fix", "src", "tests", "scripts"],
                [python, "-m", "ruff", "format", "src", "tests", "scripts"],
            ]
        )
    commands.extend(
        [
            [python, "scripts/build_portable.py"],
            [python, "-m", "ruff", "format", "--check", "src", "tests", "scripts"],
            [python, "-m", "ruff", "check", "src", "tests", "scripts"],
            [python, "-m", "mypy", "src/inspectdir"],
            [python, "-m", "mypy", "--platform", "win32", "src/inspectdir"],
            [python, "-m", "bandit", "-r", "src/inspectdir"],
            [python, "-m", "bandit", "dist/inspectdir.py"],
            [python, "-m", "pytest", "-q", "-rs"],
            [python, "-I", "-S", "dist/inspectdir.py", "--version"],
        ]
    )
    failed = []
    log = ROOT / "release-check.log"
    with (
        tempfile.TemporaryDirectory(prefix="inspectdir-release-") as output,
        log.open("w", encoding="utf-8", buffering=1) as stream,
    ):
        commands.extend(
            [
                [python, "-m", "build", "--outdir", output],
                [python, "-m", "twine", "check", str(Path(output) / "*")],
                [python, "scripts/check_distribution.py", output],
            ]
        )
        for command in commands:
            heading = "\n> " + " ".join(command) + "\n"
            print(heading, end="", flush=True)
            stream.write(heading)
            with subprocess.Popen(
                command,
                cwd=ROOT,
                env=dict(os.environ, PYTHONUNBUFFERED="1"),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                encoding="utf-8",
                errors="replace",
            ) as process:
                assert process.stdout is not None
                for line in process.stdout:
                    print(line, end="", flush=True)
                    stream.write(line)
                command_name = " ".join(command[1:])
                status = process.wait()
                if status:
                    failed.append(command_name)
                outcome = f"{'PASS' if status == 0 else 'FAIL'} (exit {status}): {command_name}\n"
                print(outcome, end="", flush=True)
                stream.write(outcome)
        conclusion = "Failed gates: " + "; ".join(failed) if failed else "All local gates passed."
        stream.write(conclusion + "\n")
        print(conclusion)
    print(f"Full log: {log}")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
