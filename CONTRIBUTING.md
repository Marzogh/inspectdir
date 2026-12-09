# Contributing

inspectdir is a filesystem inspection utility. Preserve the read-only design,
shared scan semantics, portable compatibility and stable snapshot contract.
Keep platform-specific behaviour explicit and document unavailable metadata.
Use named functions, annotations, meaningful docstrings and comments that
explain invariants or platform quirks. Avoid adding dependencies to the scanner.
Prefer small, focused changes, tests and clear commit messages.

```sh
python -m pip install -e '.[dev]'
ruff format src tests scripts
ruff check --fix src tests scripts
python scripts/build_portable.py
python -m pytest
python -m coverage run -m pytest
python -m coverage report
mypy src/inspectdir
bandit -r src/inspectdir
```

Some findings from the analysis tools may require deliberate suppression or
correction; do not blindly silence them. The initial candidate has not yet
passed all these tools. Test both modes and rebuild the portable distribution
before releasing. Run `python scripts/check_release.py` with the development
extra, build and twine installed. Test native installation and removal on
disposable CI runners using `python scripts/smoke_install.py`; do not run the
Windows installer smoke test on a normal work computer. Check native help,
command discovery, terminal layout, storage metadata and preservation of
existing PATH entries on each supported platform.
