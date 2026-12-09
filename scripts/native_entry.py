"""Entry point for experimental native builds; no shell or installer required."""

from inspectdir.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
