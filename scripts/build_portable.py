"""Generate readable standalone source from the canonical package modules."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULES = (
    "models",
    "scanner",
    "inventory",
    "render",
    "exporters",
    "documentation",
    "installation",
    "cli",
)


def build() -> None:
    chunks = [
        '#!/usr/bin/env python3\n"""inspectdir portable edition.\nGenerated from the readable package modules; see scripts/build_portable.py.\n"""\nfrom __future__ import annotations\n'
    ]
    for module in MODULES:
        source = (ROOT / "src/inspectdir" / f"{module}.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        lines = source.splitlines(keepends=True)
        remove = set()
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and (node.level or node.module == "__future__"):
                remove.update(range(node.lineno - 1, node.end_lineno))
            if (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and node.lineno == 1
            ):
                remove.update(range(node.lineno - 1, node.end_lineno))
        chunks.append(
            f"\n\n# {'=' * 68}\n# {module.upper()}\n# {'=' * 68}\n\n"
            + "".join(line for index, line in enumerate(lines) if index not in remove)
        )
    chunks.append('\n\nif __name__ == "__main__":\n    raise SystemExit(main())\n')
    target = ROOT / "dist/inspectdir.py"
    target.parent.mkdir(exist_ok=True)
    target.write_text("".join(chunks), encoding="utf-8")


if __name__ == "__main__":
    build()
