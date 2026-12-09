"""Self-contained exports, with atomic writes and no external browser assets."""

from __future__ import annotations

import csv
import html
import io
import json
import os
import tempfile
from pathlib import Path

from .inventory import effective_size, flatten, snapshot, summary
from .models import Entry, Inventory
from .render import basic_lines, display_name, format_column, human_size

HTML_STYLE = """
:root{color-scheme:light dark;--bg:#fcfcf8;--ink:#222720;--muted:#566055;--rule:#c9d0c5;--accent:#285b43;--hover:#edf2e9}
@media(prefers-color-scheme:dark){:root{--bg:#161b17;--ink:#e5e8e0;--muted:#aeb9aa;--rule:#3c4940;--accent:#9bd8ad;--hover:#242d26}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--ink);margin:0;font:15px/1.55 system-ui,sans-serif}
main{max-width:1440px;margin:auto;padding:clamp(20px,5vw,64px)}header{display:flex;justify-content:space-between;align-items:baseline;gap:20px;border-bottom:1px solid var(--rule);padding-bottom:14px}
.brand{font:600 20px Georgia,serif;letter-spacing:.01em}h1{font:normal clamp(25px,4vw,42px)/1.2 Georgia,serif;overflow-wrap:anywhere;margin:32px 0 8px}p{margin:8px 0}.muted,small{color:var(--muted)}
.stats{display:flex;flex-wrap:wrap;gap:16px 48px;margin:30px 0;border-bottom:1px solid var(--rule);padding-bottom:24px}.stats strong{display:block;font:normal 28px Georgia,serif;font-variant-numeric:tabular-nums}.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:16px 0}input,button,select{font:inherit;color:inherit;background:var(--bg);border:1px solid var(--rule);border-radius:0;padding:7px 12px}input{flex:1;min-width:180px}button,select{cursor:pointer}button:hover,button:focus-visible{background:var(--hover)}:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--rule);vertical-align:top}th{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);white-space:nowrap}th button{border:none;padding:0;color:inherit;font-size:inherit;letter-spacing:inherit;text-transform:inherit}td.num{text-align:right;white-space:nowrap}td.meta{color:var(--muted);white-space:nowrap}td.name{min-width:240px;overflow-wrap:anywhere}tr:hover{background:var(--hover)}.dir{color:var(--accent);font-weight:600}button.branch{padding:0 5px 0 0;border:0;background:transparent;min-width:20px;text-align:left}.file-spacer{display:inline-block;width:20px}.warn{border-left:3px solid #b77827;padding-left:12px;margin:16px 0}footer{margin-top:30px;color:var(--muted);font-size:12px}.hidden{display:none}@media print{.controls{display:none}main{padding:0}}
"""
HTML_SCRIPT = """
const entries = JSON.parse(document.getElementById('inventory').textContent);
const children = new Map();
for (const e of entries) {
    const i = e.path.lastIndexOf('/');
    e.parent = i < 0 ? '' : e.path.slice(0, i);
    if (!children.has(e.parent))
        children.set(e.parent, []);
    children.get(e.parent).push(e);
}
const byPath = new Map(entries.map(e => [e.path, e]));
const open = new Set(entries.filter(e => e.kind === 'directory' && !e.parent).map(e => e.path));
const body = document.querySelector('tbody'), search = document.querySelector('#search'), kind = document.querySelector('#kind');
let sort = 'original', descending = false;
function cell(row, text, cls) { const td = document.createElement('td'); td.className = cls; td.textContent = text; row.append(td); return td; }
function draw() {
    const term = search.value.toLocaleLowerCase();
    const filtering = !!term || kind.value !== 'all';
    const keep = new Set();
    if (filtering) {
        for (const e of entries) {
            if ((!term || e.path.toLocaleLowerCase().includes(term)) && (kind.value === 'all' || e.kind === kind.value)) {
                let p = e.path;
                while (p && !keep.has(p)) {
                    keep.add(p);
                    p = byPath.get(p)?.parent || '';
                }
            }
        }
    }
    const ordered = (parent) => { const a = [...(children.get(parent) || [])]; if (sort === 'original')
        return a; return a.sort((x, y) => { if ((x.kind === 'directory') !== (y.kind === 'directory'))
        return x.kind === 'directory' ? -1 : 1; const v = x.raw[sort], w = y.raw[sort]; if (v == null)
        return w == null ? 0 : 1; if (w == null)
        return -1; const cmp = typeof v === 'number' && typeof w === 'number' ? v - w : String(v).localeCompare(String(w)); return descending ? -cmp : cmp; }); };
    const fragment = document.createDocumentFragment();
    const stack = ordered('').reverse().map(e => [e, 0]);
    let count = 0;
    while (stack.length) {
        const [e, level] = stack.pop();
        if (filtering && !keep.has(e.path))
            continue;
        const row = document.createElement('tr');
        const td = cell(row, '', 'name');
        td.style.paddingLeft = (12 + Math.min(level, 40) * 16) + 'px';
        if (e.kind === 'directory' && children.has(e.path)) {
            const b = document.createElement('button');
            b.className = 'branch';
            b.textContent = open.has(e.path) || filtering ? '▾' : '▸';
            b.setAttribute('aria-label', 'Toggle ' + e.name);
            b.dataset.path = e.path;
            b.setAttribute('aria-expanded', String(open.has(e.path) || filtering));
            b.onclick = () => { const wasOpen = open.has(e.path); if (wasOpen)
                open.delete(e.path);
            else
                open.add(e.path); draw(); const next = [...body.querySelectorAll('button')].find(x => x.dataset.path === e.path); next?.focus(); };
            td.append(b);
        }
        else {
            const s = document.createElement('span');
            s.className = 'file-spacer';
            td.append(s);
        }
        const label = document.createElement('span');
        label.className = e.kind === 'directory' ? 'dir' : '';
        label.textContent = e.name;
        td.append(label);
        td.title = e.path;
        for (const [key, val] of Object.entries(e.display))
            cell(row, val, key === 'size' ? 'num' : 'meta');
        fragment.append(row);
        count++;
        if (open.has(e.path) || filtering) {
            for (const child of ordered(e.path).reverse())
                stack.push([child, level + 1]);
        }
    }
    body.replaceChildren(fragment);
    document.querySelector('#count').textContent = count.toLocaleString() + ' rows visible';
}
search.addEventListener('input', draw);
kind.addEventListener('change', draw);
document.querySelector('#expand').onclick = () => { for (const e of entries)
    if (e.kind === 'directory')
        open.add(e.path); draw(); };
document.querySelector('#collapse').onclick = () => { open.clear(); draw(); };
document.querySelectorAll('th button').forEach(b => b.onclick = () => { const key = b.dataset.sort; descending = sort === key ? !descending : false; sort = key; document.querySelectorAll('th').forEach(th => th.removeAttribute('aria-sort')); b.parentElement.setAttribute('aria-sort', descending ? 'descending' : 'ascending'); draw(); });
draw();
"""


def html_report(inventory: Inventory, entries: list[Entry], columns: tuple[str, ...], args) -> str:
    stats = summary(entries)
    rows = []
    for entry in flatten(entries):
        raw = entry.record()
        raw["name"] = entry.name.casefold()
        raw["size"] = entry.folder_size if entry.kind == "directory" else entry.size
        raw["allocated"] = entry.folder_allocated if entry.kind == "directory" else entry.allocated
        raw["unique"] = entry.folder_unique if entry.kind == "directory" else entry.size
        # Include only metadata needed by visible sort columns.
        raw = {key: value for key, value in raw.items() if key in (*columns, "name")}
        rows.append(
            {
                "path": entry.path,
                "kind": entry.kind,
                "name": display_name(entry, inventory.root, args),
                "raw": raw,
                "display": {column: format_column(entry, column, args) for column in columns},
            }
        )
    # Escape '<' in embedded JSON, preventing a filename from ending the script.
    payload = json.dumps(rows, ensure_ascii=True).replace("<", "\\u003c")
    esc = html.escape
    headers = "".join(
        f'<th scope="col"><button data-sort="{column}">{column}</button></th>' for column in columns
    )
    warnings = "".join(f"<li>{esc(warning)}</li>" for warning in inventory.warnings)
    warning_block = (
        f'<details class="warn"><summary>{len(inventory.warnings)} warnings: inventory incomplete</summary><ul>{warnings}</ul></details>'
        if warnings
        else ""
    )
    if inventory.source_incomplete and not inventory.source_filtered and not inventory.warnings:
        warning_block = '<p class="warn">Saved inventory is marked incomplete.</p>'
    depth = "all" if inventory.options.depth is None else str(inventory.options.depth)
    provenance = f"Captured {inventory.captured_at} | {inventory.host_platform} | " + (
        "filtered source" if inventory.source_filtered else "capture scope recorded"
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="author" content="Prajwal Bhattaram"><title>inspectdir | Inventory</title><style>{HTML_STYLE}</style></head><body><main><header><span class="brand">inspectdir</span><small>Directory inventory</small></header><h1>{esc(inventory.root)}</h1><p class="muted">Depth {depth} | {stats["limited"]} depth-limited branches | {inventory.excluded} excluded entries</p><div class="stats"><div><strong>{stats["counts"]["directory"]:,}</strong>Directories</div><div><strong>{stats["counts"]["file"]:,}</strong>Files</div><div><strong>{human_size(stats["bytes"])}</strong>Displayed file bytes</div></div><p class="muted">{esc(provenance)}</p>{warning_block}<div class="controls"><input id="search" type="search" aria-label="Search inventory" placeholder="Search names and paths"><select id="kind" aria-label="Entry type"><option value="all">All types</option><option value="directory">Directories</option><option value="file">Files</option><option value="link">Links</option><option value="special">Special entries</option></select><button id="expand">Expand all</button><button id="collapse">Collapse all</button></div><p class="muted" id="count" aria-live="polite"></p><div class="table-wrap"><table><thead><tr><th scope="col"><button data-sort="name">Name</button></th>{headers}</tr></thead><tbody></tbody></table></div><noscript>Enable JavaScript to browse this offline inventory.</noscript><footer>inspectdir | Offline report | Logical file sizes; unavailable metadata is marked N/A.</footer></main><script id="inventory" type="application/json">{payload}</script><script>{HTML_SCRIPT}</script></body></html>"""


def atomic_write(path: Path, content: str, overwrite: bool) -> None:
    """Publish an export without silently overwriting a pre-existing file."""
    if not path.parent.is_dir():
        raise ValueError(f"output parent does not exist: {path.parent}")
    if not overwrite:
        # Exclusive creation avoids replacing another file if it appears
        # between checking the destination and opening it.
        with path.open("x", encoding="utf-8", newline="") as stream:
            stream.write(content)
        return
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def export_inventory(
    path: Path,
    inventory: Inventory,
    entries: list[Entry],
    columns: tuple[str, ...],
    args,
    filtered: bool,
) -> None:
    extension = path.suffix.lower()
    if extension == ".json":
        content = (
            json.dumps(snapshot(inventory, entries, filtered), ensure_ascii=True, indent=2) + "\n"
        )
    elif extension == ".csv":
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(
            ["path", "kind", *("size_bytes" if column == "size" else column for column in columns)]
        )
        for entry in flatten(entries):
            # Protect spreadsheet users against formula interpretation of paths
            # and other filesystem-controlled text fields.
            values = [entry.path, entry.kind]
            for column in columns:
                if column == "size":
                    size = effective_size(entry)
                    complete = entry.kind != "directory" or entry.folder_size_complete
                    values.append(str(size) if size is not None and complete else "")
                else:
                    values.append(format_column(entry, column, args))
            writer.writerow(
                [
                    "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value
                    for value in values
                ]
            )
        content = buffer.getvalue()
    elif extension == ".html":
        content = html_report(inventory, entries, columns, args)
    elif extension == ".md":
        text = "\n".join(basic_lines(inventory, entries, columns, args))
        # An indented code block cannot be closed by a malicious filename.
        content = (
            "# Directory inventory\n\n"
            + "\n".join("    " + line for line in text.splitlines())
            + "\n"
        )
    elif extension == ".txt":
        content = "\n".join(basic_lines(inventory, entries, columns, args)) + "\n"
    else:
        raise ValueError("export extension must be .txt, .html, .csv, .json or .md")
    atomic_write(path, content, args.overwrite)


def export_comparison(
    path: Path, changes: list[tuple[str, str]], counts: dict, old: dict, result: Inventory, args
) -> None:
    """Publish a comparison with explicit verification mode and status labels."""
    if path.suffix.lower() != ".html":
        raise ValueError("comparison export requires an .html destination")
    esc = html.escape
    rows = "".join(
        f"<tr><td>{esc(status)}</td><td>{esc(name)}</td></tr>" for status, name in changes
    )
    totals = " | ".join(f"{count:,} {status}" for status, count in counts.items())
    report = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="author" content="Prajwal Bhattaram"><title>inspectdir | Comparison</title><style>{HTML_STYLE}</style></head><body><main><header>inspectdir | Comparison</header><h1>Inventory comparison</h1><p>Before: {esc(str(old.get("root", "unknown")))}</p><p>After: {esc(result.root)}</p><p>Mode: {esc(args.compare_mode)} | Hash: {esc(str(old.get("hash_algorithm") or "none"))}</p><p>{esc(totals)}</p><table><thead><tr><th>Status</th><th>Path</th></tr></thead><tbody>{rows}</tbody></table></main></body></html>"""
    atomic_write(path, report, args.overwrite)
