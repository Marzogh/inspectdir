"""Regression tests for the scanner, presentation and distribution contract."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from inspectdir.documentation import make_parser
from inspectdir.exporters import export_inventory, html_report
from inspectdir.inventory import compare, flatten, parse_size, select_entries, snapshot
from inspectdir.models import ScanOptions
from inspectdir.render import DEFAULT_COLUMNS, safe_text
from inspectdir.scanner import scan

ROOT = Path(__file__).resolve().parents[1]
PORTABLE = ROOT / "dist/inspectdir.py"


@pytest.fixture
def sample(tmp_path):
    root = tmp_path / "sample"
    root.mkdir()
    (root / "docs").mkdir()
    (root / "docs" / "manual.pdf").write_bytes(b"x" * 1200)
    (root / "docs" / "nested").mkdir()
    (root / "docs" / "nested" / "file.bin").write_bytes(b"y" * 200)
    (root / "README.md").write_text("hello", encoding="utf-8")
    (root / ".hidden").write_bytes(b"z")
    (root / "empty").mkdir()
    return root


def paths(result):
    return {entry.path: entry for entry in flatten(result.entries)}


@pytest.mark.parametrize("depth,count", [(0, 0), (1, 3), (2, 5), (None, 6)])
def test_depth(sample, depth, count):
    assert len(paths(scan(sample, ScanOptions(depth=depth)))) == count


def test_folder_size_beyond_depth(sample):
    result = scan(sample, ScanOptions(depth=1, folder_sizes=True))
    assert paths(result)["docs"].folder_size == 1400
    assert result.root_size == 1405
    assert result.root_size_complete
    assert paths(result)["docs"].limited
    assert "docs/nested" not in paths(result)


def test_hidden_and_exclusions(sample):
    result = scan(sample, ScanOptions(depth=None, hidden=True, exclude=("*.bin",)))
    assert ".hidden" in paths(result)
    assert "docs/nested/file.bin" not in paths(result)


def test_gitignore(sample):
    result = scan(sample, ScanOptions(depth=None, ignore_lines=("*.pdf",)), enhanced=True)
    assert "docs/manual.pdf" not in paths(result)
    with pytest.raises(ValueError, match="installed edition"):
        scan(sample, ScanOptions(ignore_lines=("*.pdf",)))


def test_empty_not_hidden_only(sample):
    (sample / "hidden_only").mkdir()
    (sample / "hidden_only" / ".file").touch()
    result = scan(sample, ScanOptions(depth=None))
    args = make_parser().parse_args(["--empty"])
    assert [entry.path for entry in select_entries(result.entries, args)] == ["empty"]


def test_filters_keep_ancestors(sample):
    result = scan(sample, ScanOptions(depth=None))
    args = make_parser().parse_args(["--extensions", "pdf"])
    selected = select_entries(result.entries, args)
    assert [entry.path for entry in flatten(selected)] == ["docs", "docs/manual.pdf"]


def test_link_not_followed(sample):
    link = sample / "docs" / "loop"
    try:
        link.symlink_to(sample, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable")
    result = scan(sample, ScanOptions(depth=None))
    assert paths(result)["docs/loop"].kind == "link"
    assert not paths(result)["docs/loop"].children


def test_snapshot_changes_and_checksum(sample):
    options = ScanOptions(depth=None, hash_algorithm="sha256")
    before = scan(sample, options)
    old = snapshot(before, before.entries)
    target = sample / "README.md"
    info = target.stat()
    target.write_text("HELLO", encoding="utf-8")
    os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    (sample / "new.txt").touch()
    (sample / "docs" / "manual.pdf").unlink()
    after = scan(sample, options)
    differences = dict(
        (path, status) for status, path in compare(old, snapshot(after, after.entries))
    )
    assert differences["README.md"] == "modified"
    assert differences["new.txt"] == "added"
    assert differences["docs/manual.pdf"] == "removed"


def test_comparison_rejects_scope_and_warnings(sample):
    a = scan(sample, ScanOptions(depth=1))
    b = scan(sample, ScanOptions(depth=2))
    with pytest.raises(ValueError, match="scopes differ"):
        compare(snapshot(a, a.entries), snapshot(b, b.entries))
    a.warnings.append("access denied")
    with pytest.raises(ValueError, match="warnings"):
        compare(snapshot(a, a.entries), snapshot(a, a.entries))


@pytest.mark.parametrize("value,expected", [("1MB", 1000000), ("2GiB", 2147483648), ("12", 12)])
def test_parse_size(value, expected):
    assert parse_size(value) == expected


def test_export_and_overwrite(sample, tmp_path):
    result = scan(sample, ScanOptions(depth=None))
    args = make_parser().parse_args([])
    for extension in ("json", "csv", "html", "txt"):
        destination = tmp_path / ("report." + extension)
        export_inventory(destination, result, result.entries, DEFAULT_COLUMNS, args, False)
        assert destination.stat().st_size > 100
        with pytest.raises(FileExistsError):
            export_inventory(destination, result, result.entries, DEFAULT_COLUMNS, args, False)
    data = json.loads((tmp_path / "report.json").read_text())
    assert data["schema"] == 1
    assert data["summary"]["bytes"] == 1405


def test_escape_controls_and_html(sample):
    assert "\x1b" not in safe_text("\x1b[31m")
    result = scan(sample, ScanOptions(depth=1))
    result.entries[0].path = "</script><script>alert(1)</script>"
    report = html_report(result, result.entries, DEFAULT_COLUMNS, make_parser().parse_args([]))
    assert "</script><script>alert(1)</script>" not in report


def test_portable_no_site_and_parity(sample, tmp_path):
    portable = tmp_path / "portable.json"
    packaged = tmp_path / "packaged.json"
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    common = [str(sample), "-d", "all", "--hash", "sha256", "--folder-sizes", "-o"]
    subprocess.run([sys.executable, "-I", "-S", str(PORTABLE), *common, str(portable)], check=True)
    subprocess.run(
        [sys.executable, "-m", "inspectdir", *common, str(packaged)], env=env, check=True
    )
    a, b = (json.loads(path.read_text()) for path in (portable, packaged))
    # Hashing can update atime. All other inventory results must match.
    for data in (a, b):
        data.pop("captured_at")
        for entry in data["entries"]:
            entry.pop("accessed")
    assert a == b


def test_rich_and_basic_output(sample):
    result = subprocess.run(
        [
            sys.executable,
            str(PORTABLE),
            str(sample),
            "--details",
            "--renderer",
            "rich",
            "--color",
            "always",
            "--width",
            "100",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "README.md" in result.stdout
    result = subprocess.run(
        [
            sys.executable,
            "-S",
            str(PORTABLE),
            str(sample),
            "--plain",
            "--ascii",
            "--details",
            "--width",
            "45",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "README.md" in result.stdout and "\x1b" not in result.stdout


def test_native_help_files_and_managed_collision(tmp_path, monkeypatch):
    from inspectdir.installation import managed_file, native_files, remove_managed

    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    files = native_files()
    assert files
    for path, content in files.items():
        assert "INSPECTDIR MANAGED" in content
        managed_file(path, content)
        assert path.exists()
        remove_managed(path)
        assert not path.exists()
    other = tmp_path / "unmanaged"
    other.write_text("user content", encoding="utf-8")
    with pytest.raises(ValueError, match="unmanaged"):
        managed_file(other, "# INSPECTDIR MANAGED")
    assert other.read_text() == "user content"


def test_cli_compare_exit_codes(sample, tmp_path):
    path = tmp_path / "before.json"
    command = [sys.executable, "-I", "-S", str(PORTABLE), str(sample)]
    subprocess.run([*command, "-d", "all", "-o", str(path)], check=True)
    assert subprocess.run([*command, "--compare", str(path)], capture_output=True).returncode == 0
    (sample / "new.txt").touch()
    result = subprocess.run([*command, "--compare", str(path)], capture_output=True, text=True)
    assert result.returncode == 4
    assert "+ new.txt" in result.stdout


def test_offline_snapshot_and_capture_timestamp(sample, tmp_path):
    from inspectdir.inventory import load_snapshot, restore_inventory

    result = scan(sample, ScanOptions(depth=None, folder_sizes=True, hash_algorithm="sha256"))
    captured = snapshot(result, result.entries)
    saved = tmp_path / "original.json"
    saved.write_text(json.dumps(captured), encoding="utf-8")
    sample.rename(tmp_path / "unavailable")
    restored = restore_inventory(load_snapshot(saved))
    assert snapshot(restored, restored.entries) == captured
    output = tmp_path / "short.json"
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(PORTABLE),
            "--from",
            str(saved),
            "-d",
            "1",
            "-o",
            str(output),
        ],
        check=True,
    )
    data = json.loads(output.read_text())
    assert data["filtered"] and not data["complete_within_scope"]
    assert data["captured_at"] == captured["captured_at"]
    assert len(data["entries"]) == 3
    assert (
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                str(PORTABLE),
                "--from",
                str(saved),
                "--compare",
                str(saved),
            ],
            capture_output=True,
        ).returncode
        == 0
    )


def test_hardlinks_and_allocated(sample):
    source = sample / "docs" / "manual.pdf"
    try:
        os.link(source, sample / "duplicate.pdf")
    except OSError:
        pytest.skip("hard links unavailable")
    result = scan(sample, ScanOptions(depth=1, folder_sizes=True))
    assert result.root_size == 2605
    assert result.root_unique == 1405
    assert paths(result)["docs"].folder_unique == 1400
    if hasattr(source.stat(), "st_blocks"):
        expected = sum(
            (sample / name).stat().st_blocks * 512
            for name in ("docs/manual.pdf", "docs/nested/file.bin", "README.md")
        )
        assert result.root_allocated == expected
        assert result.root_allocated_complete
    elif sys.platform == "win32":
        # NTFS normally exposes allocation through the native query.
        assert result.root_allocated is not None
        assert result.root_allocated_complete
    else:
        assert result.root_allocated is None


def test_exclusion_evidence(sample):
    result = scan(sample, ScanOptions(depth=None, exclude=("*.pdf",)))
    data = snapshot(result, result.entries)
    assert set(data["excluded_paths"]) == {".hidden", "docs/manual.pdf"}
    assert data["complete_within_scope"]
    assert "captured_at" in data and "host_platform" in data


def test_content_and_metadata_modes(sample):
    opts = ScanOptions(depth=None, hash_algorithm="sha256")
    result = scan(sample, opts)
    before = snapshot(result, result.entries)
    target = sample / "README.md"
    info = target.stat()
    os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns + 10_000_000_000))
    after = scan(sample, opts)
    new = snapshot(after, after.entries)
    assert (
        dict((path, status) for status, path in compare(before, new, "content"))["README.md"]
        == "verified"
    )
    assert (
        dict((path, status) for status, path in compare(before, new, "all"))["README.md"]
        == "metadata-changed"
    )
    target.write_text("different", encoding="utf-8")
    after = scan(sample, opts)
    assert (
        dict(
            (path, status)
            for status, path in compare(before, snapshot(after, after.entries), "all")
        )["README.md"]
        == "content-changed"
    )


def test_rename_candidates(sample):
    from inspectdir.inventory import rename_candidates

    opts = ScanOptions(depth=None, hash_algorithm="sha256")
    result = scan(sample, opts)
    before = snapshot(result, result.entries)
    (sample / "README.md").rename(sample / "renamed.md")
    after = scan(sample, opts)
    new = snapshot(after, after.entries)
    assert rename_candidates(before, new, compare(before, new)) == [(["README.md"], ["renamed.md"])]


def test_redaction_and_markdown(sample, tmp_path):
    from inspectdir.inventory import redact_inventory

    result = scan(sample, ScanOptions(depth=None))
    result.entries[0].owner = "private-owner"
    result.entries[0].target = "/private/target"
    result.warn("/private/root", "private warning")
    redacted, entries = redact_inventory(result, result.entries)
    data = json.dumps(snapshot(redacted, entries))
    assert "private-owner" not in data and "/private/" not in data
    assert str(sample) not in data
    with pytest.raises(ValueError):
        compare(snapshot(redacted, entries), snapshot(redacted, entries))
    export_inventory(
        tmp_path / "report.md",
        redacted,
        entries,
        DEFAULT_COLUMNS,
        make_parser().parse_args([]),
        True,
    )
    assert "# Directory inventory" in (tmp_path / "report.md").read_text()


def test_old_snapshot_compatibility(sample):
    from inspectdir.inventory import restore_inventory

    result = scan(sample, ScanOptions(depth=None))
    old = snapshot(result, result.entries)
    old["scope"].pop("one_filesystem")
    old["version"] = "1.0.0"
    for key in (
        "excluded_paths",
        "boundary_paths",
        "exclusions_recorded",
        "host_platform",
        "complete_within_scope",
        "root_unique",
        "root_allocated",
        "root_allocated_complete",
    ):
        old.pop(key)
    for entry in old["entries"]:
        for key in (
            "allocated",
            "storage_key",
            "hardlink_count",
            "folder_allocated",
            "folder_unique",
            "folder_allocated_complete",
        ):
            entry.pop(key)
    restored = restore_inventory(old)
    assert not restored.exclusions_recorded
    assert all(
        status == "unchanged" for status, path in compare(old, snapshot(result, result.entries))
    )


def test_comparison_html(sample, tmp_path):
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    report = tmp_path / "compare.html"
    command = [sys.executable, "-I", "-S", str(PORTABLE)]
    common = [str(sample), "-d", "all", "--hash", "sha256", "-o"]
    subprocess.run([*command, *common, str(before)], check=True)
    (sample / "README.md").write_text("new content", encoding="utf-8")
    subprocess.run([*command, *common, str(after)], check=True)
    completed = subprocess.run(
        [
            *command,
            "--from",
            str(after),
            "--compare",
            str(before),
            "--compare-mode",
            "all",
            "-o",
            str(report),
        ]
    )
    assert completed.returncode == 4
    assert "content-changed" in report.read_text()
