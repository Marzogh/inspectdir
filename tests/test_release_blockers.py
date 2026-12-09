"""Release-candidate regression checks for platform and installer behaviour."""

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from inspectdir import installation, scanner
from inspectdir.models import ScanOptions


def test_allocated_size_unix_and_unavailable(tmp_path, monkeypatch):
    path = tmp_path / "file"
    path.write_bytes(b"test")
    info = SimpleNamespace(st_mode=0o100644, st_blocks=8)
    assert scanner.allocated_size(path, info) == 4096
    monkeypatch.setattr(scanner.sys, "platform", "unsupported")
    assert scanner.allocated_size(path, SimpleNamespace(st_mode=0o100644)) is None


def test_allocation_never_queries_reparse_points(tmp_path, monkeypatch):
    def unexpected_query(*args):
        pytest.fail("A link must not reach the Windows allocation query")

    monkeypatch.setattr(scanner.sys, "platform", "win32")
    monkeypatch.setattr(scanner, "windows_allocated_size", unexpected_query)
    info = SimpleNamespace(st_mode=0o100644, st_file_attributes=1024)
    assert scanner.allocated_size(tmp_path / "link", info) is None


def test_windows_allocation_dispatch(tmp_path, monkeypatch):
    path = tmp_path / "file"
    info = SimpleNamespace(st_mode=0o100644)
    monkeypatch.setattr(scanner.sys, "platform", "win32")
    monkeypatch.setattr(scanner, "windows_allocated_size", lambda p, i: 8192)
    assert scanner.allocated_size(path, info) == 8192


@pytest.mark.skipif(sys.platform != "win32", reason="requires real Windows API")
def test_windows_allocation_and_hash(tmp_path):
    path = tmp_path / "file with spaces.bin"
    path.write_bytes(b"abc" * 4096)
    result = scanner.scan(
        tmp_path, ScanOptions(depth=1, folder_sizes=True, hash_algorithm="sha256")
    )
    assert not result.warnings
    entry = result.entries[0]
    assert entry.allocated is not None and entry.allocated >= 0
    assert entry.digest and len(entry.digest) == 64
    assert result.root_allocated == entry.allocated
    assert result.root_allocated_complete


def test_managed_file_rejects_incidental_marker(tmp_path):
    path = tmp_path / "launcher"
    path.write_text("User notes mention INSPECTDIR MANAGED here.", encoding="utf-8")
    with pytest.raises(ValueError, match="unmanaged"):
        installation.managed_file(path, "# INSPECTDIR MANAGED\n")
    installation.remove_managed(path)
    assert path.exists()


def test_managed_file_does_not_follow_symlink(tmp_path):
    original = tmp_path / "original"
    original.write_text("# INSPECTDIR MANAGED\noriginal", encoding="utf-8")
    link = tmp_path / "launcher"
    try:
        link.symlink_to(original)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="unmanaged"):
        installation.managed_file(link, "# INSPECTDIR MANAGED\nreplacement")
    installation.remove_managed(link)
    assert link.is_symlink()
    assert original.read_text(encoding="utf-8").endswith("original")


@pytest.mark.skipif(os.name == "nt", reason="Unix shell profiles")
def test_unix_path_registration_idempotent(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    profile = tmp_path / ".bash_profile"
    original = "export EXISTING=1\n\n"
    profile.write_text(original, encoding="utf-8")
    installation.change_path(tmp_path / ".local/bin")
    first = profile.read_text(encoding="utf-8")
    assert first.startswith(original)
    assert first.count(installation.BEGIN) == 1
    installation.change_path(tmp_path / ".local/bin")
    assert profile.read_text(encoding="utf-8") == first


def test_unknown_install_owner_does_not_offer_destructive_command(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "Cellar/python@3.13/3.13.5"))
    assert installation.installation_owner() != "homebrew"
    assert "could not be determined safely" in installation.manager_instructions(
        "unknown", "uninstall"
    )


@pytest.mark.skipif(os.name == "nt", reason="Unix virtual environment symlinks")
def test_self_install_owner_accepts_home_alias(tmp_path, monkeypatch):
    home = tmp_path / "home"
    venv_bin = home / ".local/share/inspectdir/venv/bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(sys.executable)
    alias = tmp_path / "home-alias"
    alias.symlink_to(home, target_is_directory=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: alias))
    monkeypatch.setattr(sys, "executable", str(venv_bin / "python"))
    monkeypatch.setenv("INSPECTDIR_INSTALLED", "1")
    assert installation.installation_owner() == "self-installed"


@pytest.mark.skipif(os.name == "nt", reason="Unix installer paths")
def test_installer_rejects_redirected_parent(tmp_path, monkeypatch):
    """An unmanaged parent link must not redirect writes outside the home."""
    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (home / ".local").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    with pytest.raises(ValueError, match="redirected installation path"):
        installation.validate_install_paths(*installation.install_paths())
    assert not list(outside.iterdir())


@pytest.mark.skipif(os.name == "nt", reason="Unix shell profiles")
def test_installer_rejects_reversed_profile_markers(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    profile = tmp_path / ".profile"
    original = installation.END + "\nuser settings\n" + installation.BEGIN + "\n"
    profile.write_text(original, encoding="utf-8")
    with pytest.raises(ValueError, match="marker order"):
        installation.validate_install_paths(*installation.install_paths())
    assert profile.read_text(encoding="utf-8") == original


def test_incomplete_snapshot_stays_incomplete_after_reopening(tmp_path):
    from inspectdir.inventory import compare, restore_inventory, snapshot

    (tmp_path / "file.txt").write_text("example", encoding="utf-8")
    inventory = scanner.scan(tmp_path, ScanOptions(depth=1))
    original = snapshot(inventory, inventory.entries)
    original["complete_within_scope"] = False
    restored = restore_inventory(original)
    reopened = snapshot(restored, restored.entries)
    assert reopened["complete_within_scope"] is False
    with pytest.raises(ValueError, match="comparison requires"):
        compare(reopened, reopened)


@pytest.mark.parametrize(
    "field,value",
    [
        ("kind", []),
        ("path", "a/../b"),
        ("path", "a\x00b"),
        ("size", -1),
        ("modified", float("nan")),
        ("hidden", "false"),
        ("digest", "invalid"),
    ],
)
def test_malformed_snapshot_records_are_rejected(tmp_path, field, value):
    from inspectdir.inventory import restore_inventory, snapshot

    (tmp_path / "file.txt").write_text("example", encoding="utf-8")
    inventory = scanner.scan(tmp_path, ScanOptions(depth=1))
    data = snapshot(inventory, inventory.entries)
    data["entries"][0][field] = value
    with pytest.raises(ValueError):
        restore_inventory(data)


def test_comparison_rejects_missing_file_metadata(tmp_path):
    from inspectdir.inventory import compare, snapshot

    (tmp_path / "file.txt").write_text("example", encoding="utf-8")
    inventory = scanner.scan(tmp_path, ScanOptions(depth=1))
    data = snapshot(inventory, inventory.entries)
    data["entries"][0]["modified_ns"] = None
    with pytest.raises(ValueError, match="comparison requires file size"):
        compare(data, data)


def test_terminal_extension_escapes_control_characters():
    from inspectdir.models import Entry
    from inspectdir.render import format_column

    entry = Entry(path="file.\x1b[31m", kind="file")
    assert "\x1b" not in format_column(entry, "extension", SimpleNamespace())
