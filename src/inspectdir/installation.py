"""Optional per-user installation and native documentation integration."""

from __future__ import annotations

import os
import shlex
import shutil
import stat

# Subprocess execution is limited to pip in the owned virtual environment.
import subprocess  # nosec B404
import sys
import venv
from pathlib import Path

from .documentation import make_parser, manual
from .models import VERSION

DEPENDENCIES = ("rich>=13,<16", "pathspec>=0.12,<2", "platformdirs>=4,<5", "pyperclip>=1.8,<2")
BEGIN = "# BEGIN INSPECTDIR MANAGED PATH"
END = "# END INSPECTDIR MANAGED PATH"


def install_paths() -> tuple[Path, Path]:
    if os.name == "nt":
        base = (
            Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "inspectdir"
        )
        return base, base / "bin"
    return Path.home() / ".local/share/inspectdir", Path.home() / ".local/bin"


def reject_redirected_path(path: Path, anchor: Path) -> None:
    """Reject symlinks and reparse points below the trusted user directory.

    The home directory itself may be redirected by the operating system.
    Never write through an unexpected link beneath it.
    """
    relative = path.absolute().relative_to(anchor.absolute())
    current = anchor
    for part in relative.parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
            raise ValueError(f"refusing redirected installation path: {current}")


def validate_install_paths(base: Path, bin_dir: Path) -> None:
    """Check fixed installation paths before altering any user files."""
    anchor = base.parent if os.name == "nt" else Path.home()
    for path in (
        base,
        bin_dir,
        base / "venv",
        base / "inspectdir.py",
        base / ".inspectdir-owned",
        base / ".inspectdir-path-added",
    ):
        reject_redirected_path(path, anchor)
    for path in native_files():
        reject_redirected_path(path, anchor)
    if os.name != "nt":
        for profile in profile_paths():
            reject_redirected_path(profile, anchor)
            if profile.exists():
                text = profile.read_text(encoding="utf-8")
                if text.count(BEGIN) != text.count(END) or text.count(BEGIN) > 1:
                    raise ValueError(f"invalid inspectdir PATH markers in {profile}")
                if BEGIN in text and text.index(BEGIN) > text.index(END):
                    raise ValueError(f"invalid inspectdir PATH marker order in {profile}")
        fish = Path.home() / ".config/fish/conf.d/inspectdir-path.fish"
        reject_redirected_path(fish, anchor)
        check_managed_destination(fish)


def is_managed(path: Path) -> bool:
    """Recognise only ordinary files with our explicit ownership marker."""
    if path.is_symlink() or not path.is_file():
        return False
    return any(
        line.strip()
        in ("# INSPECTDIR MANAGED", "rem INSPECTDIR MANAGED", '.\\" INSPECTDIR MANAGED')
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
    )


def check_managed_destination(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not is_managed(path)):
        raise ValueError(f"refusing to replace an existing unmanaged file: {path}")


def managed_file(path: Path, content: str) -> None:
    """Never replace an unmanaged file or follow a launcher symlink."""
    check_managed_destination(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def profile_paths() -> list[Path]:
    home = Path.home()
    profiles = [home / name for name in (".profile", ".bashrc", ".zshrc")]
    # Bash login shells use the first existing file in this order.
    for name in (".bash_profile", ".bash_login"):
        profile = home / name
        if profile.exists():
            profiles.append(profile)
            break
    return profiles


def notify_windows_environment() -> None:
    """Tell Explorer that the user environment changed; existing shells retain it."""
    if sys.platform != "win32":
        return

    import ctypes
    from ctypes import wintypes

    send = ctypes.WinDLL("user32", use_last_error=True).SendMessageTimeoutW
    send.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        ctypes.c_size_t,
        wintypes.LPCWSTR,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    send.restype = ctypes.c_ssize_t
    result = ctypes.c_size_t()
    # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG.
    if not send(0xFFFF, 0x001A, 0, "Environment", 0x0002, 1000, ctypes.byref(result)):
        print("PATH changed; sign out and in if a new terminal cannot find inspectdir.")


def change_path(bin_dir: Path, remove: bool = False) -> None:
    if sys.platform == "win32":
        import winreg

        ownership = bin_dir.parent / ".inspectdir-path-added"
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE
        ) as key:
            try:
                value, value_type = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                value, value_type = "", winreg.REG_EXPAND_SZ
            if not isinstance(value, str):
                raise ValueError("Windows user PATH is not a string; edit it manually")
            parts = value.split(";") if value else []
            expected = os.path.normcase(os.path.normpath(str(bin_dir)))

            def matches(part: str) -> bool:
                expanded = os.path.expandvars(part.strip().strip('"'))
                return os.path.normcase(os.path.normpath(expanded)) == expected

            if remove:
                # Do not remove PATH entries that existed before installation.
                if not ownership.is_file():
                    return
                parts = [part for part in parts if not matches(part)]
            elif not any(matches(part) for part in parts):
                parts.append(str(bin_dir))
                ownership.write_text("inspectdir added this PATH entry\n", encoding="utf-8")
            else:
                return
            winreg.SetValueEx(key, "Path", 0, value_type, ";".join(parts))
            if remove:
                ownership.unlink(missing_ok=True)
        notify_windows_environment()
        return
    for profile in profile_paths():
        content = profile.read_text(encoding="utf-8") if profile.exists() else ""
        if BEGIN in content and END in content:
            # An existing complete stanza is already suitable; no rewrite.
            if not remove:
                continue
            start = content.index(BEGIN)
            end = content.index(END, start) + len(END)
            content = content[:start] + content[end:].lstrip("\n")
        elif BEGIN in content or END in content:
            raise ValueError(f"incomplete inspectdir PATH marker in {profile}")
        elif not remove:
            content += "" if not content or content.endswith("\n") else "\n"
            content += (
                f'{BEGIN}\ncase ":$PATH:" in *":$HOME/.local/bin:"*) ;; '
                f'*) export PATH="$HOME/.local/bin:$PATH" ;; esac\n{END}\n'
            )
        else:
            continue
        profile.write_text(content, encoding="utf-8")
    fish = Path.home() / ".config/fish/conf.d/inspectdir-path.fish"
    if remove:
        remove_managed(fish)
    elif (Path.home() / ".config/fish").exists():
        managed_file(fish, '# INSPECTDIR MANAGED\nfish_add_path "$HOME/.local/bin"\n')


def remove_managed(path: Path) -> None:
    if is_managed(path):
        path.unlink()


def native_files() -> dict[Path, str]:
    base, bin_dir = install_paths()
    parser = make_parser()
    options = sorted({flag for action in parser._actions for flag in action.option_strings})
    if os.name == "nt":
        # A script wrapper provides comment-based Get-Help in PowerShell.
        text = manual(parser).replace("#>", "# >")
        wrapper = f'<#\n.SYNOPSIS\nInspect directory trees and metadata.\n.DESCRIPTION\n{text}\n#>\n# INSPECTDIR MANAGED\n& "$PSScriptRoot\\inspectdir.cmd" @args\nexit $LASTEXITCODE\n'
        completion = (
            "# INSPECTDIR MANAGED\nRegister-ArgumentCompleter -Native -CommandName inspectdir -ScriptBlock {\n    param($wordToComplete, $commandAst, $cursorPosition)\n    @("
            + ", ".join("'" + option + "'" for option in options)
            + ") | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_) }\n}\n"
        )
        return {bin_dir / "inspectdir.ps1": wrapper, base / "completion.ps1": completion}
    man_text = manual(parser).replace("\\", r"\e").replace("-", r"\-")
    man_lines = [
        r"\&" + line if line.startswith((".", "'")) else line for line in man_text.splitlines()
    ]
    man = (
        '.\\" INSPECTDIR MANAGED\n.TH INSPECTDIR 1\n.SH NAME\ninspectdir \\- inspect directory trees\n.SH SYNOPSIS\n.nf\n'
        + "\n".join(man_lines)
        + "\n.fi\n"
    )
    bash = (
        '# INSPECTDIR MANAGED\n_inspectdir() { COMPREPLY=( $(compgen -W "'
        + " ".join(options)
        + '" -- "${COMP_WORDS[COMP_CWORD]}") ); }\ncomplete -o default -F _inspectdir inspectdir\n'
    )
    zsh = (
        "#compdef inspectdir\n# INSPECTDIR MANAGED\n_arguments "
        + " ".join(shlex.quote(flag) for flag in options)
        + " '*:directory:_files -/'\n"
    )
    fish = (
        "# INSPECTDIR MANAGED\n"
        + "\n".join(
            "complete -c inspectdir -l " + flag[2:] for flag in options if flag.startswith("--")
        )
        + "\n"
    )
    home = Path.home()
    return {
        home / ".local/share/man/man1/inspectdir.1": man,
        home / ".local/share/bash-completion/completions/inspectdir": bash,
        home / ".local/share/zsh/site-functions/_inspectdir": zsh,
        home / ".config/fish/completions/inspectdir.fish": fish,
    }


def install_native_help() -> None:
    if os.name == "nt" and not (install_paths()[1] / "inspectdir.cmd").exists():
        raise ValueError("PowerShell wrapper requires the self-installed command")
    base, bin_dir = install_paths()
    validate_install_paths(base, bin_dir)
    files = native_files()
    for path in files:
        check_managed_destination(path)
    for path, content in files.items():
        managed_file(path, content)
    print(
        "Native help files installed. Shell completion discovery depends on your shell configuration."
    )
    if os.name != "nt":
        print(
            "If needed, add ~/.local/share/zsh/site-functions to fpath before compinit; see docs/INSTALL.md."
        )


def install_application() -> None:
    base, bin_dir = install_paths()
    if __package__ or getattr(sys, "frozen", False):
        raise ValueError(
            "Already running the packaged edition; use pipx install/upgrade and --native-help"
        )
    validate_install_paths(base, bin_dir)
    source = Path(__file__).resolve()
    marker = base / ".inspectdir-owned"
    if base.is_symlink() or (base.exists() and not owned_installation(base)):
        raise ValueError(f"unmanaged installation directory: {base}")
    # Reject launcher/help conflicts before creating or changing an environment.
    launcher = bin_dir / ("inspectdir.cmd" if os.name == "nt" else "inspectdir")
    for path in (launcher, *native_files()):
        check_managed_destination(path)
    if marker.is_symlink():
        raise ValueError(f"unmanaged installation marker: {marker}")
    new_installation = not base.exists()
    base.mkdir(parents=True, exist_ok=True)
    marker.write_text("inspectdir self-installation\n", encoding="utf-8")
    environment = base / "venv"
    interpreter = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    try:
        venv.EnvBuilder(with_pip=True).create(environment)
        # Invoke the just-created interpreter with fixed pip arguments and no shell.
        subprocess.run(  # nosec B603
            [str(interpreter), "-I", "-m", "pip", "install", *DEPENDENCIES], check=True
        )
        subprocess.run(  # nosec B603
            [str(interpreter), "-I", "-m", "pip", "check"], check=True
        )
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        # No launcher or PATH changes have occurred at this stage. Remove only
        # a newly created installation, never an existing working environment.
        if new_installation and owned_installation(base):
            shutil.rmtree(base)
        raise
    destination = base / "inspectdir.py"
    if source != destination:
        shutil.copy2(source, destination)
    bin_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        launcher = bin_dir / "inspectdir.cmd"
        # Percent signs in literal paths must survive CMD expansion.
        python_path = str(interpreter).replace("%", "%%")
        script_path = str(destination).replace("%", "%%")
        managed_file(
            launcher,
            f'@echo off\nrem INSPECTDIR MANAGED\nsetlocal DisableDelayedExpansion\nset "INSPECTDIR_INSTALLED=1"\n"{python_path}" -I "{script_path}" %*\nexit /b %errorlevel%\n',
        )
    else:
        launcher = bin_dir / "inspectdir"
        managed_file(
            launcher,
            f'#!/bin/sh\n# INSPECTDIR MANAGED\nINSPECTDIR_INSTALLED=1 exec {shlex.quote(str(interpreter))} -I {shlex.quote(str(destination))} "$@"\n',
        )
        launcher.chmod(0o755)
    change_path(bin_dir)
    install_native_help()
    print(f"Installed inspectdir {VERSION}. Open a new terminal and run inspectdir --doctor.")


def owned_installation(base: Path) -> bool:
    """Require the exact ownership marker before recursive removal."""
    marker = base / ".inspectdir-owned"
    return (
        not base.is_symlink()
        and not marker.is_symlink()
        and marker.is_file()
        and marker.read_text(encoding="utf-8") == "inspectdir self-installation\n"
    )


def uninstall_application() -> None:
    base, bin_dir = install_paths()
    owner = installation_owner()
    if owner not in ("self-installed", "portable"):
        raise ValueError(manager_instructions(owner, "uninstall"))
    validate_install_paths(base, bin_dir)
    if not owned_installation(base):
        raise ValueError(
            "No self-managed installation found; use pipx uninstall for a packaged installation"
        )
    for path in [bin_dir / "inspectdir", bin_dir / "inspectdir.cmd", *native_files()]:
        remove_managed(path)
    # ~/.local/bin is shared by other applications: leave its PATH entry alone.
    if os.name == "nt":
        change_path(bin_dir, remove=True)
    # Windows cannot delete a running interpreter. Offer a safe external command.
    if os.name == "nt" and Path(sys.executable).parent.resolve().is_relative_to(base.resolve()):
        print(
            f"Launchers removed. The running interpreter cannot remove its own environment: {base}"
        )
        print(
            "To finish safely, run the original portable inspectdir.py with --uninstall using your normal Python."
        )
    else:
        shutil.rmtree(base)
        print("inspectdir self-installation removed. Shared Unix PATH configuration retained.")


def doctor(enhanced: bool) -> None:
    import importlib.util

    print(
        f"inspectdir {VERSION}\nPython: {sys.version.split()[0]}\nPlatform: {sys.platform}\nEdition: {'installed' if enhanced else 'portable'}"
    )
    print(f"Installation owner: {installation_owner()}")
    print(f"Command on PATH: {shutil.which('inspectdir') or 'not found'}")
    for module in ("rich", "pathspec", "platformdirs", "pyperclip"):
        print(f"{module}: {'available' if importlib.util.find_spec(module) else 'not installed'}")
    for path in native_files():
        print(f"{'present' if path.exists() else 'missing'}: {path}")


def installation_owner() -> str:
    """Identify installation provenance conservatively; never infer ownership from PATH alone."""
    base, _ = install_paths()
    if os.environ.get("INSPECTDIR_INSTALLED") == "1":
        expected = base / "venv" / ("Scripts" if os.name == "nt" else "bin")
        # Resolve directory aliases such as /var on macOS without following
        # the virtual environment's Python symlink into the system installation.
        if Path(sys.executable).parent.resolve() == expected.resolve():
            return "self-installed"
    if getattr(sys, "frozen", False):
        return "native-executable (manager unknown)"
    if not __package__:
        return "portable"
    prefix = Path(sys.prefix)
    if (prefix / "pipx_metadata.json").is_file():
        return "pipx"
    if (prefix / "uv-receipt.toml").is_file():
        return "uv"
    # A generic Homebrew Python interpreter is not evidence that Homebrew
    # owns this application. Look for the formula's own installation prefix.
    for candidate in (prefix, prefix.resolve()):
        parts = candidate.parts
        if any(
            parts[index : index + 2] == ("Cellar", "inspectdir") for index in range(len(parts) - 1)
        ):
            return "homebrew"
    return "python-package (manager unknown)"


def manager_instructions(owner: str, operation: str) -> str:
    """Leave package-manager-owned files to the package manager."""
    update = operation == "update"
    commands = {
        "pipx": "pipx upgrade inspectdir" if update else "pipx uninstall inspectdir",
        "uv": "uv tool upgrade inspectdir" if update else "uv tool uninstall inspectdir",
        "homebrew": "brew upgrade inspectdir" if update else "brew uninstall inspectdir",
        "self-installed": "Run --install with a newer verified portable release."
        if update
        else "Run inspectdir --uninstall.",
        "portable": "Replace the script with a newer verified portable release."
        if update
        else "Remove the portable script manually.",
    }
    return commands.get(
        owner,
        "Use the package manager that installed inspectdir. Ownership could not be determined safely.",
    )
