"""Exercise the actual self-installer in a temporary account-style directory.

Windows modifies the current user's registry PATH, so run that test only on
an ephemeral GitHub-hosted runner. Unix uses a disposable HOME directory.
The script deliberately calls the public installer, not an internal mock.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PORTABLE = ROOT / "dist" / "inspectdir.py"


def decode_output(data: bytes) -> str:
    """Read UTF-8 or the ANSI code page used by an isolated Windows launcher."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        encoding = "mbcs" if os.name == "nt" else "utf-8"
        text = data.decode(encoding, errors="backslashreplace")
    return text.replace("\r\n", "\n")


def run(command: list[str], environment: dict[str, str], cwd: Path) -> str:
    print(f"Running {subprocess.list2cmdline(command)}", flush=True)
    result = subprocess.run(
        command,
        env=environment,
        cwd=cwd,
        check=False,
        capture_output=True,
    )
    stdout = decode_output(result.stdout)
    print(stdout, end="")
    print(decode_output(result.stderr), end="", file=sys.stderr)
    result.check_returncode()
    return stdout


def smoke() -> None:
    windows = os.name == "nt"
    if windows and os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("Windows registry smoke test is for disposable CI runners only.")
    with tempfile.TemporaryDirectory(prefix="inspectdir smoke ") as temporary:
        workspace = Path(temporary)
        home = workspace / "home"
        home.mkdir()
        source = workspace / "fixture"
        source.mkdir()
        (source / "file with spaces.txt").write_text("inspectdir", encoding="utf-8")
        (source / "café.txt").write_text("Unicode filename", encoding="utf-8")
        env = dict(
            os.environ,
            HOME=str(home),
            USERPROFILE=str(home),
            LOCALAPPDATA=str(home / "AppData" / "Local"),
            PYTHONUTF8="1",
        )
        env.pop("INSPECTDIR_INSTALLED", None)
        # If the launcher imports ambient modules, this shadows an installed dependency.
        ambient = workspace / "ambient"
        ambient.mkdir()
        (ambient / "rich.py").write_text('raise RuntimeError("ambient Rich used")\n')
        env["PYTHONPATH"] = str(ambient)
        if windows:
            import winreg

            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE
            ) as key:
                try:
                    original_path = winreg.QueryValueEx(key, "Path")
                except FileNotFoundError:
                    original_path = None
            base = Path(env["LOCALAPPDATA"]) / "inspectdir"
            bin_dir = base / "bin"
            launcher = bin_dir / "inspectdir.cmd"
        else:
            base = home / ".local/share/inspectdir"
            bin_dir = home / ".local/bin"
            launcher = bin_dir / "inspectdir"
            (home / ".bash_profile").write_text("export SMOKE_TEST=1\n", encoding="utf-8")
        command = [sys.executable, "-I", str(PORTABLE)]
        try:
            run([*command, "--install"], env, source)
            if not launcher.is_file():
                raise RuntimeError("Native launcher was not created")
            run([*command, "--install"], env, source)
            if not windows:
                profile = (home / ".bash_profile").read_text(encoding="utf-8")
                if profile.count("# BEGIN INSPECTDIR MANAGED PATH") != 1:
                    raise RuntimeError("Repeated installation duplicated the PATH stanza")
                shell_version = run(
                    [
                        "bash",
                        "--noprofile",
                        "--norc",
                        "-c",
                        '. "$HOME/.bash_profile"; inspectdir --version',
                    ],
                    env,
                    source,
                )
                if "(installed)" not in shell_version:
                    raise RuntimeError("Bash profile did not expose the installed command")
            env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
            if windows:
                # Use a batch launcher explicitly: the runner's PowerShell
                # execution policy is outside the installer's authority.
                native = [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", "inspectdir.cmd"]
            else:
                native = ["inspectdir"]
            version = run([*native, "--version"], env, source)
            if "(installed)" not in version:
                raise RuntimeError("Native command did not select installed mode")
            diagnostics = run([*native, "--doctor"], env, source)
            for expected in ("self-installed", "rich: available", "pathspec: available"):
                if expected not in diagnostics:
                    raise RuntimeError(f"Missing installation diagnostic: {expected}")
            output = run([*native, ".", "-d", "1", "--details", "--plain"], env, source)
            if "file with spaces.txt" not in output:
                raise RuntimeError("Installed command did not inspect the file with spaces")
            snapshot = workspace / "inventory.json"
            run([*native, ".", "-d", "1", "-o", str(snapshot)], env, source)
            paths = {
                unicodedata.normalize("NFC", entry["path"])
                for entry in json.loads(snapshot.read_text(encoding="utf-8"))["entries"]
            }
            if "café.txt" not in paths:
                raise RuntimeError("Installed command did not preserve the Unicode filename")
            run([*native, ".", "-d", "1", "--renderer", "rich"], env, source)
            run([*native, "--help"], env, source)
            if not windows and shutil.which("man"):
                manual = run(
                    ["man", "-M", str(home / ".local/share/man"), "-w", "inspectdir"], env, source
                )
                if "inspectdir.1" not in manual:
                    raise RuntimeError("Native manual page was not found")
            # Run uninstall from a separate Python interpreter. Windows cannot
            # remove the virtual environment of a process still running in it.
            run([*command, "--uninstall"], env, source)
            if base.exists() or launcher.exists():
                raise RuntimeError("Self-installed files remain after uninstall")
            if not windows and not (home / ".bash_profile").read_text().startswith(
                "export SMOKE_TEST=1\n"
            ):
                raise RuntimeError("Unrelated shell profile content changed")
            if windows:
                with winreg.CreateKeyEx(
                    winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE
                ) as key:
                    try:
                        restored = winreg.QueryValueEx(key, "Path")
                    except FileNotFoundError:
                        restored = None
                if original_path is not None and restored != original_path:
                    raise RuntimeError("Windows user PATH was not restored")
                if original_path is None and restored is not None and restored[0] != "":
                    raise RuntimeError("Unexpected Windows user PATH remains")
        finally:
            # CI recovery in case installation fails before normal cleanup.
            if windows:
                with winreg.CreateKeyEx(
                    winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE
                ) as key:
                    if original_path is None:
                        try:
                            winreg.DeleteValue(key, "Path")
                        except FileNotFoundError:
                            pass
                    else:
                        winreg.SetValueEx(key, "Path", 0, original_path[1], original_path[0])


if __name__ == "__main__":
    # Preserve diagnostics when the runner's console cannot display a character.
    sys.stdout.reconfigure(errors="backslashreplace")
    sys.stderr.reconfigure(errors="backslashreplace")
    smoke()
