# Installation and operating system integration

inspectdir requires Python 3.10 or newer. No administrator access is intended.
The portable file is `dist/inspectdir.py`. It does not install anything during
normal inspection and works with Python's site packages disabled.

## Installed package

From the repository root, after installing pipx and making its bin directory
available on PATH:

```sh
pipx install .
inspectdir --version
inspectdir --doctor
```

A local wheel may be installed instead. Upgrade from a verified newer wheel
with `pipx install --force /path/to/new.whl`. Remove the pipx installation with
`pipx uninstall inspectdir`. No public release URL has been configured. The
`--update` command reports instructions based on detected ownership rather than
contacting an unknown server. Pipx, uv and Homebrew detection is conservative;
unknown package managers are reported as unknown. `--uninstall` refuses
package-owned installations. Native binary provenance is not yet recorded.

## Self-installation from the portable script

```sh
python dist/inspectdir.py --install
```

This explicitly creates an owned application directory and virtual environment,
installs Rich, Pathspec, Platformdirs and Pyperclip through pip, copies the
portable program, and registers a launcher. It requires dependency access
(internet or a configured package mirror). A failed installation may leave an
owned, incomplete environment; rerun the installer or use `--uninstall` from the
portable copy. Existing unmanaged launchers/help files are not overwritten. Redirected paths
and malformed shell PATH markers are refused before installation. The launcher
and its pip commands use Python isolated mode to ignore ambient Python settings.

Windows: application files are placed under `%LOCALAPPDATA%\inspectdir`; the
`bin` directory contains a CMD launcher and a PowerShell script. The installer
adds that directory to the user PATH in the registry. A newly started process
that has refreshed the environment is needed. The installer broadcasts an
environment-change notification; signing out and back in may still be necessary.
Pre-existing matching PATH entries are left intact during uninstallation. Windows PowerShell execution policy can prevent `.ps1` execution;
use `inspectdir.cmd` in that case. The installer does not weaken execution policy.

macOS and Linux: the self-installer uses `~/.local/share/inspectdir` for the
environment and `~/.local/bin/inspectdir` for the launcher. It adds a marked,
conditional PATH stanza to `.profile`, `.bashrc`, and `.zshrc`, and an existing `.bash_profile` or
`.bash_login`. Repeated installation does not duplicate the stanza. Fish users
with an existing Fish configuration receive a separate managed PATH file.
A new terminal is needed. Existing shell configurations may require manual
adjustment, for example a Bash login shell using `.bash_profile` exclusively.

## Native help and completion

The portable and installed commands support `-h`, `--help`, `/?`, `--manual`,
`--examples` and `--version`. Native files are generated from the same parser.

Unix self-installation creates `~/.local/share/man/man1/inspectdir.1` and
completion files for Bash, Zsh and Fish. Pipx users can run
`inspectdir --native-help` to generate these files as well. If automatic
manual-page discovery fails:

```sh
man -M "$HOME/.local/share/man" inspectdir
```

For Bash, source the completion file in a shell with Bash completion enabled:

```sh
source ~/.local/share/bash-completion/completions/inspectdir
```

For Zsh, put `fpath=(~/.local/share/zsh/site-functions $fpath)` before `compinit`
in `.zshrc`. Fish normally discovers its completion file automatically.
Completions cover option names; they are intentionally not a full dynamic
argument-value completion framework.

The Windows self-installed PowerShell script has comment-based help. Try
`Get-Help inspectdir.ps1 -Full` (or `Get-Help inspectdir` when it resolves to the
script). PowerShell 7 users may dot-source the generated completion file:

```powershell
. "$env:LOCALAPPDATA\inspectdir\completion.ps1"
```

Native PowerShell help and completion are currently provided by the
self-installer, not automatically registered for pipx's executable launcher.
The latter still supports built-in help. None of these files have yet been
verified on a physical Windows or macOS system.

## Uninstall

For pipx, use `pipx uninstall inspectdir`; separately generated native files may
remain and can be removed from the paths above after checking their ownership
marker. For the self-installer, run `inspectdir --uninstall` or use the original
portable script with `--uninstall`. The program removes only recognised managed
launchers and help files. It deliberately retains Unix shared `~/.local/bin`
PATH configuration, since other applications may use it. On Windows, when the
installed interpreter is still running, the command removes launchers and the
PATH entry and prints instructions to complete the removal using the original portable
script and your normal Python interpreter. There is no background updater.

## Offline use

The portable script has no dependencies. The installed edition works offline
once the environment is set up. Wheel installation requires dependencies to be
available locally or through a package index. Fully bundled native executables
for users without Python are not included in this release candidate.
