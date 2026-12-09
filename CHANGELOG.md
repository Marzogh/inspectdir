# Changelog

## 1.0.0rc5 (unpublished)

- Apply the project formatting and lint rules to source, tests and build scripts.
- Check both Unix and Windows type definitions. Use the system Spotlight utility
  on macOS and pass clipboard content through standard input.
- Recognise self-installed environments on macOS when the launcher and home
  directory use different spellings of the same filesystem path.
- Stream release-check output and scan the generated portable script alongside
  the package. Exercise repeat installation, shell lookup and launcher isolation.

## 1.0.0rc4 (unpublished)

- Reject redirected installation paths and malformed shell PATH markers.
- Use isolated Python mode for self-installed launchers and pip commands.
- Validate snapshot fields, paths, checksums and parent relationships; preserve
  explicit incomplete status when reopening an inventory.
- Refuse comparisons with missing required file metadata.
- Escape control characters in extension columns and restore HTML focus by path.
- Retain failing installer subprocess output and include build/Twine in local
  release checks. Add Python 3.14 to the CI matrix.
- Add 12 regression cases. External quality and native platform gates remain open.

## 1.0.0rc3 (unpublished)

- Add Windows native allocation query and obtain full file identity metadata.
- Protect unmanaged launcher files and pre-existing Windows PATH entries.
- Make Unix shell registration idempotent and cover Bash login profiles.
- Add real installer smoke tests to cross-platform CI, strict quality gates
  and additional native executable checks.
- Add a local release-check runner with an optional explicit formatting pass.

## 1.0.0rc2 (unpublished)

- Renamed the unpublished FolderTree project to inspectdir.
- Added offline snapshot viewing and snapshot-to-snapshot comparison.
- Retained additive schema-1 compatibility, original capture timestamps,
  explicit exclusions and completeness information.
- Added content/metadata comparison modes, possible rename groups and
  comparison HTML output.
- Added unique logical sizes, allocated file sizes where available and
  filesystem-device boundary control.
- Added Markdown and redacted inventory exports.
- Added conservative package-manager ownership detection and publication
  workflows and manifest templates. No public registry publication yet.

## Previous unpublished FolderTree candidate

Shared scanner and exporters, portable and enhanced editions, metadata,
filters, checksum snapshots, basic and Rich rendering, self-installation,
native help generation and tests.
