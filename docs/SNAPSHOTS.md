# Snapshot format, schema 1

A flat JSON list contains relative slash-delimited paths; hierarchy is derived
from their parent paths. Paths are case-sensitive and preserved exactly.
Comparisons across roots are supported. No file is opened when inspecting a
saved inventory. Unknown optional fields are tolerated. Invalid or duplicate
relative paths are rejected.

## Provenance and completeness

The original `captured_at` and root are retained on reopening. `version`,
`schema`, `host_platform`, `scope`, `hash_algorithm`, `ignore_engine`,
`warnings`, `excluded`, `excluded_paths`, `boundary_paths`,
`exclusions_recorded`, `filtered`, `complete_within_scope`, `root_size`,
`root_size_complete`, `root_unique`, `root_allocated`,
`root_allocated_complete`, `summary` and `entries` describe the captured state.
Completeness refers only to the declared scope, not all files on a disk.
The scope includes depth, hidden inclusion, wildcard exclusions, ignore-file
rules and the filesystem-boundary setting. Paths under pruned directories are
not enumerated. A depth-limited scan is valid for that depth, not proof of the
contents beneath it. Warnings and filtered exports cannot be used to establish
missing files. Different boundary exclusion sets also cause refusal.

## Entry fields

Each entry records path, kind, logical size, filesystem-reported allocated
file bytes where available, hard-link count and an optional local storage key,
creation/added/modified/accessed timestamps, nanosecond modification time,
permissions, owner, link target, hidden flag, digest, folder totals and their
completeness, depth limit, observed physical emptiness and errors. Unknown
values are null. `folder_unique` and `root_unique` count hard links once within
each subtree. Sibling subtree unique totals can overlap. Allocation excludes
directory overhead and may double-count shared copy-on-write blocks. Windows uses native file allocation metadata; unsupported filesystems and
failed allocation queries report N/A.
Storage keys are local identities and are never used to compare two hosts.

## Comparison

`inspectdir --from AFTER.json --compare BEFORE.json` compares saved inventories.
Default comparisons use size and mtime, or size and checksum if available.
`--compare-mode content` verifies checksummed files and ignores metadata-only
changes. `--compare-mode all` distinguishes verified content, content changes
and differences in mtime, permission mode or birth time. Directory metadata
is not compared. Link targets are compared when known; unknown link targets
are rejected. Matching content is only asserted for regular files with valid
matching digests; no content guarantee is made for unscanned paths. The live
filesystem is not captured atomically. Concurrent edits can affect results.
`--rename-candidates` identifies equal-hash groups, not proven moves.
Comparison exit codes: 0 no differences under selected rules; 4 differences;
1 invalid or incomparable inventory. `-o comparison.html` exports a report.

Offline views may reduce depth and apply selection filters, but cannot recover
omitted paths or calculate absent checksums or full folder totals. Re-export
of a subset is marked filtered. `--share-safe` removes root, owner, target,
storage keys, exclusion path/pattern details and raw diagnostics; it retains
relative names, timestamps and other requested metadata. Inspect before
sharing. Redacted snapshots cannot be used for verification.

## Compatibility commitment

All public releases must read earlier public snapshot schemas. Additive fields
may be introduced without changing schema 1; unavailable fields default to
unknown. Incompatible changes require a new schema number and a reader or
migration for each older public schema. The earlier unpublished FolderTree
schema-1 format is also accepted. Permanent compatibility is a release policy,
not a claim about future unimplemented releases.

### Validation

Version 1.0.0rc4 validates schema-1 records before offline viewing or comparison.
Invalid field types, duplicate or invalid relative paths, missing parents,
invalid checksums and missing comparison metadata are refused. An explicit
incomplete capture remains incomplete after reopening or re-exporting. Earlier
schema-1 snapshots are still accepted where their required metadata is present.
