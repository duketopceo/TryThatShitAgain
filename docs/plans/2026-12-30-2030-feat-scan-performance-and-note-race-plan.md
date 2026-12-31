---
title: Scan performance and note-path race
type: feat
date: 2026-12-30
execution: code
product_contract_source: ce-plan-bootstrap
artifact_contract: ce-unified-plan/v1
---

# Scan performance and note-path race

## Problem frame

A full scan across the 15 watch roots did not finish in 13 minutes. Measured per-root
runs show the cost sits in `Get-ShannonEntropy`, which loops over every byte in
PowerShell. A 328 MB executable took 33.6 s. Every byte of every file is still hashed
and scanned on each run, which is the integrity guarantee, so the fix is speed, not
skipping work.

One P2 review finding is open: `Open-WatchNoteHandle` closes each parent directory
handle before appending to the note file. A directory swapped for a reparse point
between the check and the append can redirect the write.

## Decisions

- Keep full-content hashing and entropy on every scan. Rejected an mtime/size
  fingerprint cache: a tampered file can restore timestamps, and the cache would
  bypass the integrity check. Revisit only if native speed is still too slow.
- Do not change the baseline document format.
- Large non-text files stream through one native pass: SHA256, entropy, and a head
  sample. Full bytes stay in memory only up to a cap (64 MB) or for asar and text
  extensions that need content scanning.
- Fix the reparse race by holding each directory handle open and opening the next
  component relative to it with `NtCreateFile` (`RootDirectory`), failing closed on
  any reparse attribute.

## Units

### U1 Native byte helpers
Add a lazily compiled C# helper in `src/baseline.ps1` exposing entropy, SHA256 hex,
and a text check. Route `Get-ShannonEntropy`, `Get-ContentHash`, and `Test-TextLike`
through it. Behavior and output format stay identical.

### U2 Streaming reader for large files
`Read-SharedBytes` gains a cap parameter. Files above the cap that are neither asar
nor text extensions are read in chunks: SHA256, entropy counts, and the first bytes
for magic detection. The result carries the final hash so classification compares
against the real digest, not the sample.

### U3 Note handle race
`Open-WatchNoteHandle` opens the drive root once, then each path component relative
to its still-open parent with `FILE_OPEN_REPARSE_POINT`. Every handle is checked for
the reparse attribute before use and all handles close in a finally block.

### U4 Tests
- Entropy and text helpers agree with the pure PowerShell results on small inputs.
- Streaming mode matches full-read SHA256 and entropy.
- A directory junction in the note path fails closed; a normal store still appends.
- Existing 59 checks stay green.

### U5 Measure and document
Run the same real roots as the earlier measurement, record wall time per root and for
a full scan, and update the README data table.

## Verification

- `pwsh -File tests/run.ps1` reports all checks passing.
- A full scan of the 15 roots finishes well under the 15-minute schedule slot.
- Timed roots match or beat the earlier numbers without changing tokens or paths.
