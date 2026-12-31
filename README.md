# coding-app-watch

A local, read-only watcher for the coding apps installed on a Windows PC. It baselines their install roots. Later scans append a note, and raise a toast, when a strict root gains a payload-shaped file or a new loader string.

Built for one question: when an AI coding or chat app updates, did the update add something that can load code or read machine identity, and when did it land? Nothing leaves the machine.

## What it watches

| Product | Root | Class |
| --- | --- | --- |
| Claude Desktop | Appx package `Claude` | strict |
| Claude Code | `~\.local\bin\claude.exe` | strict |
| Codex | Appx package `OpenAI.Codex` | strict |
| Codex data | `%LOCALAPPDATA%\OpenAI\Codex` | quiet |
| ChatGPT desktop | Appx package `OpenAI.ChatGPT-Desktop` | strict |
| OpenCode desktop | `%LOCALAPPDATA%\Programs\ai.opencode.desktop` | strict |
| OpenCode CLI | directory targeted by npm shims `opencode` and `opencode2` | strict |
| Antigravity CLI | `%LOCALAPPDATA%\agy\bin` | strict |
| Antigravity IDE | `%LOCALAPPDATA%\Programs\Antigravity IDE` | strict |
| Grok Build editor | `C:\Program Files\cursor` | strict |
| Grok Build terminal | `~\.grok\bin` | strict |
| Grok Build other | remainder of `~\.grok` | quiet |
| Devin | `%LOCALAPPDATA%\Programs\Devin` | strict |
| Factory Droid | platform executable selected by npm shim `droid` | strict |
| Perplexity | Appx package `PerplexityAI.PerplexityApp` | strict |

Quiet roots are not inventoried file by file. MSIX roots re-read `InstallLocation` on every run. A missing package, path, or shim is reported as unresolved.

## How a scan works

1. Read every file in each strict root. Parse Electron `.asar` archives and treat packed entries as files.
2. On the first completed scan of a root, write a baseline under `baselines\<id>.json`. No notes, no toast.
3. On a later scan, for a path the earlier listing recorded as absent:
   - Payload extension (`.bin`, `.wasm`, `.node`, `.dll`, `.exe`) is a hit.
   - Entropy at or above 7.2 for files of 256 bytes or more is a hit. Image and font formats are excluded.
   - A text-like file that gains a loader literal is a hit. Literals: `wasm`, `WebAssembly`, `MachineGuid`, `Win32_BIOS`, `Tbsi_`, `GetAsyncKeyState`, `BitLocker`, `SecurityCenter2`.
   - A new hash on an already-baselined path is a log line. The stored hash is updated.
4. A hit is flushed to `alerts\alerts.jsonl` before the baseline is published. If the flush fails, the baseline stays unpublished.
5. After the note is flushed, the scanner asks Windows PowerShell 5.1 to show a text toast. The watched app keeps running.

A denied listing, locked file, or length that changes mid-read is unseen. Unseen is never treated as an empty tree.

## Elevated collector (optional, off by default)

A separate collector reads Security event 4663 for a watched process querying `HKLM\SOFTWARE\Microsoft\Cryptography`, and appends a note when that process identity made no such query during seven days of coverage. None of this is armed by this repo.

The collector does not enable auditing. Audit policy and the SACL on the key stay a manual step. The repo copy is not the elevated entry point.

## What it does not do

- It does not block, quarantine, or kill anything.
- It does not enable audit policy or change ACLs.
- It sends nothing off the machine. Notes and baselines stay local.
- It does not stop a same-user process from rewriting the store.
- It is not an antivirus or a supply-chain catalog scanner.

## Layout

- `src\roots.ps1` — root catalog and resolution (Appx, npm shims, launcher shims).
- `src\baseline.ps1` — hashing, entropy, inventory, baseline files.
- `src\asar.ps1` — Electron asar parsing.
- `src\classify.ps1` — hit, log, and exclusion rules.
- `src\scan.ps1` — scan loop, note flush, baseline publish.
- `src\toast.ps1`, `src\schedule.ps1` — toast helper and the logon task definition.
- `src\collector.ps1` — elevated 4663 collector.
- `src\note.ps1`, `src\store.ps1` — note file and store.

## Tests

```text
pwsh -NoProfile -File tests/run.ps1
OK 67 checks
```

The suite runs against fixtures and temp stores only. It covers asar parsing, classification, version tokens, npm shim resolution, toast dedupe, the collector window math, and failure paths such as malformed asar headers, corrupt baselines, and a locked alerts file. It also covers the native digest path (entropy, text detection, streamed reads past the size cap, length and hash threading), the fail-closed note open when a junction sits in the note path, and baseline key handling for files whose names start with `app-`.

## Measured data

Run on 2026-12-30 on one Windows 11 PC (PowerShell 7.7.1). Store in a temp folder, no toast. All 15 catalog roots, 109,877 files.

| Root | Files | Elapsed |
| --- | --- | --- |
| Antigravity IDE | 40,599 | ~70 s |
| Devin | 5,962 | ~22 s |
| Codex | 3,529 | ~23 s |
| Grok Build editor | 6,126 | ~12 s |
| Claude Desktop | 173 | ~15 s |
| OpenCode desktop | 95 | ~10 s |
| Perplexity | 2,584 | ~8 s |
| ChatGPT desktop | 232 | ~1 s |
| Four small roots (Claude Code, OpenCode CLI, Antigravity CLI, Grok terminal) | 12 | ~1–2 s each |
| Factory Droid | — | unresolved (no shim) |

Full scan: 161.8 s with the OS file cache warm, 391.2 s on the run before that. Storage cache state dominates the difference. A second pass over the same store finished in 201.1 s with 0 hits and 0 log notes. Hashing, entropy, and text detection run in compiled C# helpers over whole buffers. The remaining cost is mostly per-file PowerShell overhead on very large trees, plus reading and hashing every byte on every scan.

Reading is capped at 64 MB per non-text file, and the baseline records the file's real length, not the bytes read. Large binaries are streamed, not held in memory. Files with `.asar`, `.js`, `.mjs`, `.cjs`, `.json`, and `.html` extensions are always read whole.

## Status

Early. Known limits:

- Factory Droid resolves through an npm shim that is not installed on this PC, so that root reports unresolved.
- Scan time on the largest roots is dominated by per-file overhead (Antigravity IDE takes about 70 s for 40,599 files). This is a candidate for further work, not a blocker for a 15-minute schedule slot.

## License

MIT. See `LICENSE`.
