---
title: Coding App Watch - Plan
type: feat
date: 2026-12-30
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
deepened: 2026-12-30
---

# Coding App Watch - Plan

**Target repo:** `Documents/GitHub/coding-app-watch`, published as https://github.com/duketopceo/TryThatShitAgain (`main` and `feat/coding-app-watch`). This plan file stays in the home repo. A copy is committed in the target repo at `docs/plans/2026-12-30-1535-feat-coding-app-watch-plan.md`. Paths below are relative to the target repo.

## Goal Capsule

- **Objective:** On this PC, after one of the named coding apps changes version, a local note shows whether that update added a new payload-shaped file or a new loader string, and, once the human has armed it, whether a watched process queried the Cryptography key when that identity had no such query during seven days of collector coverage.
- **Means:** A non-admin file differ of the strict roots, then a separate elevated note-only collector for Security event 4663 (KD2, KTD9).
- **Authority:** Product behavior lives on the R-IDs. Mechanism lives on the KTD-IDs. A unit cites both and overrides neither.
- **Execution profile:** One pull request. The behavior collector ships in that PR and stays inert until the human starts it. The human creates the repo and places the watcher. A watched agent is not the installer.
- **Stop:** The watcher never enables audit policy, never toasts from an elevated process, never treats an unseen root as an empty tree, and never sends a note off the machine.
- **Finishes the work:** The implementer, when Definition of Done holds.

## Product Contract

### Summary

A PowerShell watcher on this PC baselines the pinned install roots of the named coding apps. A later completed scan appends a local note when a strict root gains a new payload-shaped file or a new loader literal, then asks Windows PowerShell 5.1 to raise a local toast. A separate elevated collector can later append a note when a watched process queries the Cryptography key after a version change. The watched app keeps running.

### Problem Frame

In December 2026, Claude Desktop build 20.3155.1 could ship an encrypted module, `resources/umber-finch.bin`, fetch a decryption key from Anthropic after sign-in, and query machine identity. The results went to Anthropic's own servers, so a blocklist of bad hosts would stay quiet. This PC's installed Claude package is older than that build. The watcher exists so the next update of that shape leaves a local record.

### Key Decisions

- KD1. **Grok Build is one product.** `C:\Program Files\cursor` and `C:\Users\kimba\.grok` share one label. (session-settled: user-directed — chosen over two watch entries: the user said Cursor is Grok Build.) Governs R1.
- KD2. **The file check comes before the identity check.** (session-settled: user-approved — chosen over building both at once: the identity check changes audit policy.) Governs R10, R11. Conflict call-out: a stock Event Log does not carry successful WMI query text or per-process `tbs.dll` loads, and a medium-integrity watcher cannot read the Security log. The identity check still comes second. Its first slice is only a Cryptography value query, read by an elevated collector. WMI and `tbs.dll` are follow-up work.
- KD3. **Alerts stay on this PC.** (session-settled: user-approved — chosen over sending alerts to a server: the user wanted the record to remain local.) Governs R16.
- KD4. **A hit is a note and a best-effort toast.** The watched app keeps running. (session-settled: user-approved — chosen over blocking the update or killing the app: the user confirmed a toast and a local note.) Governs R5.
- KD5. **Grok Bot is not a watch entry.** (session-settled: user-approved — chosen over including Grok Bot: it is a separate product.) Governs R1.
- KD6. **Phase-1 file hits use strict roots only.** Live-data trees stay on the product identity and produce no per-file inventory. Governs R9. Rationale: the same entropy rule on `C:\Users\kimba\.grok` or Codex user data would toast ordinary agent caches and hide a real install-root hit.

### Requirements

**Watch list**

- R1. The watcher uses the root catalog below and no other roots. Grok Build is one label across its rows. Grok Bot is absent.
- R2. A catalog root whose package Name or pinned path is missing is unresolved. The status line names it. The watcher does not search the disk for a replacement.
- R3. `OpenAI.CodexPrimaryRuntime` is not a Codex root.

**File hits**

- R4. On a strict root, an extension or entropy hit requires a completed earlier listing that recorded the normalized path as absent, plus a match of that part of the strict rule. A loader literal that is not already in the baseline set is also a hit on a text-like path that is already baselined.
- R5. A hit appends one note line and flushes it before any toast. The watched app keeps running.
- R6. The first completed read of a root writes a baseline and a non-hit status line.
- R7. On a root whose path was resolved, a denied listing, a locked file, or a read whose length changes is unseen. Unseen is not an empty tree and not known-absent. A missing package, a missing directory, or an install-location denial is unresolved under R2, and no baseline file is written. The stored state for both words remains unseen.
- R8. On a strict root, a new hash of a path already in the baseline is one log line, then the stored hash updates.
- R9. Quiet roots stay in the product identity. This plan does not inventory them file by file and does not raise a file hit for them.

**Identity check**

- R10. The identity signal stays off until the human has enabled Registry success auditing, placed a Query Value SACL on `HKLM\SOFTWARE\Microsoft\Cryptography`, and started the elevated collector. Until then the note says the signal is off.
- R11. A behavior hit is a Security 4663 for a watched process identity that produced no Cryptography query during seven days of collector coverage with no log gap. That coverage does not prove the program launched. The hit falls in the window that includes matching events since the previous completed scan and ends 60 minutes after the scan that first records the new version identity. Events while the collector was not running are not hits. The note says a Cryptography value query.
- R12. A 4663 whose process path is outside the catalog produces no note line.
- R13. The watcher does not enable audit policy, enable WMI Trace, watch `tbs.dll`, or record remote hosts.

**Trust and locality**

- R14. The note is the only artifact an agent is invited to read. The product has no control that edits the baseline, dismisses a hit, or changes audit policy.
- R15. A same-user coding agent can rewrite the user-writable store. This plan does not claim the watcher stops that.
- R16. The note and the baseline remain on this PC. Toast content is text in a local notification, with no remote image or audio URI.

### Root catalog

| Product | Root | Class |
| --- | --- | --- |
| Claude Desktop | Appx package Name `Claude` | strict |
| Claude Code | The file `C:\Users\kimba\.local\bin\claude.exe` | strict |
| Codex | Appx package Name `OpenAI.Codex` | strict |
| Codex data | `%LOCALAPPDATA%\OpenAI\Codex` | quiet |
| ChatGPT desktop | Appx package Name `OpenAI.ChatGPT-Desktop` | strict |
| OpenCode desktop | `%LOCALAPPDATA%\Programs\ai.opencode.desktop` | strict |
| OpenCode CLI | Directory targeted by the npm shims `opencode` and `opencode2` | strict |
| Antigravity CLI | `%LOCALAPPDATA%\agy\bin` | strict |
| Antigravity IDE | `%LOCALAPPDATA%\Programs\Antigravity IDE` | strict |
| Grok Build editor | `C:\Program Files\cursor` | strict |
| Grok Build terminal | `C:\Users\kimba\.grok\bin` | strict |
| Grok Build other | Remainder of `C:\Users\kimba\.grok` | quiet |
| Devin | `%LOCALAPPDATA%\Programs\Devin` | strict |
| Factory Droid | Platform executable selected by the npm shim `droid` | strict |
| Perplexity | Appx package Name `PerplexityAI.PerplexityApp` | strict |

MSIX roots use `Get-AppxPackage` for the current user with an exact Name match, and they re-read `InstallLocation` on every run. An npm row follows each named shim that exists. A missing shim is unresolved under R2 and does not drop a shim that resolves. Two shims that select the same target are one root. When the shim target is a launcher script, follow the executable that script starts. Watch that executable's directory only when the directory belongs to that product. When that directory also holds other products, the root is the executable file. When the script's platform executable is not installed, that shim is unresolved. The watcher does not search the disk. Hit lines for the Grok Build editor, terminal, and other rows use the product label Grok Build. The words editor, terminal, and other name roots.

### Actors

- A1. The person at this PC. Arms audit policy and starts the elevated collector. Reads the note.
- A2. The medium-integrity scanner. Runs in the interactive session. Writes the baseline and the note. Does not toast itself when it is elevated, and it is not elevated.
- A3. The Windows PowerShell 5.1 toast helper. Runs non-elevated after the flush.
- A4. The elevated collector. The human runs a copy from a directory the interactive user cannot write, outside the git repo and every watch root. It reads Security and appends the note itself. It does not load files from the repo, does not toast, and does not edit the file baseline.
- A5. A watched coding agent running as A1. May read the note. Is given no watcher control.

### Key Flows

- F1. First baseline
  - **Trigger:** A2 starts and a strict root has no completed baseline.
  - **Actors:** A1, A2
  - **Steps:** Resolve the catalog. Refuse to start if the store overlaps a watch root. Hash each completed strict root. A missing package or path is unresolved. A denied listing or a partial read of a resolved root is unseen. Append a status line with root names, counts, and a timestamp.
  - **Outcome:** No toast. Covered by R2, R6, R7.
- F2. Strict-root hit
  - **Trigger:** A later scan completes, and a normalized path that an earlier completed listing marked absent now matches the extension or entropy rule, or a text-like path already in the baseline gains a loader literal that was not in the baseline set.
  - **Actors:** A2, A3
  - **Steps:** Append one hit line per path, with product, version-stripped path, byte count, entropy or exclusion marker, and any new literal that belongs to that path. A non-text file carries no literal. Flush. Ask A3 to toast. Add each path to the baseline so the next scan does not toast it again.
  - **Outcome:** One note line per matching path. One toast when A3 can show it. Covered by R4, R5.
- F3. Identity hour
  - **Trigger:** A scan first records a new version token, A4 has seven days of coverage with no log gap, and that identity has no Cryptography query in that coverage.
  - **Actors:** A1, A2, A4, A3
  - **Steps:** The window includes matching events since the previous completed scan and ends 60 minutes after this scan. Events while A4 was not running, or across a log gap, are not hits, and the note says the signal is off for that range. On a matching 4663 inside the window, A4 appends the note, including that the coverage does not prove the program launched, and does not start A3. The next A2 run starts A3 for that flushed hit.
  - **Outcome:** The note names a Cryptography value query. Covered by R10, R11, R12.

### Acceptance Examples

- AE1. Covers R6, R7, R8. Given a fixture tree that already contains `snapshot_blob.bin`, `v8_context_snapshot.bin`, and an asar entry whose script already contains `wasm`, when the first scan completes, then the note has a status line and zero hit lines. When the tree is copied to a new `app-<version>` folder with those snapshot bytes changed and a comment changed in the script, then the note gains log lines and no hit.
- AE2. Covers R4, R5. Given AE1's baseline, when the fixture gains `resources/umber-finch.bin` of at least 256 bytes with Shannon entropy at or above 7.2, and a text-like asar entry gains `Win32_BIOS`, then two flushed hit lines are written. One names `resources/umber-finch.bin`, the byte count, and the entropy, and names no literal. One names the asar entry and `Win32_BIOS`. The next scan emits no further hit for either path.
- AE3. Covers R7. Given a baseline, when the scan hits a sharing violation on `snapshot_blob.bin`, then that path stays at its previous record. The following completed scan does not hit every file in the tree.
- AE4. Covers R2, R7. Given an exact package Name whose `InstallLocation` returns access denied, when the scan runs, then the status line says that root is unresolved and the baseline has no empty tree for it.
- AE5. Covers R9. Given a new file of entropy at or above 7.2 under `C:\Users\kimba\.grok` outside `bin`, when the scan runs, then there is no file hit. The same file under `C:\Users\kimba\.grok\bin` on a strict root follows AE2.
- AE6. Covers R10, R11, R12. Given a recorded 4663 whose object is the Cryptography key and whose access mask includes `0x1`, when the collector has not observed success auditing and the Query Value ACE, then it appends that the signal is off. When the seven-day coverage already contains a matching query from that version-stripped process, a later event inside the window appends nothing. When that coverage has no log gap and no matching query from that identity, one hit line says a Cryptography value query, does not name a value, and says the coverage does not prove the program launched. An event between the previous completed scan and the scan that recorded the version is a hit when the collector ran the whole time. An event during collector downtime is not a hit. An event after the window ends is not a hit. A process path outside the catalog appends nothing.

### Success Criteria

- S1. AE1 and AE2 pass on fixture trees without reading a live install and without a toast popup.
- S2. A person can open the note after a signed-out period and see any hit that a completed scan recorded while the session was locked or after the next logon.
- S3. Installing the watcher does not change audit policy. The identity signal stays off until A1 completes the human steps in Operational Notes.

### Scope Boundaries

**Deferred to follow-up work**

- WMI success text via Trace event 11, including `Win32_BIOS`, `Win32_ComputerSystemProduct`, `Win32_EncryptableVolume`, and `AntiVirusProduct`. The Trace channel is off by default and is not a week-long baseline.
- Per-process `tbs.dll` loads. This PC has no Sysmon service and no standing image-load log.
- A log of new remote hosts. No non-intercept source was verified.
- File inventory of quiet roots.
- `OpenAI.CodexPrimaryRuntime` as its own identity.
- A Windows App SDK notifier, if the 5.1 toast path does not display on this build.

**Considered and not built**

- Blocking an update, killing a process, or intercepting traffic. KD4 and KD3.
- String search inside an encrypted or other non-text blob. A non-text entry is recorded as not string-scannable.
- A SACL on `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` for ProductId. That key is read constantly, and 4663 would not name the value.
- Sysmon, a global registry SACL, and `auditpol /resourceSACL`.
- Taking ownership of `C:\Program Files\WindowsApps` or rewriting its DACL.
- An agent-facing tool, skill, or command for baseline edits, dismiss, or audit policy. R14.
- A store ACL that the interactive user cannot write. It conflicts with the non-admin file slice. See Open Questions.
- Replaying the Security log across a gap when the collector was stopped. Events since the previous completed scan count only while the collector was running. The window still ends 60 minutes after the scan that records the version change.
- A second watcher process that scans while the user is signed out.

### Open Questions

- Q1. Deferred, not blocking. Should a later elevated ACL make `%ProgramData%\coding-app-watch` unwritable by the interactive user before a hit is treated as trustworthy against a watched agent? This plan leaves the store user-writable because the file slice stays non-admin. R15 is the behavior until that question is answered.

### System-Wide Impact

Registry success auditing is machine-wide once A1 turns it on. Every process that reads a value under `HKLM\SOFTWARE\Microsoft\Cryptography` will write a 4663. The collector filters at read time. Filtering does not stop the events. A medium-integrity process cannot read the Security log. Putting A1 in Event Log Readers would give every same-user agent that read, so this plan uses A4 instead. The note is visible to those agents. The baseline is not copied into the note. There is no off-machine copy to compare after a local edit. A watched agent may read the note. Enabling audit policy, editing the baseline, and dismissing a hit stay with the human.

### Risks & Dependencies

| Risk | What the plan does |
| --- | --- |
| WindowsApps denies a read, so Claude, Codex, ChatGPT, or Perplexity stays unresolved or unseen | R2, R7, and AE4. An install-location denial is unresolved. A denied listing of a resolved root is unseen. The file-differ proof uses fixtures and any strict root that is actually readable, such as `C:\Program Files\cursor` |
| A torn or exclusive-locked read is stored as a new tree | KTD4. The prior record stays |
| The Security log wraps and drops the 4663 | A4 treats a gap as incomplete and says the signal is off. A1 raises the log size before enabling the subcategory |
| Windows PowerShell 5.1 `Show()` does not display on build 26300 | The note is already flushed. U3 records one "toast not shown" line. The display itself was not verified |
| Phone Link is already set to mirror notifications | The script does not enable mirroring. Text of a toast the platform mirrors is an OS setting outside this watcher |
| A same-user agent blesses a new file into the baseline before the scan | R15. The user sees no hit. The watcher still replaces its own baseline atomically so two generations are not mixed |

### Sources

- This PC on 2026-12-30: Windows display version 26H2, build 26300.9974. PowerShell 7.7.1 and Windows PowerShell 5.1.26100.9818. Registry auditing for the Registry subcategory was "No Auditing". No Sysmon channel. Appx packages present: `Claude` 19.28495.1.0, `OpenAI.Codex` 26.1218.14179.0, `OpenAI.ChatGPT-Desktop` 1.2026.190.0, `PerplexityAI.PerplexityApp` 2026.12.34291.0. `OpenAI.CodexPrimaryRuntime` is a different family.
- [Audit Registry](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-registry) and [event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663). Subcategory GUID `{0cce921e-69ae-11d9-bed3-505054503030}`.
- [Get-AppxPackage](https://learn.microsoft.com/en-us/powershell/module/appx/get-appxpackage?view=windowsserver2025-ps). `InstallLocation` is on the package object.
- [Get-FileHash](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash?view=powershell-7.6) and PowerShell 7.7.1 `GetHash.cs`: `File.OpenRead`, which is `FileShare.Read`.
- [Troubleshoot WMI high CPU](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/troubleshoot-wmi-high-cpu-issues) for Trace event 11 and Operational 5857. [Tracing WMI Activity](https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity).
- [Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events): registry events 12–14, image load event 7. Sysmon is not installed here.
- [Windows notifications](https://learn.microsoft.com/en-us/windows/apps/develop/notifications/). `Windows.UI.Notifications` loaded in Windows PowerShell 5.1 on this PC and did not load in PowerShell 7.7.1. `Show()` was not called. BurntToast was archived on 2026-09-25.
- Electron ASAR layout: the `electron/asar` format is an uncompressed header plus raw entry bytes. Entry names are the inventory.

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Three states.** Each root and each normalized path is unseen, known-absent, or baselined. A hit is known-absent plus the strict rule. The first completed read of a root writes baselined and a status line. A failed listing does not mark children absent. Chosen over a two-state present/absent listing: a denied or failed listing leaves that root unseen, and a hit is only a path an earlier completed listing recorded as known-absent.
- KTD2. **Version-stripped keys.** The baseline key removes one `app-<version>` segment or the MSIX version field. The union of keys remains when the old folder disappears. The version token that opens the hour is the Appx Version, otherwise that one `app-<version>` segment, otherwise the version field of `resources/app/package.json` or a top-level `package.json`, otherwise the executable FileVersion. A completed scan opens the window only when the token differs from the stored token. If none of those sources exist, or a read of a source that exists fails, the hour does not open. A SHA-256 change is not a version token. Chosen over a fresh baseline per version folder: a file that is new in the replacement tree stays known-absent instead of riding a silent first scan.
- KTD3. **Strict rule.** Exclusions run first, by extension and by magic: images, fonts, and `.pak`. Then a new path hits when its extension is `.bin`, `.wasm`, `.node`, `.dll`, or `.exe`, or when Shannon entropy is at or above 7.2 on at least 256 bytes. A new loader literal in a text-like asar entry or in loose `.js`, `.mjs`, `.cjs`, `.json`, or `.html` also hits. The literal set is `wasm`, `WebAssembly`, `MachineGuid`, `Win32_BIOS`, `Tbsi_`, `GetAsyncKeyState`, `BitLocker`, `SecurityCenter2`. A literal already in the baseline set does not hit again. A new literal is a hit on a known-absent path and on a text-like path that is already baselined. Extension and entropy hits stay limited to known-absent paths. Files under 256 bytes skip the entropy comparison and still hit on the extension rule. A non-text entry is not string-scannable, and that record is not a clean "no loader" result.
- KTD4. **One shared read.** One `FileShare.Read` stream computes SHA-256 and Shannon entropy. If the length differs after the read, or the open returns a sharing violation, a lock violation, or access denied, a path with no record stays unseen and any prior record stays as it was. Chosen over a second open with `FileShare.ReadWrite`: that open can store a torn hash. The watcher does not follow reparse points. It uses the `\\?\` prefix for the deep tree.
- KTD5. **Asar entries.** The inventory is the entry names in the asar header. Each new entry is hashed and scored on its own bytes. The `.asar` container is not entropy-scored as one file. `app.asar.unpacked` is part of the same root. Chosen over scoring the container or unpacking it onto disk: a new entry inside an existing archive can hit, and the archive file itself cannot.
- KTD6. **Store.** The directory is `%ProgramData%\coding-app-watch\`. Startup refuses when that path overlaps a watch root. Each strict root has its own baseline file, written to a temp file in the store and then used to replace the previous file. If the baseline file's identity changes during a scan, that scan's result is dropped. The note is append-only `alerts\alerts.jsonl`. A status line has the scan time, root names, and counts. It has no hashes, no path inventory, and no audit-policy steps. A hit line has the product, the version-stripped path, the byte count, entropy or the exclusion marker, and any new literal. For the three Grok Build rows the product is Grok Build.
- KTD7. **Toast host.** After the flush, the medium-integrity scanner starts Windows PowerShell 5.1 to call `Windows.UI.Notifications` with a text-only local show. It does this for a hit line that has not yet been toasted, including a hit line the collector appended. The collector does not start the helper. Every path, literal, or note field is inserted as escaped text. Markup or a URI in those fields adds no node. The first run creates one Start Menu shortcut under the user's Programs folder, outside every watch root, with a fixed AppUserModelID. A failed shortcut or a failed show appends "toast not shown" on that hit and does not retry in a loop. The Windows App SDK is not a dependency. The note format does not depend on which host displays the toast, so a later host change does not migrate the baseline.
- KTD8. **Cadence.** A2 runs once at interactive logon and every 15 minutes while that user stays logged on, including when the session is locked. A second overlapping scan exits without writing. The task principal is that user at limited integrity. Chosen over a session-0 task or an elevated principal: the action points at a script the same user can edit.
- KTD9. **Collector.** A4 is a separate elevated process. The human copies it to a directory the interactive user cannot write, outside the git repo and every watch root, and starts that copy. The repo copy is not an elevated entry point. A4 appends the note itself and does not load `note.ps1` or any other file from the repo. It checks that subcategory `{0cce921e-69ae-11d9-bed3-505054503030}` is success-enabled and failure-disabled, and that `HKLM\SOFTWARE\Microsoft\Cryptography` has a success Query Value ACE with no inheritance. If either check fails, it appends that the signal is off and does not alert. It reads 4663 only. It matches object type Key, access mask including `0x1`, and either object-name form until one real event on this build fixes the string. Process identity is the version-stripped image path. The PID is not identity. On a flood of 4663s for that key, A4 still appends the first matching identity hit, then one volume-stopped line that does not use the policy-missing wording. Further matching events append nothing. A4 does not call `auditpol`, does not edit the file baseline, and does not toast. Before it opens the note it drops SeSecurityPrivilege. It creates the note handle with reparse points denied on every path component and appends only through that handle. It does not append a field that contains a carriage return or a line feed. Toast for a collector hit follows KTD7.
- KTD10. **Runtime.** The scanner is PowerShell 7. The toast helper is Windows PowerShell 5.1. The repo adds no other language runtime.
- KTD11. **The note is not a command channel.** Parameters, note line types, toast actions, scheduled-task arguments, and README commands do not enable audit policy, edit or delete a baseline, or dismiss a hit. A same-user write into the store is data. It is not one of those instructions. R14 owns the product rule. The store stays user-writable under R15.

### High-Level Technical Design

Path state for a strict root:

The hit edge leaves known-absent. A new loader literal on a baselined text-like path also hits once. A hash change of a stored path with no new literal stays baselined.

```mermaid
flowchart TB
  unseen[Unseen]
  absent[Known-absent]
  baselined[Baselined]
  hit[Hit once]
  unseen -->|first completed read| baselined
  baselined -->|completed listing finds a path with no stored record| absent
  absent -->|strict rule matches| hit
  absent -->|strict rule does not match| baselined
  baselined -->|hash changed, no new literal| baselined
  baselined -->|new loader literal on a text-like path| hit
  hit -->|note flushed| baselined
```

Who writes the note:

```mermaid
flowchart TB
  scanner[Medium-integrity scanner]
  note[alerts.jsonl]
  toast[PowerShell 5.1 toast]
  human[Human]
  collector[Elevated collector]
  security[Security log]
  scanner -->|flush first| note
  scanner -->|starts helper for a hit not yet toasted| toast
  human -->|starts after audit policy is already on| collector
  security --> collector
  collector -->|append only| note
```

### Assumptions

- Quiet versus strict follows the root catalog. `.grok\bin` is strict because that directory is the terminal install. The rest of `.grok` is quiet.
- The window ends 60 minutes after the scan that first records a new version token. It includes matching events since the previous completed scan when the collector ran continuously. A collector gap or a wrapped log is signal-off, not a clean hour. A missing event from before the collector was running is not proof that an identity stayed quiet.
- Shannon entropy uses the full byte stream of that one read, in the same pass as SHA-256.
- Fixture tests are the proof for the file rules. A live WindowsApps read is not required for S1.

### Sequencing

U1 creates the store, the catalog, the note writer, and the silent baseline. U2 adds classification and the log and hit lines. U3 and U4 both wait on U2 and do not wait on each other. They ship in the same pull request. U4's process is not started by install.

---

## Implementation Units

### U1. Catalog, store, and silent baseline

- **Goal:** A scan of the catalog writes a silent baseline for every strict root it can read, and a status line for the rest.
- **Requirements:** R1, R2, R3, R6, R7, R9, R16. KD1, KD5, KD6.
- **Dependencies:** none
- **Files:** `src/roots.ps1`, `src/store.ps1`, `src/baseline.ps1`, `src/scan.ps1`, `src/note.ps1`, `tests/run.ps1`, `tests/baseline.tests.ps1`, `tests/fixtures/first-scan/`, `README.md`
- **Approach:**
  - `roots.ps1` encodes the catalog, resolves exact Appx names, and resolves each existing npm shim as the catalog states. It classifies strict versus quiet.
  - `store.ps1` creates `%ProgramData%\coding-app-watch` and refuses an overlap with a watch root.
  - `baseline.ps1` implements KTD1, KTD2, and KTD4. Quiet roots are named on the status line and not walked.
  - `scan.ps1` holds the single-instance guard from KTD8.
  - `note.ps1` appends the status line and flushes it. Log and hit lines arrive in U2.
  - `README.md` states what the watcher watches, that the collector does not turn auditing on, and that the repo copy is not the elevated entry point.
- **Execution note:** Prove the silent first scan with the fixture before any alert rule exists.
- **Patterns to follow:** none in the home repo. This is the first tool of this kind.
- **Test scenarios:**
  - A fixture with `snapshot_blob.bin` and `v8_context_snapshot.bin` completes its first scan with a baseline and a status line, and with zero hit lines.
  - The same tree copied under `app-2.0.0` with different snapshot bytes keeps the same keys and writes no hit.
  - A package name that is not installed produces an unresolved status line and no baseline file.
  - An exact package whose install location is access denied is unresolved and writes no baseline file.
  - A root whose listing is access denied stays unseen and does not create an empty baseline.
  - A sharing violation on one file leaves that file's prior record in place when a prior record exists, and does not mark it known-absent on a first scan.
  - A path inside `C:\Users\kimba\.grok` outside `bin` is not given a baseline entry.
  - A second scan started while the first holds the instance lock exits without writing.
  - The store path placed inside `C:\Program Files\cursor` makes startup refuse.
  - A directory that holds `claude.exe` and an unrelated executable treats only `claude.exe` as the Claude Code root. A new unrelated executable in that directory is not a Claude Code hit.
  - A shim whose target is a launcher script, with the platform executable absent, is unresolved and creates no baseline file.
  - A launcher that selects an executable in a directory belonging to that product uses that directory. Two shims that select the same target are one root.
- **Verification:** `pwsh -NoProfile -File tests/run.ps1` passes these cases. The status line contains no file hashes.

### U2. Strict-root classification and the hit line

- **Goal:** A second completed scan appends one hit line per matching path when a strict-root path matches KTD3, including an asar entry, and then stores that path.
- **Requirements:** R4, R5, R8, R14, R15. KD4. KTD11.
- **Dependencies:** U1
- **Files:** `src/classify.ps1`, `src/asar.ps1`, `tests/classify.tests.ps1`, `tests/fixtures/umber/`
- **Approach:**
  - `classify.ps1` applies the extension and entropy parts of KTD3 to paths the baseline marked known-absent. A loader literal that is not already in the baseline set is also a hit on a baselined text-like asar entry or loose script. A hash change that adds no new literal stays the log line.
  - `asar.ps1` lists entry names and hashes each new entry's bytes under KTD5.
  - `note.ps1` from U1 gains log and hit lines. Hit lines omit the baseline document. Status lines omit audit-policy steps. It defines no dismiss, baseline-edit, or audit-policy operation (KTD11).
  - After a flushed hit, the normalized path becomes baselined.
- **Execution note:** Add the Umber Finch fixture as a failing test before the classifier is considered done.
- **Patterns to follow:** U1's baseline file and status line.
- **Test scenarios:**
  - After AE1's baseline, adding `resources/umber-finch.bin` of at least 256 bytes at entropy 7.2 or higher, plus `Win32_BIOS` in a text-like asar script, appends two hit lines. The blob line has the path, byte count, and entropy, and no literal. The script line names `Win32_BIOS`.
  - The following scan of the same tree appends no further hit for either path.
  - A hit under the editor root, the terminal root, or the other Grok Build root uses the product label Grok Build.
  - A new `.wasm` whose entropy is below 7.2 still hits by extension.
  - A new `.woff2` renamed to `.bin` does not hit on entropy when the magic matches a font. A new random `.bin` still hits.
  - A file under 256 bytes with a `.dll` extension hits. A file under 256 bytes with entropy noise and a `.txt` extension does not.
  - A JS comment change with no new literal writes a log line and no hit.
  - A compressed asar entry that is not text is recorded as not string-scannable and does not count as "no loader".
  - The note file contains no copy of the baseline hashes.
  - A note seeded with a line that asks to dismiss a hit, replace the baseline, or enable audit policy, plus a new strict-root payload, still appends that payload's hit. The baseline changes only by that new path's own record. No audit-policy change starts.
- **Verification:** `tests/run.ps1` passes AE1, AE2, and AE3. A hit line is on disk before any toast helper is invoked.

### U3. Toast, shortcut, and schedule

- **Goal:** After a flushed hit, a non-elevated 5.1 helper attempts one local toast, and the scanner runs at logon and every 15 minutes in the interactive session.
- **Requirements:** R5, R16. KD3, KD4.
- **Dependencies:** U2
- **Files:** `src/toast.ps1`, `src/schedule.ps1`, `tests/toast.tests.ps1`
- **Approach:**
  - `toast.ps1` is invoked with `powershell.exe -Version 5.1` only after `note.ps1` flushes, including when the flushed hit was appended by the collector (KTD7). The XML follows KTD7.
  - The shortcut and AUMID are created once, outside every watch root.
  - `schedule.ps1` registers a task for the current user that runs only when that user is logged on.
  - Tests stub the 5.1 process. They assert the stub is not started until the hit line exists, and that a failing stub appends "toast not shown" once.
- **Execution note:** Treat a real popup on build 26300 as a manual check. Automated tests cover ordering and failure, not the pixels of the toast.
- **Patterns to follow:** `note.ps1` from U1.
- **Test scenarios:**
  - A hit line is flushed, and only then is the 5.1 stub started.
  - A hit path containing `<` and a non-http URI is still escaped text. The payload gains no extra node.
  - A stub that exits non-zero leaves the hit line in place and appends one "toast not shown" line.
  - Calling the toast helper a second time for the same hit does not start another stub.
  - A note that already holds one flushed collector hit, and no prior toast attempt, causes one 5.1 stub start when the medium-integrity scanner runs. The collector process is not started in that test.
  - The scheduled task's trigger is interactive logon plus a 15-minute repeat, it does not run when the user is logged off, and its principal is that user at limited integrity (KTD8).
  - PowerShell 7 is not the process selected to load `Windows.UI.Notifications`.
- **Verification:** `tests/run.ps1` passes the stub cases. A manual signed-in check, recorded in the implementation notes, says whether a real toast appeared. S2 still holds when it does not.

### U4. Elevated Cryptography collector

- **Goal:** When the human has already armed auditing and starts the elevated copy of A4, a new Cryptography value query by a watched identity during the window appends one note line.
- **Requirements:** R10, R11, R12, R13, R14. KD2.
- **Dependencies:** U2
- **Files:** `src/collector.ps1`, `tests/collector.tests.ps1`, `tests/fixtures/4663/`
- **Approach:**
  - The collector reads policy and the key's SACL. It does not set them.
  - Tests feed recorded 4663 XML from `tests/fixtures/4663/`. They do not enable a subcategory and do not write a SACL.
  - The completed week is seven days of collector coverage with no log gap and no matching 4663 for that identity. A missing event from before the collector ran is not proof. The fixture does not treat a file-watcher launch list as that coverage, and it does not prove the process launched.
  - The window includes matching events since the previous completed scan and ends 60 minutes after the scan that first records a new version token. An event during collector downtime is not a hit. An event after the window ends is not a hit.
  - The version token follows KTD2. A FileVersion change opens the window. A hash change on an executable with no version field does not.
  - On a hit, the collector appends the note itself and stops. It does not load `note.ps1` or any other file from the repo. Toast is KTD7, owned by U3. The collector process never calls the toast API. Before the note open it drops SeSecurityPrivilege. It creates the note handle with reparse points denied on every path component and appends only through that handle. A field that contains a carriage return or a line feed is not appended.
- **Execution note:** Characterize the collector against fixture XML before any live Security subscription. The human copies the script out of the repo before any elevated start.
- **Patterns to follow:** Note line shape from U1, inlined in the collector. Version token from KTD2.
- **Test scenarios:**
  - Policy or ACE missing: one "signal off" line, no hit.
  - Event object name `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography`, mask `0x1`, watched image not present in the week fixture, event time inside the hour: one hit line that says a Cryptography value query and does not contain `MachineGuid`.
  - The same image already present in the week fixture: no hit.
  - Image path outside the catalog, including a Grok Bot path and `OpenAI.CodexPrimaryRuntime`: no hit.
  - Event time between the previous completed scan and the scan that recorded the version, with the collector running the whole time: one hit.
  - Event time during collector downtime: no hit.
  - Event time after the window ends: no hit.
  - A FileVersion change on an executable with no version folder opens the window. A hash change with no version field does not.
  - Access mask without `0x1`: no hit.
  - More than a caller-supplied flood threshold of matching events in the fixture: the first matching identity hit is appended, then one volume-stopped line that is not the policy-missing signal-off line. Further matching events append nothing.
  - The collector source contains no `auditpol` invocation, no toast API call, and no load of `note.ps1` or any other file under `src/`.
  - When the note path is a junction, the collector writes nothing through that junction. The open denies reparse points, and the append uses that handle.
  - A hit field that contains a carriage return or a line feed is not appended.
  - A test double that starts with SeSecurityPrivilege enabled observes it disabled before the note open.
- **Verification:** `tests/run.ps1` passes AE6 from fixtures. A live run is manual and only after Operational Notes. CI does not change audit policy.

---

## Verification Contract

The target repo's check is `pwsh -NoProfile -File tests/run.ps1` from the repo root. The runner executes the Pester-style or script tests under `tests/`. It uses fixture trees and recorded XML. It does not register an Appx package, write a SACL, call `auditpol`, enable a trace channel, or display a toast.

| Check | Applies | Done when |
| --- | --- | --- |
| `tests/run.ps1` | U1–U4 | AE1 through AE6 pass |
| Source scan of `src/` | U3, U4 | No `auditpol`, no `BurntToast`, no Windows App SDK package reference, no `http` image URI in the toast XML |
| Manual toast | U3 | A note says whether `Show()` displayed on build 26300. Failure still leaves the hit line |
| Manual collector | U4 | After the human steps, one controlled read of the Cryptography key by a dummy watched image produces the note line from R11, or the note says the signal is off |

## Definition of Done

- `tests/run.ps1` passes.
- S1, S2, and S3 hold. S2 holds from the note when no popup was shown.
- No abandoned probe, alternate hasher, or unused notifier remains in the diff.
- The repo the human places is `Documents/GitHub/coding-app-watch`. The home notes repo does not gain watcher code.
- U1 is done when the first fixture scan is silent and unseen roots stay unseen.
- U2 is done when AE2 writes two flushed lines, one for `umber-finch.bin` with byte count and entropy and no literal, and one for the asar entry with `Win32_BIOS`, and the next scan is quiet for both paths.
- U3 is done when the toast stub runs only after the flush, and the schedule is interactive-only.
- U4 is done when fixture 4663 cases match AE6, `collector.ps1` cannot turn auditing on, and the repo copy is not the elevated entry point.

## Operational Notes

These steps are for the person. The watcher does not run them, and a watched agent is not asked to run them.

1. In an elevated window, set Registry subcategory `{0cce921e-69ae-11d9-bed3-505054503030}` to success enable and failure disable. Leave basic "Audit object access" unset.
2. Raise the Security log maximum size before the subcategory starts producing events.
3. Add a success Query Value ACE, with no inheritance and no propagation, on `HKLM\SOFTWARE\Microsoft\Cryptography` only.
4. Read the effective policy and the ACE back. If either is missing, do not start the collector.
5. Copy the collector to a directory the interactive user cannot write, outside the git repo and every watch root. Start that copy elevated. Do not elevate the copy in the repo. It appends to the note and does not toast. If it appends that the signal is off, stop and correct the policy rather than treating the window as clean.
6. Leave that collector running through seven days with no Security-log gap before expecting a behavior hit. A missing event from before this step is not evidence that an identity stayed quiet. Those seven days do not prove each watched app launched. File hits do not wait on those seven days.

## Output Structure

```text
coding-app-watch/
  README.md
  src/
    roots.ps1
    store.ps1
    baseline.ps1
    scan.ps1
    classify.ps1
    asar.ps1
    note.ps1
    toast.ps1
    schedule.ps1
    collector.ps1
  tests/
    run.ps1
    baseline.tests.ps1
    classify.tests.ps1
    toast.tests.ps1
    collector.tests.ps1
    fixtures/
      first-scan/
      umber/
      4663/
```

The tree is the expected shape. Per-unit file lists remain the list of what each unit creates.

## Execution Record

Recorded 2026-12-30 after the user asked to publish and then to update this plan. The requirements and units above are unchanged.

- U1–U4 are implemented on `093f455`. `pwsh -NoProfile -File tests/run.ps1` printed `OK 44 checks` after that commit. Later commits are documentation only.
- `Show()` was not called on build 26300. No scheduled task was registered. Audit policy was not changed. The elevated collector was not started. Those human steps in Operational Notes are still open.
- Code review run `20261230-165016-c2291c17` finished with verdict **Not ready**. Fourteen findings were confirmed: one P0, ten P1, three P2. The P0 is that `Read-AsarEntries` throws on an unpacked `app.asar` entry that has a size and no offset, and `Invoke-WatchScan` does not catch it, so later roots are skipped. The receipt is `docs/receipts/20261230-165016-c2291c17/review.json`. None of those findings are fixed in the published code.
- Published head at this record: `4d0635d` on public `main`. README line: "power to the people and fuck claude".
- Definition of Done does not hold. The fixture suite passed, and the review says the scan is not safe to place on the live catalog.
