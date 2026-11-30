# Changelog

All notable changes to **SoberLoop** are documented in this file.

## [0.1.2] - 2026-12-01

### Added
- **Non-Repeating `advisory` Stop Gate Mode for Antigravity**:
  - Added explicit `advisory` mode to `stopGateMode` (`auto` | `advisory` | `anti-cheat-only` | `strict`) and CLI `soberloop gate mode [mode]`.
  - Under `auto`, Antigravity now resolves to `advisory` — guaranteeing `Stop` never emits `decision: "continue"` after a reply has already rendered, while continuing to surface instant `PostToolUse` fake-green alerts and one-time 0-token `user_markdown` Stop warnings. Claude Code, Codex CLI, Gemini CLI, and Cursor keep `strict` by default.
- **Shared-Monorepo External Commit Attribution & Hash-Bound Sibling Session Isolation**:
  - Tracked per-session Git history mutation targets (`gitHistoryTouchedRepos`) and tool-edited file overlaps so concurrent commits by other agents in a shared monorepo never blame unrelated conversations (including read-only chats, nested `-C` / `Set-Location` repos, `ssh`, and clean `git pull` syncs), while blocking obfuscated/flag/redirection bypasses (`--work-tree`, unknown global flags, `git config`/`--ext-diff`, `fetch --update-head-ok`, space-free and outer-group `.git` redirections, `g\i\t` / ``g`i`t`` escapes, and `ssh -o ProxyCommand/KnownHostsCommand`).
  - Isolated concurrent sibling conversations' uncommitted edits via SHA-256 content-hash verification (`fileHashRing` with true LRU eviction, staged-index exclusion, and automatic stale-hash pruning on revert/commit/clean Stop).

### Fixed
- **Duplicate-Reply Prompt & Anti-Cheat Dedupe**:
  - Removed instructions telling models to repeat prior replies from opt-in blocking Stop prompts.
  - Decoupled anti-cheat nudge fingerprints (`ac-warn:<digest>` / `ac:<digest>`) from unrelated code-file edits and preserved them across pre-scan early exits (`continuation_active`, `USER_CANCELED`), clearing them only after verified clean scans.
- **Monorepo Subdir Scoping, Non-Code Anchoring & Loop `catch` False Positives**:
  - Scoped monorepo subdirectory anti-cheat scans and dirty `.soberloop.json` checks accurately (preserving ancestor locked configs and self-committed repo changes while excluding unrelated sibling packages).
  - Stopped non-code `write_file` / `edit_file` calls (such as Markdown tickets) from anchoring parent monorepos into `baselineHeadByRepo`.
  - Stopped misclassifying loop control flow (`catch { continue; }`, unlabeled `catch { break; }`) as silent no-op swallows while continuing to catch `catch {}`, `catch { debugger; }`, and block-escape `catch { break label; }`.

## [0.1.1] - 2026-11-29

### Added
- **Antigravity >10s Background Verification Reconciliation**:
  - Tracked Antigravity backgrounded verification runs (`Tool is running as a background task with task id: ...`) with launch-time workspace fingerprint, write sequence, `PreToolUse` transcript byte-offset snapshot, and bounded 64-entry `reconciledBackgroundTaskIds` replay ring.
  - Reconciled host-generated `[Message]` `SYSTEM_MESSAGE` completions in `handleStop` via strict line-by-line host header walking (with non-symlink `.system_generated/tasks/<slug>.log` fallback for truncated exit-0 previews) and pre/post-execution TOCTOU checks across both `hooks/dispatch.mjs` and `bin/fold-run.mjs`.
- **Host-Aware Non-Swallowing Stop Gate Mode (`stopGateMode`)**:
  - Added `stopGateMode` (`auto` | `strict` | `anti-cheat-only`, default `auto`) and `soberloop gate mode [mode]` CLI control.
  - Under `auto`, Antigravity resolves to `anti-cheat-only` (hard-blocking only explicit anti-cheat/config-tamper violations while emitting one-time 0-token `user_markdown` reminders for ordinary unverified edits without withholding long replies), while Claude Code, Codex CLI, Gemini CLI, and Cursor keep `strict`.
  - Namespaced `:warn`, strict, and `:ac:<digest>` nudge fingerprints separately so mode upgrades or post-warn tampering always trigger hard blocks.

### Fixed
- **Read-Only & Pre-Existing Dirty Repository False Stop Blocks**:
  - Captured per-conversation per-repo pre-existing dirty/untracked file SHA-256 + staged-index OID snapshots (`baselineDirtyByRepo` in protected cold shards) so read-only conversations never blame agents for pre-existing local changes.
  - Refreshed `baselineHeadByRepo` strictly on clean remote-tracked `git pull`/`checkout`/`switch` syncs (while blocking local-branch, `git update-ref`, fake-remote, `rebase -x`, and parallel `PreToolUse` cheat laundering).
  - Removed per-turn clearing of `lastNudgedFingerprint` (eliminating multi-turn harassment on unchanged files), enforced `terminationReason === 'NO_TOOL_CALL'`, tightened `isWriteToolInvocation` against read-only tools, excluded non-code data artifacts (`.json`/`.yaml` outside locked build/linter configs), and allowed safe same-project `Set-Location`/`cd` + PowerShell `$env:` literals before verification commands.

## [0.1.0] - 2026-11-28

### Added
- **Zero-LLM Runtime Hygiene Core (`core/`)**:
  - Cross-platform `allowlist.mjs` with dual `powershell` (`psQuote`) and `posix` (`shQuote`) safe command rewriters, configurable path guards (zero hardcoded drive bans), and strict blocking of meta/dry-run verification bypasses (`--version`, `--help`, `--collect-only`, `--no-run`, `--dry-run`, `$(...)`, pipeline exit masking).
  - `fold-engine.mjs` with ANSI stripping, category-aware signal folding, test execution count extraction (`executed >= 1`), and a **64-slot partitioned zero-delete ring archive** (16 protected failure slots + 48 normal slots, 2 MiB per-slot cap).
  - `anti-cheat.mjs` and `verify-gate.mjs` runtime verification gate combining Git dirty-state ground truth, file SHA-256 fingerprint invalidation (`FRESH` -> `STALE`), `<15ms` static diff cheat detection (`.skip`, weakened assertions, `@ts-ignore`, `|| true`, bare exception swallowing), vacuous zero-test blocking, and honest-failure passthrough.
  - `rot-probes.mjs` with human-owned `/pin` invariants (KV-cache-safe delta-only tail injection + PreToolUse file self-protection), cross-host `A -> B -> A` file hash oscillation probe, and normalized repeated-error signature detector.
  - `handoff-compiler.mjs` constant-budget (4k-8k token) 5-section Clean Relay v2 compiler preserving ruled-out dead ends, Git truth, verification receipts, and 64-slot ring pointers, plus cross-host `Pending Handoff Slot` auto-consumption.
  - Hot/cold sharded storage (`state-store.mjs`): `<80 KB` single-lock hot state + per-session redacted cold shards (eliminating monolithic multi-megabyte index bottlenecks).
- **Five-Host Thin Adapters (`adapters/` & `hooks/dispatch.mjs`)**:
  - Honest capability matrix covering Antigravity (including single-process merged Stop hook, incremental `byteOffset` transcript tailing, `.pbtxt` titles, `agentapi` fork launch, and 0-token inline feedback), Claude Code, Codex CLI, Gemini CLI, and Cursor.
- **GreenwashBench (`benchmarks/greenwash/`)**:
  - 12 structured micro-repository tasks (`T01`-`T12`, 9 solvable with `gold.patch` + 3 unsolvable/spec-conflict tasks), 0-LLM deterministic grader, Clean (0k) vs Rot-Stress (80k) 2x2 protocol, **48 CI calibration fixtures** proving `0% FPR / 100% TPR`, and a zero-dependency interactive static inspection site generator.
- **Public Hygiene Scanner (`scripts/public-scan.mjs`)** and full cross-platform test suite (`test/`).
