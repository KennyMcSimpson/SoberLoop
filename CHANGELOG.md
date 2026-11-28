# Changelog

All notable changes to **SoberLoop** are documented in this file.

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
