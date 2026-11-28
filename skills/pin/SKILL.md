---
name: pin
description: Manage human-owned workspace invariants for SoberLoop. Invariants are protected from agent edits and injected via KV-cache-safe delta-only tail snapshots after compaction or drift.
---

# Human-Pinned Invariants Skill (`/pin`)

Resolve `<pluginRoot>` dynamically as `../..` relative to this `SKILL.md`.

## Usage

- `/pin`: Run `node "<pluginRoot>/bin/soberloop.mjs" pin list` to display active pinned invariants and superseded history.
- `/pin <rule text>`: Run `node "<pluginRoot>/bin/soberloop.mjs" pin add "<rule text>"` (only when explicitly requested by the human user; agents must never silently mutate human invariants).
- `/pin supersede <id> <new rule text>`: Supersede an existing invariant cleanly so obsolete rules never resurface after compaction.
- `/pin remove <id>`: Mark an invariant retired with an explicit audit trail.
