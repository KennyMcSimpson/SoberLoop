---
name: gate
description: Control SoberLoop command folding, 64-slot lossless log ring (16 protected failure slots + 48 normal slots), and anti-fake-green Stop verification gate.
---

# Runtime Verification & Folding Gate Skill (`/gate`)

Resolve `<pluginRoot>` dynamically as `../..` relative to this `SKILL.md`.

## Commands

- `/gate` or `/gate status`: Run `node "<pluginRoot>/bin/soberloop.mjs" gate status`.
- `/gate stats`: Run `node "<pluginRoot>/bin/soberloop.mjs" stats`.
- `/gate on` / `/gate off`: Run `node "<pluginRoot>/bin/soberloop.mjs" gate on` or `gate off` to toggle command folding and Stop verification cleanly.
- `/gate mode [auto|advisory|anti-cheat-only|strict]`: Run `node "<pluginRoot>/bin/soberloop.mjs" gate mode [mode]` to view or set the Stop-gate enforcement mode (`auto` uses non-repeating `advisory` 0-token warnings on Antigravity and `strict` on other hosts).
- `/gate logs [limit]`: Run `node "<pluginRoot>/bin/soberloop.mjs" logs --limit <N>` to inspect protected failure slots (`fail-00..15`) and normal slots (`log-00..47`) with exact line ranges.
- `/gate check`: Run `node "<pluginRoot>/bin/soberloop.mjs" gate check` to run the deterministic `<15ms` anti-cheat diff scan and Git dirty fingerprint check on the current workspace.
