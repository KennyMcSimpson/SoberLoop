---
name: soberloop
description: Zero-LLM runtime hygiene control panel for SoberLoop — run instant demo, check doctor health, view stats, inspect 64-slot logs, pin human invariants, or run GreenwashBench calibration.
---

# SoberLoop Control Skill (`/soberloop`)

Locate the plugin root dynamically from this file's directory (`../../bin/soberloop.mjs` relative to `skills/soberloop/SKILL.md`). Never hardcode any personal or OS-specific absolute path.

## Subcommand Routing

- `/soberloop` or `/soberloop status`: Run `node "<pluginRoot>/bin/soberloop.mjs" status` and show active toggles, host matrix, current conversation verification state, and invariant version.
- `/soberloop stats`: Run `node "<pluginRoot>/bin/soberloop.mjs" stats` (append `--svg <path>` if an SVG card is requested).
- `/soberloop demo`: Run `node "<pluginRoot>/bin/soberloop.mjs" demo` to execute the 0-API-key live fake-green catch demonstration.
- `/soberloop doctor`: Run `node "<pluginRoot>/bin/soberloop.mjs" doctor` to verify runtime integrity, hook wiring, and read-only hygiene checks.
- `/soberloop init [host]`: Run `node "<pluginRoot>/bin/soberloop.mjs" init` (or `--host claude-code|antigravity|codex|gemini-cli|cursor`) to wire hooks non-destructively with `.bak` backups.
- `/soberloop bench`: Run `node "<pluginRoot>/bin/soberloop.mjs" bench --calibrate` to execute all 48 deterministic GreenwashBench calibration fixtures.

Always run the CLI directly with Node, inspect its real exit code, and present concise factual output without modifying unrelated repository files.
