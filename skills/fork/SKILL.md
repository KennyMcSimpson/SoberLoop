---
name: fork
description: One-click constant-budget (4k-8k token) denoised conversation forking for SoberLoop. Preserves pinned human invariants, disk Git truth, FRESH/STALE verification receipts, ruled-out dead ends, and lossless 64-slot log pointers.
---

# Clean Relay Fork Skill (`/fork`)

Resolve `<pluginRoot>` dynamically as `../..` relative to this `SKILL.md` file. Do not hardcode user directories or drive letters.

## Zero-UI Branches

1. **Direct Fork (`/fork`, `/fork <targetDir>`, `/fork turn <N>`)**:
   - Execute `node "<pluginRoot>/bin/soberloop.mjs" fork --go` (pass `--target "<targetDir>"` or `--up-to <N>` when specified).
   - Never ask redundant confirmation prompts for a direct `/fork`.
   - On Antigravity, when `agentapi` launches the new conversation, print the clickable `conversation://<id>` link, the exact token reduction ratio, and the handoff file path.
   - On other hosts (Claude Code, Codex CLI, Gemini CLI, Cursor), write the workspace-scoped Pending Handoff Slot and instruct the user to run `/clear`, `/new`, or open New Chat so `SessionStart` consumes it automatically.

2. **Stats (`/fork stats`)**:
   - Execute `node "<pluginRoot>/bin/soberloop.mjs" stats` and display cumulative tokens saved, relays completed, and fake greens blocked.

3. **Search (`/fork search <query>`)**:
   - Execute `node "<pluginRoot>/bin/soberloop.mjs" search "<query>"` to search sharded, redacted session metadata without scanning unredacted raw logs.
