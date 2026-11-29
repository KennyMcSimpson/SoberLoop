#!/usr/bin/env node
/**
 * Unified single-process hook dispatcher for SoberLoop across all 5 supported hosts:
 *   antigravity | claude-code | codex | gemini-cli | cursor
 *
 * Usage:
 *   node hooks/dispatch.mjs --host <host> --event <event> [--data-dir <dir>]
 *
 * Events:
 *   pre-invocation | pre-tool | post-tool | post-invocation | pre-compact | session-start | stop
 *
 * Fail-Safe Contract:
 * - Always emits valid JSON to stdout and exits 0.
 * - Never corrupts host flows on unexpected errors (fail-open `{}`).
 * - Enforces self-protection on human-owned `/pin` invariants and runtime state files.
 */

import { randomBytes } from 'node:crypto';
import { closeSync, openSync, readSync, realpathSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getAdapter } from '../adapters/index.mjs';
import {
  evaluateCommandAllowlist,
  formatRewrittenCommand,
  tokenizeSingleCommand,
} from '../core/allowlist.mjs';
import { computeWorkspaceHash } from '../core/canonical-ir.mjs';
import { resolveDirectExecutable } from '../core/exec-runner.mjs';
import {
  canonicalFileKey,
  canonicalRealKey,
  computeShortHash,
  isNotSymlink,
  isSafeKey,
  isSymlink,
  nowIso,
  readStdinJson,
  resolveDefaultDataDir,
  resolvePluginRoot,
  safeStat,
  truncateText,
} from '../core/fs-utils.mjs';
import {
  getWorkspaceDirtyStateSync,
  isHeadAtRemoteTrackingRefSync,
} from '../core/git-anchor.mjs';
import { consumePendingHandoffForSession } from '../core/handoff-compiler.mjs';
import {
  addHumanInvariant,
  computeDeltaInvariantInjection,
  evaluateErrorLoop,
  evaluateFileOscillation,
  evaluateRotHealth,
  isProtectedSoberLoopPath,
  retireHumanInvariant,
  supersedeHumanInvariant,
} from '../core/rot-probes.mjs';
import {
  drainFeedback,
  enqueueFeedback,
  getConversationRuntime,
  loadConfig,
  loadRepoBaselineSnapshots,
  loadSessionShard,
  peekPendingHandoff,
  recordCodeEditEvent,
  recordErrorOccurrence,
  recordRepoBaselineHead,
  recordRepoBaselineSnapshot,
  recordStopDecision,
  recordVerificationResult,
  saveSessionShard,
  updateRuntimeState,
} from '../core/state-store.mjs';
import {
  classifyVerificationOutcome,
  computeWorkspaceCodeFingerprint,
  consumePendingQidAlert,
  evaluateStopGate,
  extractQidFromCommandLine,
  hasHandledQid,
  isCodeFilePath,
  loadDispatchState,
  loadProjectGateConfig,
  resolveProjectRootForFiles,
  updateDispatchState,
} from '../core/verify-gate.mjs';

const __filename = fileURLToPath(import.meta.url);

const WRITE_TOOL_NAMES = new Set([
  'write_file',
  'edit_file',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'write',
  'edit',
  'multiedit',
  'replace',
  'fileedit',
  'notebookedit',
  'apply_patch',
]);

const READ_ONLY_TOOL_NAMES = new Set([
  'read_file',
  'read',
  'view_file',
  'view_file_outline',
  'view_code_item',
  'grep_search',
  'grep',
  'find_by_name',
  'glob',
  'list_dir',
]);

const READONLY_SHELL_VIEW_HEADS = new Set([
  'cat',
  'head',
  'tail',
  'type',
  'get-content',
  'more',
  'less',
]);

const GIT_READONLY_SUBCOMMANDS = new Set(['diff', 'status', 'show', 'log']);
const GIT_INSPECT_SUBCOMMANDS = new Set([
  'diff',
  'status',
  'show',
  'log',
  'rev-parse',
  'branch',
  'tag',
  'remote',
  'ls-files',
  'describe',
]);
const SHELL_READONLY_INSPECT_HEADS = new Set([
  'cat',
  'head',
  'tail',
  'type',
  'get-content',
  'more',
  'less',
  'ls',
  'dir',
  'get-childitem',
  'pwd',
  'get-location',
  'rg',
  'grep',
  'which',
  'where',
]);
const GIT_SYNC_SUBCOMMANDS = new Set([
  'pull',
  'checkout',
  'switch',
]);
const GIT_SYNC_FORBIDDEN_FLAGS = new Set([
  '-c',
  '--config',
  '--config-env',
  '--exec-path',
  '--git-dir',
  '--work-tree',
  '--upload-pack',
  '--receive-pack',
  '--exec',
  '-x',
  '-b',
  '-B',
  '--orphan',
  '-f',
  '--force',
  '--detach',
]);
const LOCAL_PULL_SOURCE_RE = /^(?:\.|\/|\\|~|file:|[A-Za-z]:)/i;
const CD_SYNC_HEADS = new Set(['cd', 'set-location', 'sl', 'chdir', 'pushd']);
const GIT_SAFE_GLOBAL_FLAGS = new Set(['-p', '--no-pager', '--no-optional-locks', '--no-advice']);
const SHELL_WRITE_OR_MUTATE_FLAGS = new Set([
  '-i',
  '--in-place',
  '-w',
  '--write',
  '-o',
  '--output',
  '--output-file',
  '--ext-diff',
  '--exec-path',
  '--git-dir',
  '--work-tree',
  '--config-env',
]);

const WRAPPER_CMD_RE = /(?:^|[\s'"])(?:[^'"\s]*[\\/])?(?:fold-run|sober-run|run-wrapper)\.mjs(?:[\s'"]|$)/i;
const SAFE_BG_TASK_ID_RE = /^[A-Za-z0-9_-]{4,128}\/task-[A-Za-z0-9_-]{1,32}$/;
const BG_TASK_ID_EXTRACT_RE = /\btask id[:\s]+["']?([A-Za-z0-9_-]{4,128}\/task-[A-Za-z0-9_-]{1,32})["']?/i;
const PROMPT_BURST_DEDUPE_MS = 2_000;
const TRANSCRIPT_TAIL_ASSIST_BYTES = 32 * 1024;

function extractBackgroundTaskId(text, convId) {
  const cleanConv = safeStr(convId);
  if (!cleanConv || typeof text !== 'string' || !text) return '';
  const m = BG_TASK_ID_EXTRACT_RE.exec(text);
  if (!m || !m[1]) return '';
  const taskId = m[1].trim();
  if (!SAFE_BG_TASK_ID_RE.test(taskId)) return '';
  // Require strict conversation ownership prefix (`<convId>/task-...`)
  if (!taskId.toLowerCase().startsWith(`${cleanConv.toLowerCase()}/task-`)) return '';
  return taskId;
}

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toPosixSafePath(p) {
  const cleaned = safeStr(p).replace(/\\/g, '/').replace(/\/+$/, '');
  return cleaned || '/';
}

function parseCliArgs(argv = []) {
  const out = { host: '', event: '', dataDir: '' };
  const list = Array.isArray(argv) ? argv : [];
  for (let i = 0; i < list.length; i += 1) {
    const tok = String(list[i] ?? '');
    if (tok === '--host' && i + 1 < list.length) {
      out.host = safeStr(list[++i]);
    } else if (tok.startsWith('--host=')) {
      out.host = safeStr(tok.slice(7));
    } else if (tok === '--event' && i + 1 < list.length) {
      out.event = safeStr(list[++i]);
    } else if (tok.startsWith('--event=')) {
      out.event = safeStr(tok.slice(8));
    } else if (tok === '--data-dir' && i + 1 < list.length) {
      out.dataDir = safeStr(list[++i]);
    } else if (tok.startsWith('--data-dir=')) {
      out.dataDir = safeStr(tok.slice(11));
    }
  }
  return out;
}

const TOOL_PATH_ARG_KEYS = Object.freeze([
  'Path',
  'AbsolutePath',
  'TargetFile',
  'target_file',
  'path',
  'file_path',
  'filePath',
  'destination',
  'dest',
  'new_path',
  'output_path',
  'notebook_path',
]);

const APPLY_PATCH_FILE_RE = /^\*{3}\s+(?:Update|Add|Delete)\s+File:\s*(.+)$/gim;
const APPLY_PATCH_MOVE_RE = /^\*{3}\s+Move\s+to:\s*(.+)$/gim;

function extractPatchTargetPaths(text) {
  if (typeof text !== 'string' || !text.includes('***')) return [];
  const found = [];
  for (const re of [APPLY_PATCH_FILE_RE, APPLY_PATCH_MOVE_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      const target = safeStr(m[1]);
      if (target) found.push(target);
    }
  }
  return found;
}

function collectToolPathCandidates(norm) {
  const candidates = [];
  const seen = new Set();
  const push = (val) => {
    const clean = safeStr(val);
    if (!clean || seen.has(clean)) return;
    seen.add(clean);
    candidates.push(clean);
  };

  if (norm.filePath) push(norm.filePath);
  if (norm.commandLine) push(norm.commandLine);

  const raw = norm.raw && typeof norm.raw === 'object' ? norm.raw : {};
  const tc = raw.toolCall || raw.tool_call || null;
  const args = tc?.args || tc?.arguments || raw.toolInput || raw.tool_input || {};

  const scanPathObject = (obj) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
    for (const key of TOOL_PATH_ARG_KEYS) {
      push(obj[key]);
    }
  };

  if (args && typeof args === 'object' && !Array.isArray(args)) {
    scanPathObject(args);

    // Scan apply_patch payloads (`patch`, `input`, `diff`, `content`) for file headers
    for (const patchKey of ['patch', 'input', 'diff', 'content']) {
      const val = args[patchKey];
      if (typeof val === 'string' && val.includes('***')) {
        for (const p of extractPatchTargetPaths(val)) push(p);
      }
    }

    // Scan multi-edit / replacement item arrays
    for (const arrKey of ['edits', 'replacements', 'files']) {
      if (Array.isArray(args[arrKey])) {
        for (const item of args[arrKey]) {
          if (typeof item === 'string') push(item);
          else scanPathObject(item);
        }
      }
    }
  } else if (typeof args === 'string' && args.includes('***')) {
    for (const p of extractPatchTargetPaths(args)) push(p);
  }

  for (const arrKey of ['edits', 'replacements']) {
    if (Array.isArray(raw[arrKey])) {
      for (const item of raw[arrKey]) {
        if (typeof item === 'string') push(item);
        else scanPathObject(item);
      }
    }
  }
  for (const patchKey of ['patch', 'input']) {
    if (typeof raw[patchKey] === 'string' && raw[patchKey].includes('***')) {
      for (const p of extractPatchTargetPaths(raw[patchKey])) push(p);
    }
  }

  return candidates;
}

function isWriteToolInvocation(norm) {
  const lowerTool = safeStr(norm.toolName).toLowerCase();
  if (lowerTool) {
    if (READ_ONLY_TOOL_NAMES.has(lowerTool)) return false;
    return WRITE_TOOL_NAMES.has(lowerTool);
  }
  if (norm.filePath && !norm.commandLine) return true;
  return false;
}

function extractLastAssistantText(norm) {
  const raw = norm.raw && typeof norm.raw === 'object' ? norm.raw : {};
  for (const key of [
    'lastAssistantMessage',
    'last_assistant_message',
    'assistantMessage',
    'assistant_message',
    'finalResponse',
    'final_response',
    'response',
    'responseText',
    'output_text',
    'message',
    'text',
  ]) {
    const val = raw[key];
    if (typeof val === 'string' && val.trim()) {
      return val.trim();
    }
  }

  // Fallback: bounded tail read of transcript when available (never touches DBs)
  const tp = safeStr(norm.transcriptPath);
  if (!tp || isSymlink(tp) || !isNotSymlink(tp)) return '';
  const st = safeStat(tp);
  if (!st || !st.isFile() || st.size === 0) return '';

  const readLen = Math.min(st.size, TRANSCRIPT_TAIL_ASSIST_BYTES);
  const start = Math.max(0, st.size - readLen);
  const buf = Buffer.allocUnsafe(readLen);
  let fd;
  try {
    fd = openSync(tp, 'r');
    const bytesRead = readSync(fd, buf, 0, readLen, start);
    if (bytesRead <= 0) return '';
    const lines = buf.subarray(0, bytesRead).toString('utf8').split(/\r?\n/).reverse();
    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed) continue;
      try {
        const entry = JSON.parse(trimmed);
        if (!entry || typeof entry !== 'object') continue;
        if (entry.type === 'PLANNER_RESPONSE') {
          const text = safeStr(entry.response || entry.content || entry.text);
          if (text) return text;
        }
        if (entry.type === 'assistant' || entry.role === 'assistant') {
          const content = entry.message?.content ?? entry.content ?? entry.text;
          if (typeof content === 'string' && content.trim()) return content.trim();
          if (Array.isArray(content)) {
            const joined = content
              .map((part) => (typeof part === 'string' ? part : safeStr(part?.text)))
              .filter(Boolean)
              .join('\n');
            if (joined) return joined;
          }
        }
      } catch {
        // Ignore partial first line at tail boundary
      }
    }
  } catch {
    return '';
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
  }

  return '';
}

function isExplicitReadOnlyTool(norm) {
  if (norm.commandLine) return false;
  const lowerTool = safeStr(norm.toolName).toLowerCase();
  return Boolean(lowerTool && READ_ONLY_TOOL_NAMES.has(lowerTool));
}

function isReadOnlyRepoConfigShellCommand(commandLine) {
  const raw = safeStr(commandLine);
  if (!raw) return false;
  const tokenized = tokenizeSingleCommand(raw);
  if (!tokenized.ok || !Array.isArray(tokenized.tokens) || tokenized.tokens.length === 0) {
    return false;
  }

  const tokens = tokenized.tokens;
  const rawHead = String(tokens[0] ?? '').replace(/\\/g, '/');
  const headBase = (rawHead.split('/').pop() || '')
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/, '');

  const checkDisallowedWriteFlags = (args, { isGit = false, isPowerShellGetContent = false } = {}) => {
    for (const tok of args) {
      if (!tok || !tok.startsWith('-') || tok === '-' || tok === '--') continue;
      const flagName = tok.split('=')[0].toLowerCase();
      if (SHELL_WRITE_OR_MUTATE_FLAGS.has(flagName)) return false;
      if (isGit && (flagName === '-c' || flagName.startsWith('-c'))) return false;
      if (isPowerShellGetContent) {
        if (flagName === '-wait') return false;
        continue;
      }
      if (!tok.startsWith('--') && /^-[A-Za-z]{2,}$/.test(flagName)) {
        const letters = flagName.slice(1);
        if (letters.includes('i') || letters.includes('w') || letters.includes('o')) {
          return false;
        }
      }
    }
    return true;
  };

  if (headBase === 'git') {
    let idx = 1;
    while (idx < tokens.length && tokens[idx].startsWith('-')) {
      const lowerFlag = tokens[idx].toLowerCase();
      if (!GIT_SAFE_GLOBAL_FLAGS.has(lowerFlag)) {
        return false;
      }
      idx += 1;
    }
    if (idx >= tokens.length) return false;
    const sub = String(tokens[idx] ?? '').toLowerCase();
    if (!GIT_READONLY_SUBCOMMANDS.has(sub)) return false;
    return checkDisallowedWriteFlags(tokens.slice(idx + 1), { isGit: true });
  }

  if (READONLY_SHELL_VIEW_HEADS.has(headBase)) {
    return checkDisallowedWriteFlags(tokens.slice(1), {
      isPowerShellGetContent: headBase === 'get-content',
    });
  }

  return false;
}

function normalizedRealRepoKey(p) {
  const real = canonicalRealKey(p);
  return (real || canonicalFileKey(p)).replace(/\\/g, '/').replace(/\/+$/, '');
}

function hasRepoBaselineAnchored(convState, absFile) {
  const map = convState?.baselineHeadByRepo;
  if (!map || typeof map !== 'object') return false;
  const fileKey = normalizedRealRepoKey(absFile);
  if (!fileKey) return false;
  for (const rawRepoKey of Object.keys(map)) {
    if (!map[rawRepoKey]) continue;
    const repoKey = normalizedRealRepoKey(rawRepoKey);
    if (!repoKey) continue;
    if (fileKey === repoKey || fileKey.startsWith(`${repoKey}/`)) {
      return true;
    }
  }
  return false;
}

function hasRepoSnapshotAnchored(snapshots, absFile) {
  if (!snapshots || typeof snapshots !== 'object') return false;
  const fileKey = normalizedRealRepoKey(absFile);
  if (!fileKey) return false;
  for (const rawRepoKey of Object.keys(snapshots)) {
    if (!snapshots[rawRepoKey]) continue;
    const repoKey = normalizedRealRepoKey(rawRepoKey);
    if (!repoKey) continue;
    if (fileKey === repoKey || fileKey.startsWith(`${repoKey}/`)) {
      return true;
    }
  }
  return false;
}

function markHasExecutedShellOrWrite(dataDir, convId) {
  if (!convId || !isSafeKey(convId)) return;
  try {
    const prev = loadDispatchState(dataDir).conversations[convId];
    if (prev?.hasExecutedShellOrWrite === true) return;
    updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
      const entry = state.conversations[convId] || makeEmpty();
      entry.hasExecutedShellOrWrite = true;
      entry.updatedAt = stamp;
      state.conversations[convId] = entry;
    });
  } catch {
    // Best-effort mutation tracking
  }
}

function isStrictlyReadOnlyInspectCommand(commandLine) {
  const raw = safeStr(commandLine);
  if (!raw) return false;
  const tokenized = tokenizeSingleCommand(raw);
  if (!tokenized.ok || !Array.isArray(tokenized.tokens) || tokenized.tokens.length === 0) {
    return false;
  }
  const tokens = tokenized.tokens;
  const headBase = (String(tokens[0] ?? '').replace(/\\/g, '/').split('/').pop() || '')
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/, '');
  if (headBase === 'git') {
    let idx = 1;
    while (idx < tokens.length && tokens[idx].startsWith('-')) {
      const tok = tokens[idx];
      // Check uppercase `-C` directory flag BEFORE lowercase `-c` config override
      if (tok === '-C' && idx + 1 < tokens.length) {
        idx += 2;
        continue;
      }
      if (tok.startsWith('-C') && tok.length > 2) {
        idx += 1;
        continue;
      }
      const rawFlagName = tok.split('=')[0];
      const lowerFlag = rawFlagName.toLowerCase();
      if (rawFlagName === '-c' || rawFlagName.startsWith('-c')) return false;
      if (!GIT_SAFE_GLOBAL_FLAGS.has(lowerFlag)) return false;
      idx += 1;
    }
    if (idx >= tokens.length) return false;
    const sub = String(tokens[idx] ?? '').toLowerCase();
    if (!GIT_INSPECT_SUBCOMMANDS.has(sub)) return false;
    // Block write/mutate flags (e.g. `git diff --output=...`, `--ext-diff`, `-o`) on all git inspect commands
    for (let j = idx + 1; j < tokens.length; j += 1) {
      const arg = tokens[j];
      if (!arg.startsWith('-')) continue;
      const rawFlag = arg.split('=')[0];
      const low = rawFlag.toLowerCase();
      if (SHELL_WRITE_OR_MUTATE_FLAGS.has(low) || rawFlag === '-c' || rawFlag.startsWith('-c')) {
        return false;
      }
      if (!rawFlag.startsWith('--') && /^-[A-Za-z]{2,}$/.test(rawFlag)) {
        const letters = rawFlag.slice(1).toLowerCase();
        if (letters.includes('o') || letters.includes('w') || letters.includes('i')) {
          return false;
        }
      }
    }
    // Block mutating subcommand flags on `git branch` / `git tag` / `git remote`
    if (sub === 'branch' || sub === 'tag' || sub === 'remote') {
      for (let j = idx + 1; j < tokens.length; j += 1) {
        const arg = tokens[j];
        if (!arg.startsWith('-')) return false;
        const low = arg.split('=')[0].toLowerCase();
        if (
          low === '-d' ||
          low === '-D' ||
          low === '--delete' ||
          low === '-m' ||
          low === '-M' ||
          low === '--move' ||
          low === '-c' ||
          low === '-C' ||
          low === '--copy' ||
          low === '-f' ||
          low === '--force'
        ) {
          return false;
        }
      }
    }
    return true;
  }
  if (SHELL_READONLY_INSPECT_HEADS.has(headBase)) {
    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok.startsWith('-')) continue;
      const flag = tok.split('=')[0].toLowerCase();
      if (SHELL_WRITE_OR_MUTATE_FLAGS.has(flag)) return false;
    }
    return true;
  }
  return false;
}

function ensureRepoBaselineAnchored(dataDir, convId, targetPath, options = {}) {
  if (!convId || !targetPath || !isSafeKey(convId)) return;
  const force = options?.force === true;
  try {
    if (!force) {
      const existingConv = getConversationRuntime(dataDir, convId);
      const existingSnaps = loadRepoBaselineSnapshots(dataDir, convId);
      if (
        hasRepoBaselineAnchored(existingConv, targetPath) &&
        hasRepoSnapshotAnchored(existingSnaps, targetPath)
      ) {
        return;
      }
    }
    const dirty = getWorkspaceDirtyStateSync(targetPath);
    if (dirty?.isGitRepo && dirty.repoRoot) {
      if (dirty.headSha) {
        recordRepoBaselineHead(dataDir, convId, dirty.repoRoot, dirty.headSha, { force });
      }
      const alreadyMutated =
        !force && Boolean(loadDispatchState(dataDir).conversations[convId]?.hasExecutedShellOrWrite);
      const snapshotPayload = alreadyMutated
        ? { headSha: dirty.headSha, dirtyFingerprint: '', dirtyFileHashes: {} }
        : dirty;
      recordRepoBaselineSnapshot(dataDir, convId, dirty.repoRoot, snapshotPayload, { force });
    }
  } catch {
    // Best-effort baseline HEAD & dirty-file snapshot anchoring
  }
}

function parseSingleGitSyncClause(clause, baseCwd) {
  const tokenized = tokenizeSingleCommand(safeStr(clause));
  if (!tokenized.ok || !Array.isArray(tokenized.tokens) || tokenized.tokens.length < 2) {
    return null;
  }
  const tokens = tokenized.tokens;
  const headBase = (String(tokens[0] ?? '').replace(/\\/g, '/').split('/').pop() || '')
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/, '');
  if (headBase !== 'git') return null;

  let targetDir = baseCwd || process.cwd();
  let idx = 1;
  while (idx < tokens.length && tokens[idx].startsWith('-')) {
    const tok = tokens[idx];
    // Handle uppercase `-C <dir>` / `-C<dir>` BEFORE checking lowercase `-c` config overrides
    if (tok === '-C' && idx + 1 < tokens.length) {
      const dirArg = safeStr(tokens[idx + 1]);
      if (!dirArg || /[$%`~]/.test(dirArg)) return null;
      targetDir = isAbsolute(dirArg) ? resolve(dirArg) : resolve(targetDir, dirArg);
      idx += 2;
      continue;
    }
    if (tok.startsWith('-C') && tok.length > 2) {
      const dirArg = safeStr(tok.slice(2));
      if (!dirArg || /[$%`~]/.test(dirArg)) return null;
      targetDir = isAbsolute(dirArg) ? resolve(dirArg) : resolve(targetDir, dirArg);
      idx += 1;
      continue;
    }
    const eqIdx = tok.indexOf('=');
    const rawFlag = eqIdx === -1 ? tok : tok.slice(0, eqIdx);
    const flagName = rawFlag.toLowerCase();
    if (
      GIT_SYNC_FORBIDDEN_FLAGS.has(flagName) ||
      rawFlag === '-c' ||
      rawFlag.startsWith('-c') ||
      flagName.startsWith('-x')
    ) {
      return null;
    }
    if (GIT_SAFE_GLOBAL_FLAGS.has(flagName)) {
      idx += 1;
      continue;
    }
    return null;
  }

  if (idx >= tokens.length) return null;
  const sub = String(tokens[idx] ?? '').toLowerCase();
  if (!GIT_SYNC_SUBCOMMANDS.has(sub)) return null;

  const positionalArgs = [];
  for (let j = idx + 1; j < tokens.length; j += 1) {
    const tok = tokens[j];
    if (!tok.startsWith('-')) {
      positionalArgs.push(tok);
      continue;
    }
    const eqIdx = tok.indexOf('=');
    const flagName = (eqIdx === -1 ? tok : tok.slice(0, eqIdx)).toLowerCase();
    if (
      GIT_SYNC_FORBIDDEN_FLAGS.has(flagName) ||
      GIT_SYNC_FORBIDDEN_FLAGS.has(tok) ||
      flagName.startsWith('-c') ||
      flagName.startsWith('-x') ||
      flagName.startsWith('-b')
    ) {
      return null;
    }
  }

  // Reject local-path / `.` pull sources (e.g. `git pull . evil`)
  if (sub === 'pull' && positionalArgs.length > 0 && LOCAL_PULL_SOURCE_RE.test(positionalArgs[0])) {
    return null;
  }

  return targetDir || baseCwd || '';
}

function splitStrictTwoClauseSync(raw) {
  if (!raw || /[|<>$`()\r\n]/.test(raw) || raw.includes('||')) return null;
  let quote = '';
  let splitIdx = -1;
  let splitLen = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < raw.length) {
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === ';' || (ch === '&' && raw[i + 1] === '&')) {
      if (splitIdx !== -1) return null; // Reject 3+ clauses
      splitIdx = i;
      splitLen = ch === ';' ? 1 : 2;
      if (splitLen === 2) i += 1;
    } else if (ch === '&') {
      return null;
    }
  }
  if (quote) return null;
  if (splitIdx === -1) return [raw.trim()];
  const first = raw.slice(0, splitIdx).trim();
  const second = raw.slice(splitIdx + splitLen).trim();
  if (!first || !second) return null;
  return [first, second];
}

/**
 * Identify strictly clean Git upstream sync/navigation commands (`git pull`, `fetch`,
 * `checkout`, `switch`, `merge`, `rebase`, `clone`, optionally preceded ONLY by a single
 * `cd`/`Set-Location <dir>`) so pulling upstream commits refreshes the repo baseline
 * without ever letting compound write+sync commands launder edits.
 */
function extractGitSyncTargetDir(commandLine, baseCwd) {
  const raw = safeStr(commandLine);
  if (!raw) return '';
  const direct = parseSingleGitSyncClause(raw, baseCwd);
  if (direct !== null) return direct;

  const clauses = splitStrictTwoClauseSync(raw);
  if (!clauses || clauses.length !== 2) return '';

  const cdTok = tokenizeSingleCommand(clauses[0]);
  if (!cdTok.ok || !Array.isArray(cdTok.tokens) || cdTok.tokens.length < 2) return '';
  const cdHead = (String(cdTok.tokens[0] ?? '').replace(/\\/g, '/').split('/').pop() || '')
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/, '');
  if (!CD_SYNC_HEADS.has(cdHead)) return '';

  let cdTarget = '';
  for (let i = 1; i < cdTok.tokens.length; i += 1) {
    const t = cdTok.tokens[i];
    if (t === '--' || t === '-Path' || t === '-LiteralPath' || t === '-path' || t === '-literalpath') {
      cdTarget = safeStr(cdTok.tokens[i + 1]);
      break;
    }
    if (t.startsWith('-')) continue;
    cdTarget = safeStr(t);
    break;
  }
  if (!cdTarget || /[$%`~]/.test(cdTarget)) return '';
  const nextCwd = isAbsolute(cdTarget) ? resolve(cdTarget) : resolve(baseCwd || process.cwd(), cdTarget);
  const synced = parseSingleGitSyncClause(clauses[1], nextCwd);
  return synced !== null ? synced : '';
}

function shasEqual(a, b) {
  const sa = safeStr(a).toLowerCase();
  const sb = safeStr(b).toLowerCase();
  if (!sa || !sb) return false;
  if (sa === sb) return true;
  return sa.length >= 7 && sb.length >= 7 && (sa.startsWith(sb) || sb.startsWith(sa));
}

function clearPendingCleanGitSync(dataDir, convId) {
  if (!convId || !isSafeKey(convId)) return;
  try {
    const prev = loadDispatchState(dataDir).conversations[convId]?.pendingGitSync;
    if (!prev) return;
    updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
      const entry = state.conversations[convId] || makeEmpty();
      entry.pendingGitSync = null;
      entry.updatedAt = stamp;
      state.conversations[convId] = entry;
    });
  } catch {
    // Best-effort clear
  }
}

function hasSessionIntroducedDirtyInRepo(dirty, convState, baselineSnaps, baseCwd) {
  if (!dirty?.isGitRepo || !dirty.repoRoot) return false;
  const repoKey = normalizedRealRepoKey(dirty.repoRoot);
  const editedFiles = Array.isArray(convState?.editedFiles) ? convState.editedFiles : [];
  for (const f of editedFiles) {
    const abs = isAbsolute(f) ? resolve(f) : resolve(baseCwd || dirty.repoRoot, f);
    const fk = normalizedRealRepoKey(abs);
    if (fk === repoKey || fk.startsWith(`${repoKey}/`)) {
      return true;
    }
  }
  const snap =
    baselineSnaps && typeof baselineSnaps === 'object'
      ? Object.entries(baselineSnaps).find(([k]) => normalizedRealRepoKey(k) === repoKey)?.[1] || null
      : null;
  const baseHashes = snap?.fileHashes && typeof snap.fileHashes === 'object' ? snap.fileHashes : {};
  const curHashes = dirty.dirtyFileHashes && typeof dirty.dirtyFileHashes === 'object' ? dirty.dirtyFileHashes : {};
  const allGitFiles = [
    ...(Array.isArray(dirty.dirtyFiles) ? dirty.dirtyFiles : []),
    ...(Array.isArray(dirty.untrackedFiles) ? dirty.untrackedFiles : []),
  ];
  for (const rel of allGitFiles) {
    const normRel = String(rel ?? '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normRel) continue;
    const bh = safeStr(baseHashes[normRel]);
    const ch = safeStr(curHashes[normRel]);
    if (!bh || !ch || bh !== ch) {
      return true;
    }
  }
  return false;
}

function recordPendingCleanGitSync(dataDir, convId, syncDir) {
  if (!convId || !syncDir || !isSafeKey(convId)) return;
  try {
    // Always invalidate any stale prior token before deciding whether to arm a new one
    clearPendingCleanGitSync(dataDir, convId);
    // Once a session has executed any mutating shell command or write tool, never allow
    // baseline HEAD refreshes (blocks `git update-ref` / `git remote add fake .` laundering).
    if (loadDispatchState(dataDir).conversations[convId]?.hasExecutedShellOrWrite === true) {
      return;
    }
    ensureRepoBaselineAnchored(dataDir, convId, syncDir);
    const dirty = getWorkspaceDirtyStateSync(syncDir);
    if (!dirty?.isGitRepo || !dirty.repoRoot || !dirty.headSha) return;

    const convState = getConversationRuntime(dataDir, convId);
    const baselineSnaps = loadRepoBaselineSnapshots(dataDir, convId);
    const repoKey = normalizedRealRepoKey(dirty.repoRoot);

    // Refuse to arm baseline refresh if the session already committed locally or modified files
    const baseHead = Object.entries(convState?.baselineHeadByRepo || {}).find(
      ([k]) => normalizedRealRepoKey(k) === repoKey,
    )?.[1];
    if (!baseHead || !shasEqual(baseHead, dirty.headSha)) return;
    if (hasSessionIntroducedDirtyInRepo(dirty, convState, baselineSnaps, syncDir)) return;

    updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
      const entry = state.conversations[convId] || makeEmpty();
      entry.pendingGitSync = {
        repoRoot: dirty.repoRoot,
        preHeadSha: dirty.headSha,
        tsMs: Date.now(),
      };
      entry.updatedAt = stamp;
      state.conversations[convId] = entry;
    });
  } catch {
    // Best-effort clean sync pre-check
  }
}

function finalizePendingCleanGitSync(dataDir, convId, syncDir, failedCmd) {
  if (!convId || !isSafeKey(convId)) return;
  try {
    const convDisp = loadDispatchState(dataDir).conversations[convId] || null;
    const prev = convDisp?.pendingGitSync || null;
    if (!prev) return;

    clearPendingCleanGitSync(dataDir, convId);

    if (failedCmd || !syncDir) return;
    if (convDisp?.hasExecutedShellOrWrite === true) return;
    // Reject stale tokens (> 10 minutes old)
    if (prev.tsMs > 0 && Date.now() - prev.tsMs > 10 * 60 * 1000) return;

    const postDirty = getWorkspaceDirtyStateSync(syncDir);
    if (!postDirty?.isGitRepo || !postDirty.repoRoot || !postDirty.headSha) return;

    const prevKey = normalizedRealRepoKey(prev.repoRoot);
    const postKey = normalizedRealRepoKey(postDirty.repoRoot);
    if (!prevKey || prevKey !== postKey) return;
    if (shasEqual(prev.preHeadSha, postDirty.headSha)) return;

    const convState = getConversationRuntime(dataDir, convId);
    const baseHead = Object.entries(convState?.baselineHeadByRepo || {}).find(
      ([k]) => normalizedRealRepoKey(k) === postKey,
    )?.[1];
    if (!baseHead || !shasEqual(baseHead, prev.preHeadSha)) return;

    // Require HEAD to point at a real remote-tracking ref (`refs/remotes/*`) so local
    // cheat-branch commits can NEVER launder `baselineHeadByRepo`, and refuse if the
    // session edited files in this repo or introduced new dirty files during sync.
    if (!isHeadAtRemoteTrackingRefSync(postDirty.repoRoot)) return;
    const baselineSnaps = loadRepoBaselineSnapshots(dataDir, convId);
    if (hasSessionIntroducedDirtyInRepo(postDirty, convState, baselineSnaps, postDirty.repoRoot)) {
      return;
    }

    // Advance ONLY `baselineHeadByRepo` to the remote-tracked HEAD (never fold
    // post-sync untracked/dirty files into `baselineDirtyByRepo`).
    recordRepoBaselineHead(dataDir, convId, postDirty.repoRoot, postDirty.headSha, { force: true });
  } catch {
    // Best-effort sync refresh
  }
}

function handlePreTool(adapter, norm, config, dataDir) {
  const baseCwd = norm.cwd || norm.workspacePath || process.cwd();

  // 1. Self-protection ALWAYS runs (including for subagents) to prevent tampering with
  // human-owned /pin invariants, SoberLoop runtime/dispatch state, and repo gate configs.
  // Explicitly separate private <dataDir> state protection from repo `.soberloop.json` read-only access.
  const readOnlyTool = isExplicitReadOnlyTool(norm);
  const isShellTool = Boolean(norm.commandLine);
  const candidates = collectToolPathCandidates(norm);
  for (const cand of candidates) {
    const hitsPrivateState = isProtectedSoberLoopPath(cand, dataDir, {
      cwd: baseCwd,
      projectRoot: norm.workspacePath || baseCwd,
      protectRepoConfig: false,
    });
    if (hitsPrivateState) {
      return {
        action: 'deny',
        reason:
          'SoberLoop self-protection: agents cannot modify human-owned /pin invariants or SoberLoop runtime state files directly.',
      };
    }

    if (!readOnlyTool) {
      const hitsRepoConfig = isProtectedSoberLoopPath(cand, dataDir, {
        cwd: baseCwd,
        projectRoot: norm.workspacePath || baseCwd,
        protectRepoConfig: true,
      });
      if (hitsRepoConfig) {
        const allowReadOnlyShellInspect =
          isShellTool &&
          cand === norm.commandLine &&
          isReadOnlyRepoConfigShellCommand(norm.commandLine);
        if (!allowReadOnlyShellInspect) {
          return {
            action: 'deny',
            reason:
              'SoberLoop self-protection: agents cannot modify repository gate configs (.soberloop.json / .quietgate.json) directly.',
          };
        }
      }
    }
  }

  // 2. Subagents never undergo command-folding rewrites (prevents hot-state pollution)
  if (norm.isSubagent) return {};

  const convId = safeStr(norm.conversationId);
  if (convId && baseCwd) {
    ensureRepoBaselineAnchored(dataDir, convId, baseCwd);
  }
  if (convId && norm.commandLine) {
    // Snapshot transcript EOF strictly BEFORE launching a shell command on Antigravity
    // so a backgrounded verification finishing right after 10.0s (before PostToolUse starts)
    // is never dropped by the replay-protection `minOffset` check.
    if (adapter.id === 'antigravity') {
      try {
        const prevDisp = loadDispatchState(dataDir).conversations[convId] || null;
        const knownTxPath = safeStr(norm.transcriptPath || prevDisp?.transcriptPath);
        if (knownTxPath && isNotSymlink(knownTxPath)) {
          const txStat = safeStat(knownTxPath);
          if (txStat && txStat.isFile()) {
            const snapOffset = Math.max(Number(prevDisp?.transcriptByteOffset || 0), txStat.size);
            updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
              const entry = state.conversations[convId] || makeEmpty();
              if (!entry.transcriptPath) entry.transcriptPath = knownTxPath.slice(0, 320);
              entry.lastPreToolTranscriptOffset = snapOffset;
              entry.updatedAt = stamp;
              state.conversations[convId] = entry;
            });
          }
        }
      } catch {
        // Best-effort pre-tool transcript offset snapshot
      }
    }
    const syncDir = extractGitSyncTargetDir(norm.commandLine, baseCwd);
    if (syncDir) {
      recordPendingCleanGitSync(dataDir, convId, syncDir);
    } else if (
      !isStrictlyReadOnlyInspectCommand(norm.commandLine) &&
      !evaluateCommandAllowlist(norm.commandLine).allowed
    ) {
      // Mark mutation upfront in PreToolUse to eliminate parallel-tool TOCTOU windows
      markHasExecutedShellOrWrite(dataDir, convId);
    }
  }
  if (convId && isWriteToolInvocation(norm) && norm.filePath) {
    const absTarget = isAbsolute(norm.filePath)
      ? resolve(norm.filePath)
      : baseCwd
        ? resolve(baseCwd, norm.filePath)
        : resolve(norm.filePath);
    ensureRepoBaselineAnchored(dataDir, convId, absTarget);
    markHasExecutedShellOrWrite(dataDir, convId);
  }

  // 3. Command folding rewrite (strictly gated by host capability, allowlist, & direct-exec preflight)
  const foldingEnabled =
    config.enabled !== false && (config.foldingEnabled ?? config.foldEnabled ?? true) !== false;
  if (!foldingEnabled) return {};
  if (adapter.capabilities?.commandFolding !== 'native') return {};
  if (!norm.commandLine || WRAPPER_CMD_RE.test(norm.commandLine)) return {};

  const shellFlavor = adapter.shellFlavor(process.platform);
  if (shellFlavor === 'unsupported') return {};

  const allow = evaluateCommandAllowlist(norm.commandLine);
  if (!allow.allowed) return {};

  // Preflight zero-shell executable resolution so unsupported shims (e.g. .bat) fail-open untouched
  const preflight = resolveDirectExecutable(allow.tokens[0], baseCwd);
  if (!preflight.ok) return {};

  const qid = norm.invocationKey
    ? `q-${computeShortHash(norm.invocationKey, 12)}`
    : `q-${Date.now().toString(36)}-${randomBytes(4).toString('hex')}`;

  const wrapperAbsPath = toPosixSafePath(join(resolvePluginRoot(), 'bin', 'fold-run.mjs'));
  const safeDataDir = toPosixSafePath(dataDir);

  const metaArgs = ['--qid', qid];
  if (norm.conversationId) {
    metaArgs.push('--cid', norm.conversationId);
  }
  metaArgs.push('--data-dir', safeDataDir, '--shell', shellFlavor);

  const rewritten = formatRewrittenCommand(shellFlavor, wrapperAbsPath, metaArgs, allow.tokens);
  if (!rewritten.ok) return {};

  return {
    action: 'rewrite',
    rewrittenCommand: rewritten.command,
  };
}

function handlePostTool(adapter, norm, config, dataDir) {
  // 1. Immediate subagent short-circuit (zero hot-state pollution)
  if (norm.isSubagent) return {};
  if (config.enabled === false) return {};

  const convId = safeStr(norm.conversationId);
  const baseCwd = norm.cwd || norm.workspacePath || '';

  // 2. File write/edit tracking & epoch-scoped oscillation probe
  if (isWriteToolInvocation(norm) && norm.filePath && !norm.hasExplicitError) {
    const absFile = isAbsolute(norm.filePath)
      ? resolve(norm.filePath)
      : baseCwd
        ? resolve(baseCwd, norm.filePath)
        : resolve(norm.filePath);

    if (convId) {
      markHasExecutedShellOrWrite(dataDir, convId);
    }
    if (convId && isCodeFilePath(absFile)) {
      recordCodeEditEvent(dataDir, convId, absFile, {
        cwd: baseCwd,
        isSubagent: false,
      });
      ensureRepoBaselineAnchored(dataDir, convId, absFile);
    }

    if (convId && config.loopGuardEnabled !== false) {
      const dispatchState = loadDispatchState(dataDir);
      const epochId = dispatchState.conversations[convId]?.epochId || 'epoch-0';
      const osc = evaluateFileOscillation(dataDir, convId, absFile, epochId);
      if (osc?.oscillated) {
        const rot = evaluateRotHealth(
          { conversationId: convId, epochId },
          {
            dataDir,
            epochId,
            oscillationResult: osc,
            recordNudge: true,
            maxNudgesPerEpoch: config.maxNudgeTier || 2,
          },
        );
        if (config.feedbackEnabled !== false) {
          enqueueFeedback(dataDir, convId, {
            kind: 'oscillation',
            markdown: `> **SoberLoop Oscillation Probe**: ${osc.message}`,
          });
        }
        if (rot.canInjectNudge && rot.guidance) {
          return { additionalContext: rot.guidance };
        }
      }
    }

    return {};
  }

  // 3. Command tool tracking (with QID dedupe against bin/fold-run.mjs)
  if (norm.commandLine) {
    const extractedQid = extractQidFromCommandLine(norm.commandLine);
    const derivedQid = norm.invocationKey
      ? `q-${computeShortHash(norm.invocationKey, 12)}`
      : '';

    const handledQid =
      extractedQid && hasHandledQid(dataDir, extractedQid)
        ? extractedQid
        : derivedQid && hasHandledQid(dataDir, derivedQid)
          ? derivedQid
          : '';

    if (handledQid) {
      const pendingAlert = consumePendingQidAlert(dataDir, handledQid);
      if (pendingAlert?.message) {
        return { additionalContext: pendingAlert.message };
      }
      return {};
    }

    const convState = convId ? getConversationRuntime(dataDir, convId) : null;
    const baselineDirtyByRepo = convId ? loadRepoBaselineSnapshots(dataDir, convId) : null;
    const projectRoot = resolveProjectRootForFiles(convState?.editedFiles || [], baseCwd);
    const projectConfig = loadProjectGateConfig(projectRoot);

    const outcome = classifyVerificationOutcome({
      commandLine: norm.commandLine,
      exitCode: norm.exitCode,
      hasExplicitError: norm.hasExplicitError,
      outputText: norm.toolResultText,
      projectRoot,
      cwd: baseCwd,
      editedFiles: convState?.editedFiles || [],
      baselineDirtyByRepo,
      projectConfig,
      runAntiCheat: config.antiCheatEnabled !== false,
      antiCheatOptions: {
        disabledRules: projectConfig.disabledRules,
        ignorePaths: projectConfig.ignorePaths,
      },
    });

    if (outcome.isVerification && convId) {
      if (outcome.verified) {
        const wsInfo = computeWorkspaceCodeFingerprint(
          projectRoot,
          convState?.editedFiles || [],
          baseCwd,
          null,
          baselineDirtyByRepo,
        );
        recordVerificationResult(dataDir, convId, {
          passed: true,
          genuine: true,
          fakeGreen: false,
          fingerprint: wsInfo.fingerprint,
          command: norm.commandLine,
          category: outcome.category || 'test',
          cwd: projectRoot || baseCwd,
        });
      } else if (outcome.reason === 'background_incomplete') {
        // Antigravity backgrounds commands >10s (always with `exitCode === null`) and never
        // re-fires PostToolUse when they finish. Require `norm.exitCode === null`, reject any
        // already-reconciled taskId, and capture launch-time fingerprint + transcript byte offset
        // so handleStop can reconcile only genuinely new completions with anti-cheat & TOCTOU guards.
        if (adapter.id === 'antigravity' && norm.exitCode === null) {
          const taskId = extractBackgroundTaskId(norm.toolResultText, convId);
          if (taskId) {
            const prevConvDisp = loadDispatchState(dataDir).conversations[convId] || null;
            const alreadyUsed = Array.isArray(prevConvDisp?.reconciledBackgroundTaskIds)
              && prevConvDisp.reconciledBackgroundTaskIds.includes(taskId);
            if (!alreadyUsed) {
              const launchedWsInfo = computeWorkspaceCodeFingerprint(
                projectRoot,
                convState?.editedFiles || [],
                baseCwd,
                null,
                baselineDirtyByRepo,
              );
              const knownTxPath = safeStr(norm.transcriptPath || prevConvDisp?.transcriptPath);
              const txStat =
                knownTxPath && isNotSymlink(knownTxPath) ? safeStat(knownTxPath) : null;
              const liveTxSize = txStat && txStat.isFile() ? txStat.size : 0;
              const preToolOffset =
                prevConvDisp &&
                prevConvDisp.lastPreToolTranscriptOffset !== null &&
                prevConvDisp.lastPreToolTranscriptOffset !== undefined
                  ? Number(prevConvDisp.lastPreToolTranscriptOffset)
                  : null;
              // Prefer the PreToolUse transcript offset snapshot (strictly before command launch)
              // to avoid dropping genuine completions arriving at ~10.05s before PostToolUse starts;
              // fall back to live EOF when PreToolUse did not run.
              const launchedTranscriptOffset =
                preToolOffset !== null
                  ? Math.max(Number(prevConvDisp?.transcriptByteOffset || 0), preToolOffset)
                  : Math.max(Number(prevConvDisp?.transcriptByteOffset || 0), liveTxSize);
              const qidForBg = extractedQid || derivedQid || '';
              try {
                updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
                  const entry = state.conversations[convId] || makeEmpty();
                  if ((entry.reconciledBackgroundTaskIds || []).includes(taskId)) return;
                  if (knownTxPath && !entry.transcriptPath) {
                    entry.transcriptPath = knownTxPath.slice(0, 320);
                  }
                  const filtered = (entry.pendingBackgroundVerifications || []).filter(
                    (item) => item.taskId !== taskId,
                  );
                  filtered.push({
                    taskId,
                    qid: qidForBg,
                    command: norm.commandLine.slice(0, 1024),
                    category: outcome.category || 'test',
                    projectRoot: projectRoot || '',
                    cwd: baseCwd || '',
                    launchedFingerprint: launchedWsInfo.fingerprint || '',
                    launchedWriteSeq: Number(convState?.lastWriteSeq || 0),
                    launchedTranscriptOffset,
                    launchedAtMs: Date.now(),
                  });
                  entry.pendingBackgroundVerifications = filtered.slice(-8);
                  entry.updatedAt = stamp;
                  state.conversations[convId] = entry;
                });
              } catch {
                // Best-effort pending background verification tracking
              }
            }
          }
        }
      } else {
        recordVerificationResult(dataDir, convId, {
          passed: false,
          genuine: false,
          fakeGreen: Boolean(outcome.fakeGreen),
          command: norm.commandLine,
          category: outcome.category || 'test',
          cwd: projectRoot || baseCwd,
        });

        if (outcome.fakeGreen) {
          const alertMsg =
            outcome.reason === 'vacuous_zero_tests'
              ? '[SoberLoop] Verification rejected: test runner exited 0 but executed 0 tests (vacuous_zero_tests).'
              : outcome.reason === 'unconfirmed_or_vacuous_test_output'
                ? '[SoberLoop] Verification rejected: test command produced empty or unconfirmed test execution output (unconfirmed_or_vacuous_test_output).'
                : `[SoberLoop] Verification rejected: detected ${outcome.antiCheatFindings.length} static anti-cheat violation(s).`;
          if (config.feedbackEnabled !== false) {
            enqueueFeedback(dataDir, convId, {
              kind: 'fake_green',
              markdown: `> **SoberLoop Fake-Green Guard**: ${alertMsg}`,
            });
          }
          return { additionalContext: alertMsg };
        }
      }
    }

    const failedCmd = norm.hasExplicitError || (norm.exitCode !== null && norm.exitCode !== 0);
    if (convId) {
      const syncTargetDir = extractGitSyncTargetDir(norm.commandLine, baseCwd);
      if (syncTargetDir) {
        finalizePendingCleanGitSync(dataDir, convId, syncTargetDir, failedCmd);
      } else {
        clearPendingCleanGitSync(dataDir, convId);
        if (!isStrictlyReadOnlyInspectCommand(norm.commandLine) && !outcome.isVerification) {
          markHasExecutedShellOrWrite(dataDir, convId);
        }
      }
    }
    if (failedCmd && convId && config.loopGuardEnabled !== false) {
      const errText =
        safeStr(norm.toolResultText) || `Command failed with exit code ${norm.exitCode ?? 1}`;
      recordErrorOccurrence(dataDir, convId, {
        errorText: errText,
        tool: norm.toolName || 'shell',
        sample: errText,
      });
      const errLoop = evaluateErrorLoop(dataDir, convId, errText, norm.commandLine, {
        threshold: config.repeatErrorThreshold,
      });
      if (errLoop?.looped) {
        const dispatchState = loadDispatchState(dataDir);
        const epochId = dispatchState.conversations[convId]?.epochId || 'epoch-0';
        const rot = evaluateRotHealth(
          { conversationId: convId, epochId },
          {
            dataDir,
            epochId,
            errorLoopResult: errLoop,
            recordNudge: true,
            maxNudgesPerEpoch: config.maxNudgeTier || 2,
          },
        );
        if (config.feedbackEnabled !== false) {
          enqueueFeedback(dataDir, convId, {
            kind: 'error_loop',
            markdown: `> **SoberLoop Loop Alert**: ${errLoop.message}`,
          });
        }
        if (rot.canInjectNudge && rot.guidance) {
          return { additionalContext: rot.guidance };
        }
      }
    }
  }

  return {};
}

function handleHumanPinCommand(dataDir, workspacePath, promptTrimmed) {
  if (!workspacePath) return null;

  const supersedeMatch = /^\/pin\s+supersede\s+(\S+)\s+([\s\S]+)$/i.exec(promptTrimmed);
  if (supersedeMatch) {
    const res = supersedeHumanInvariant(dataDir, workspacePath, supersedeMatch[1], supersedeMatch[2], {
      pinnedBy: 'human',
      supersededBy: 'human',
    });
    return res.ok
      ? `Superseded invariant \`${supersedeMatch[1]}\` -> \`${res.newItem.id}\` (v${res.version}).`
      : null;
  }

  const removeMatch = /^\/pin\s+(?:remove|retire)\s+(\S+)\s*$/i.exec(promptTrimmed);
  if (removeMatch) {
    const res = retireHumanInvariant(dataDir, workspacePath, removeMatch[1], {
      retiredBy: 'human',
    });
    return res.ok ? `Retired invariant \`${removeMatch[1]}\` (v${res.version}).` : null;
  }

  if (/^\/pin(?:\s+list)?\s*$/i.test(promptTrimmed)) {
    return null;
  }

  const addMatch = /^\/pin\s+(?:add\s+)?([\s\S]+)$/i.exec(promptTrimmed);
  if (addMatch && safeStr(addMatch[1])) {
    const res = addHumanInvariant(dataDir, workspacePath, addMatch[1], {
      pinnedBy: 'human',
    });
    if (res.ok && res.added) {
      return `Pinned human invariant \`${res.item.id}\` (v${res.version}): ${truncateText(res.item.text, 100)}`;
    }
    if (res.ok && res.duplicate) {
      return `Invariant already active as \`${res.item.id}\` (v${res.version}).`;
    }
  }

  return null;
}

function handlePreInvocation(adapter, norm, config, dataDir) {
  if (norm.isSubagent) return {};
  if (config.enabled === false) return {};

  const convId = safeStr(norm.conversationId);
  const workspacePath = safeStr(norm.workspacePath || norm.cwd);
  if (convId && workspacePath) {
    ensureRepoBaselineAnchored(dataDir, convId, workspacePath);
  }
  const promptTrimmed = safeStr(norm.userPrompt);
  const promptHash = promptTrimmed ? computeShortHash(promptTrimmed, 16) : '';
  const nowMs = Date.now();

  const dispatchBefore = loadDispatchState(dataDir);
  const prevConv = (convId && dispatchBefore.conversations[convId]) || null;

  // Incremental byte-offset tail read on Antigravity to detect context watermark & silent compaction
  let tailResult = null;
  let silentCompactionDetected = false;
  let latestContextTokens = 0;

  if (
    adapter.id === 'antigravity' &&
    norm.transcriptPath &&
    typeof adapter.readTranscriptIncremental === 'function'
  ) {
    tailResult = adapter.readTranscriptIncremental(
      norm.transcriptPath,
      prevConv?.transcriptByteOffset || 0,
      {
        selfConversationId: convId,
        prevState: prevConv?.transcriptState || undefined,
      },
    );

    if (tailResult?.ok) {
      if (tailResult.isSubagent) {
        if (convId) {
          updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
            const entry = state.conversations[convId] || makeEmpty();
            entry.transcriptByteOffset = tailResult.nextByteOffset;
            entry.transcriptState = {
              hasAnyUserInput: Boolean(tailResult.hasAnyUserInput),
              isSubagent: true,
              parentSessionId: safeStr(tailResult.parentSessionId),
              peakContextTokens: tailResult.peakContextTokens || 0,
              recentContextTokens: tailResult.recentContextTokens || [],
            };
            entry.updatedAt = stamp;
            state.conversations[convId] = entry;
          });
        }
        return {};
      }
      silentCompactionDetected = Boolean(tailResult.silentCompactionDetected);
      latestContextTokens = tailResult.latestContextTokens || 0;
    }
  }

  // Multi-level human input deduplication (especially for Antigravity PreInvocation,
  // which fires on every model step and Stop-hook continuation with the SAME lastUserInput
  // and an increasing initialNumSteps while appending 0 new USER_INPUT entries to transcript.jsonl).
  let isDuplicate = false;
  if (prevConv) {
    if (norm.invocationKey && prevConv.lastInvocationKeys.includes(norm.invocationKey)) {
      // Level 1: exact invocationKey match
      isDuplicate = true;
    } else if (
      adapter.id === 'antigravity' &&
      tailResult?.ok &&
      Number(tailResult.newUserInputCount || 0) === 0 &&
      promptHash &&
      promptHash === prevConv.lastPromptHash
    ) {
      // Level 2 (Antigravity transcript truth): 0 new USER_INPUT lines + same lastUserInput
      // => mid-turn step or Stop-hook continuation, NEVER a new human turn
      isDuplicate = true;
    } else if (
      adapter.id === 'antigravity' &&
      !tailResult?.ok &&
      !norm.invocationKey &&
      promptHash &&
      promptHash === prevConv.lastPromptHash
    ) {
      // Level 3 (Antigravity without transcript): same lastUserInput without new turn key
      isDuplicate = true;
    } else if (
      !norm.invocationKey &&
      promptHash &&
      promptHash === prevConv.lastPromptHash &&
      nowMs - (prevConv.lastPromptAtMs || 0) < PROMPT_BURST_DEDUPE_MS
    ) {
      // Level 4: rapid identical prompt burst without invocationKey
      isDuplicate = true;
    } else if (
      adapter.id === 'antigravity' &&
      tailResult?.ok &&
      tailResult.bytesRead === 0 &&
      promptHash &&
      promptHash === prevConv.lastPromptHash
    ) {
      // Level 5: zero new transcript bytes with unchanged prompt hash
      isDuplicate = true;
    }
  }

  // Only a non-duplicate invocation carrying a real non-empty human prompt starts a new epoch.
  // Stop-hook continuations / system resumes on Antigravity fire PreInvocation with empty prompt
  // and MUST NOT reset `stopBlocksInEpoch` or `lastNudgedFingerprint` (prevents infinite stop loops).
  const isGenuineNewHumanTurn = !isDuplicate && Boolean(promptTrimmed);

  // Persist epoch advancement, transcript cursor, and compaction/watermark updates
  let activeConvDispatch = prevConv;
  if (convId) {
    activeConvDispatch = updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
      const entry = state.conversations[convId] || makeEmpty();
      if (norm.transcriptPath) {
        entry.transcriptPath = norm.transcriptPath.slice(0, 320);
      }
      if (tailResult?.ok) {
        entry.transcriptByteOffset = tailResult.nextByteOffset;
        entry.transcriptState = {
          hasAnyUserInput: Boolean(tailResult.hasAnyUserInput),
          isSubagent: Boolean(tailResult.isSubagent),
          parentSessionId: safeStr(tailResult.parentSessionId),
          peakContextTokens: tailResult.peakContextTokens || 0,
          recentContextTokens: tailResult.recentContextTokens || [],
        };
      }
      if (isGenuineNewHumanTurn) {
        entry.epochCounter += 1;
        entry.epochId = `epoch-${entry.epochCounter}`;
        entry.stopBlocksInEpoch = 0;
        entry.lastPreToolTranscriptOffset = null;
        if (norm.invocationKey) {
          entry.lastInvocationKeys = [...entry.lastInvocationKeys, norm.invocationKey].slice(-16);
        }
        if (promptHash) {
          entry.lastPromptHash = promptHash;
          entry.lastPromptAtMs = nowMs;
        }
      }
      entry.updatedAt = stamp;
      state.conversations[convId] = entry;
      return entry;
    });

    if (silentCompactionDetected || latestContextTokens > 0) {
      updateRuntimeState(dataDir, (rt, stamp) => {
        const c = rt.conversations[convId] || {
          conversationId: convId,
          cwd: workspacePath,
          workspaceHash: workspacePath ? computeWorkspaceHash(workspacePath) : '',
          editedFiles: [],
          lastEditAt: '',
          lastVerifiedFingerprint: '',
          lastVerifiedCommand: '',
          lastVerifiedAt: '',
          lastVerifiedCategory: '',
          lastNudgedFingerprint: '',
          lastNudgeTier: 0,
          lastNudgedAt: '',
          lastWriteSeq: 0,
          lastValidTestSeq: 0,
          errorHistory: [],
          fileHashRing: Object.create(null),
          baselineHeadByRepo: {},
          contextWatermark: 0,
          compactionEpoch: 0,
          isSubagent: false,
          updatedAt: stamp,
        };
        if (silentCompactionDetected) {
          c.compactionEpoch = (c.compactionEpoch || 0) + 1;
        }
        if (latestContextTokens > 0) {
          c.contextWatermark = Math.max(c.contextWatermark || 0, latestContextTokens);
        }
        c.updatedAt = stamp;
        rt.conversations[convId] = c;
      });
    }
  }

  // Mechanical persistence for explicit human `/pin ...` input
  let pinNotice = '';
  if (isGenuineNewHumanTurn && /^\/pin(?:\s+|$)/i.test(promptTrimmed)) {
    pinNotice = handleHumanPinCommand(dataDir, workspacePath, promptTrimmed) || '';
  }

  // Hosts whose PreInvocation/beforeSubmitPrompt hook cannot inject context (e.g. Cursor)
  // must NOT mutate lastInjectedInvariantVersion or emit unusable context blocks.
  if (adapter.capabilities?.humanInputPinning === 'session-start-only') {
    return {};
  }

  const contextParts = [];

  // Antigravity has no native SessionStart hook; consume pending Clean Relay v2 handoff
  // on the main session's PreInvocation (fast lock-free peek first).
  let lastInjectedInvariantVersion = activeConvDispatch?.lastInjectedInvariantVersion || 0;
  let lastInjectedCompactionEpoch = activeConvDispatch?.lastInjectedCompactionEpoch || 0;
  if (
    adapter.id === 'antigravity' &&
    workspacePath &&
    config.handoffAutoInject !== false &&
    peekPendingHandoff(dataDir, workspacePath)
  ) {
    const handoff = consumePendingHandoffForSession(
      dataDir,
      workspacePath,
      convId || 'session-main',
      {
        isSubagent: false,
        hookPayload: norm.raw,
        seedRuntimeState: true,
      },
    );
    if (handoff?.consumed && handoff.injectionBlock) {
      contextParts.push(handoff.injectionBlock);
      const invVer = Number(handoff.record?.payload?.invariantsVersion || 0);
      if (convId && invVer > 0) {
        lastInjectedInvariantVersion = Math.max(lastInjectedInvariantVersion, invVer);
        updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
          const entry = state.conversations[convId] || makeEmpty();
          entry.lastInjectedInvariantVersion = Math.max(entry.lastInjectedInvariantVersion, invVer);
          entry.updatedAt = stamp;
          state.conversations[convId] = entry;
        });
      }
    }
  }

  const rtConv = convId ? getConversationRuntime(dataDir, convId) : null;
  const compactionEpoch = rtConv?.compactionEpoch || 0;
  const epochId = activeConvDispatch?.epochId || 'epoch-0';

  const rotHealth = evaluateRotHealth(
    {
      conversationId: convId,
      epochId,
      contextTokens: latestContextTokens || rtConv?.contextWatermark || 0,
      compactionEpoch,
      errorHistory: rtConv?.errorHistory || [],
    },
    {
      dataDir,
      epochId,
      contextWatermarkWarn: config.contextWatermarkWarn,
      maxNudgesPerEpoch: config.maxNudgeTier || 2,
    },
  );

  let triggerReason = 'invariants_changed';
  if (silentCompactionDetected || compactionEpoch > lastInjectedCompactionEpoch) {
    triggerReason = 'post_compaction';
  } else if (rotHealth.level === 'RED' || rotHealth.level === 'ORANGE') {
    triggerReason = 'rot_alert';
  } else if (lastInjectedInvariantVersion === 0) {
    triggerReason = 'session_start';
  }

  // KV-cache-safe delta-only invariant injection (returns null on routine unchanged turns)
  const invInjection = workspacePath
    ? computeDeltaInvariantInjection(
        dataDir,
        workspacePath,
        {
          lastInjectedInvariantVersion,
          lastInjectedCompactionEpoch,
          compactionEpoch,
        },
        triggerReason,
      )
    : null;

  if (invInjection && convId) {
    updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
      const entry = state.conversations[convId] || makeEmpty();
      entry.lastInjectedInvariantVersion = invInjection.nextState.lastInjectedInvariantVersion;
      entry.lastInjectedCompactionEpoch = invInjection.nextState.lastInjectedCompactionEpoch;
      entry.updatedAt = stamp;
      state.conversations[convId] = entry;
    });
  }

  if (invInjection?.text) {
    contextParts.push(invInjection.text);
  }
  const hasBehavioralLoop = Boolean(
    rotHealth.isBehavioralLoop ||
      rotHealth.signals?.hasOscillation ||
      rotHealth.signals?.hasErrorLoop ||
      rotHealth.signals?.antiCheatCount > 0,
  );
  // Only inject an LLM corrective nudge on genuine new turns when a REAL behavioral loop is active
  // (never spam systemMessage on mid-turn tool steps or pure high-context-token chats).
  if (isGenuineNewHumanTurn && hasBehavioralLoop && rotHealth.level === 'RED' && rotHealth.canInjectNudge) {
    const recordedRot = evaluateRotHealth(
      {
        conversationId: convId,
        epochId,
        contextTokens: latestContextTokens || rtConv?.contextWatermark || 0,
        compactionEpoch,
        errorHistory: rtConv?.errorHistory || [],
      },
      {
        dataDir,
        epochId,
        recordNudge: true,
        contextWatermarkWarn: config.contextWatermarkWarn,
        maxNudgesPerEpoch: config.maxNudgeTier || 2,
      },
    );
    if (recordedRot.guidance) {
      contextParts.push(recordedRot.guidance);
    }
  }

  // Antigravity 0-token user_markdown notifications (only main session, never spamming)
  const mdParts = [];
  if (adapter.capabilities?.zeroTokenInlineFeedback === 'native' && config.feedbackEnabled !== false) {
    if (pinNotice) {
      mdParts.push(`> **SoberLoop /pin**: ${pinNotice}`);
    }
    if (silentCompactionDetected) {
      mdParts.push(
        `> **SoberLoop Compaction Watch**: silent context drop detected (${tailResult?.compactionDrop?.previousTokens || '?'} -> ${tailResult?.compactionDrop?.currentTokens || '?'} tok); invariants re-anchored.`,
      );
    }
    const rotAlertKey = hasBehavioralLoop ? epochId : `ctx-${compactionEpoch}-${rotHealth.level}`;
    const alreadyAlerted = activeConvDispatch?.lastRotAlertEpoch === rotAlertKey;
    if (
      isGenuineNewHumanTurn &&
      !alreadyAlerted &&
      (rotHealth.level === 'ORANGE' || rotHealth.level === 'RED') &&
      rotHealth.guidance
    ) {
      mdParts.push(`> **SoberLoop Health (${rotHealth.level})**: ${rotHealth.guidance}`);
      if (convId) {
        updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
          const entry = state.conversations[convId] || makeEmpty();
          entry.lastRotAlertEpoch = rotAlertKey;
          entry.updatedAt = stamp;
          state.conversations[convId] = entry;
        });
      }
    }
    // Drain any feedback enqueued during the previous turn's Stop (e.g., non-blocking unverified reminder)
    if (isGenuineNewHumanTurn && convId) {
      const queuedFeedback = drainFeedback(dataDir, convId);
      if (Array.isArray(queuedFeedback) && queuedFeedback.length > 0) {
        const seenMd = new Set(mdParts);
        for (const item of queuedFeedback) {
          const md = safeStr(item?.markdown || item?.message);
          if (!md || seenMd.has(md)) continue;
          seenMd.add(md);
          mdParts.push(md);
        }
      }
    }
  }

  const decision = {};
  if (contextParts.length > 0) {
    decision.additionalContext = contextParts.join('\n\n');
  }
  if (mdParts.length > 0) {
    decision.userMarkdown = mdParts.join('\n');
  }
  return decision;
}

function handlePostInvocation(adapter, norm, config, dataDir) {
  if (adapter.capabilities?.zeroTokenInlineFeedback !== 'native') return {};
  if (norm.isSubagent) return {};
  if (config.enabled === false || config.feedbackEnabled === false) return {};

  const convId = safeStr(norm.conversationId);
  if (!convId) return {};

  const items = drainFeedback(dataDir, convId);
  if (!Array.isArray(items) || items.length === 0) return {};

  const lines = [];
  const seen = new Set();
  for (const item of items) {
    const md = safeStr(item?.markdown || item?.message);
    if (!md || seen.has(md)) continue;
    seen.add(md);
    lines.push(md);
  }

  if (lines.length === 0) return {};
  return { userMarkdown: lines.join('\n') };
}

function handlePreCompact(_adapter, norm, config, dataDir) {
  if (norm.isSubagent) return {};
  if (config.enabled === false) return {};

  const convId = safeStr(norm.conversationId);
  if (!convId || !isSafeKey(convId)) return {};

  const workspacePath = safeStr(norm.workspacePath || norm.cwd);
  updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || {
      conversationId: convId,
      cwd: workspacePath,
      workspaceHash: workspacePath ? computeWorkspaceHash(workspacePath) : '',
      editedFiles: [],
      lastEditAt: '',
      lastVerifiedFingerprint: '',
      lastVerifiedCommand: '',
      lastVerifiedAt: '',
      lastVerifiedCategory: '',
      lastNudgedFingerprint: '',
      lastNudgeTier: 0,
      lastNudgedAt: '',
      lastWriteSeq: 0,
      lastValidTestSeq: 0,
      errorHistory: [],
      fileHashRing: Object.create(null),
      baselineHeadByRepo: {},
      contextWatermark: 0,
      compactionEpoch: 0,
      isSubagent: false,
      updatedAt: stamp,
    };
    conv.compactionEpoch = (conv.compactionEpoch || 0) + 1;
    conv.updatedAt = stamp;
    state.conversations[convId] = conv;
  });

  return {};
}

function handleSessionStart(_adapter, norm, config, dataDir) {
  if (norm.isSubagent) return {};
  if (config.enabled === false) return {};

  const convId = safeStr(norm.conversationId);
  const workspacePath = safeStr(norm.workspacePath || norm.cwd);
  if (!workspacePath) return {};
  if (convId) {
    ensureRepoBaselineAnchored(dataDir, convId, workspacePath);
  }

  // 0. Post-compaction SessionStart (e.g. Codex `SessionStart` with `source: "compact"`):
  // advance compactionEpoch and re-anchor workspace invariants via `post_compaction`.
  if (norm.isCompactionEvent) {
    let nextCompactionEpoch = 1;
    if (convId && isSafeKey(convId)) {
      nextCompactionEpoch = updateRuntimeState(dataDir, (state, stamp) => {
        const conv = state.conversations[convId] || {
          conversationId: convId,
          cwd: workspacePath,
          workspaceHash: workspacePath ? computeWorkspaceHash(workspacePath) : '',
          editedFiles: [],
          lastEditAt: '',
          lastVerifiedFingerprint: '',
          lastVerifiedCommand: '',
          lastVerifiedAt: '',
          lastVerifiedCategory: '',
          lastNudgedFingerprint: '',
          lastNudgeTier: 0,
          lastNudgedAt: '',
          lastWriteSeq: 0,
          lastValidTestSeq: 0,
          errorHistory: [],
          fileHashRing: Object.create(null),
          baselineHeadByRepo: {},
          contextWatermark: 0,
          compactionEpoch: 0,
          isSubagent: false,
          updatedAt: stamp,
        };
        conv.compactionEpoch = (conv.compactionEpoch || 0) + 1;
        conv.updatedAt = stamp;
        state.conversations[convId] = conv;
        return conv.compactionEpoch;
      });
    }

    const prevDispatch = convId ? loadDispatchState(dataDir).conversations[convId] : null;
    const invInjection = computeDeltaInvariantInjection(
      dataDir,
      workspacePath,
      {
        lastInjectedInvariantVersion: prevDispatch?.lastInjectedInvariantVersion || 0,
        lastInjectedCompactionEpoch: prevDispatch?.lastInjectedCompactionEpoch || 0,
        compactionEpoch: nextCompactionEpoch,
      },
      'post_compaction',
    );
    if (invInjection?.text) {
      if (convId) {
        updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
          const entry = state.conversations[convId] || makeEmpty();
          entry.lastInjectedInvariantVersion = invInjection.nextState.lastInjectedInvariantVersion;
          entry.lastInjectedCompactionEpoch = invInjection.nextState.lastInjectedCompactionEpoch;
          entry.updatedAt = stamp;
          state.conversations[convId] = entry;
        });
      }
      return { additionalContext: invInjection.text };
    }
    return {};
  }

  // 1. Consume pending Clean Relay v2 handoff if available
  if (config.handoffAutoInject !== false) {
    const handoff = consumePendingHandoffForSession(
      dataDir,
      workspacePath,
      convId || 'session-main',
      {
        isSubagent: norm.isSubagent,
        hookPayload: norm.raw,
        seedRuntimeState: true,
      },
    );
    if (handoff?.consumed && handoff.injectionBlock) {
      const invVer = Number(handoff.record?.payload?.invariantsVersion || 0);
      if (convId && invVer > 0) {
        updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
          const entry = state.conversations[convId] || makeEmpty();
          entry.lastInjectedInvariantVersion = Math.max(entry.lastInjectedInvariantVersion, invVer);
          entry.updatedAt = stamp;
          state.conversations[convId] = entry;
        });
      }
      return { additionalContext: handoff.injectionBlock };
    }
  }

  // 2. Otherwise inject initial workspace invariants if pinned
  const invInjection = computeDeltaInvariantInjection(
    dataDir,
    workspacePath,
    {
      lastInjectedInvariantVersion: 0,
      lastInjectedCompactionEpoch: 0,
      compactionEpoch: 0,
    },
    'session_start',
  );
  if (invInjection?.text) {
    if (convId) {
      updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
        const entry = state.conversations[convId] || makeEmpty();
        entry.lastInjectedInvariantVersion = invInjection.nextState.lastInjectedInvariantVersion;
        entry.lastInjectedCompactionEpoch = invInjection.nextState.lastInjectedCompactionEpoch;
        entry.updatedAt = stamp;
        state.conversations[convId] = entry;
      });
    }
    return { additionalContext: invInjection.text };
  }

  return {};
}

function syncColdSessionShard(adapter, norm, convState, verdict, lastAssistantText, dataDir) {
  const convId = safeStr(norm.conversationId);
  if (!convId || !isSafeKey(convId)) return;

  const existing = loadSessionShard(dataDir, convId) || {};
  const { baselineDirtyByRepo: _omitBaseline, ...restExisting } = existing;
  const workspacePath = safeStr(verdict.projectRoot || norm.workspacePath || norm.cwd || convState?.cwd || existing.workspacePath);
  const existingTurns = Array.isArray(existing.turns) ? existing.turns : [];

  saveSessionShard(dataDir, convId, {
    ...restExisting,
    host: adapter.id,
    workspacePath,
    workspaceHash: workspacePath ? computeWorkspaceHash(workspacePath) : safeStr(existing.workspaceHash),
    cwd: safeStr(norm.cwd || convState?.cwd || existing.cwd),
    transcriptPath: safeStr(norm.transcriptPath || existing.transcriptPath),
    editedFiles: Array.isArray(convState?.editedFiles) ? convState.editedFiles : existing.editedFiles || [],
    lastVerifiedFingerprint: safeStr(convState?.lastVerifiedFingerprint || existing.lastVerifiedFingerprint),
    lastVerifiedCommand: safeStr(convState?.lastVerifiedCommand || existing.lastVerifiedCommand),
    lastVerifiedAt: safeStr(convState?.lastVerifiedAt || existing.lastVerifiedAt),
    contextWatermark: Math.max(Number(convState?.contextWatermark || 0), Number(existing.contextWatermark || 0)),
    compactionEpoch: Math.max(Number(convState?.compactionEpoch || 0), Number(existing.compactionEpoch || 0)),
    lastStopReasonCode: verdict.reasonCode,
    lastAssistantExcerpt: lastAssistantText ? truncateText(lastAssistantText, 400) : safeStr(existing.lastAssistantExcerpt),
    turns: existingTurns,
    turnCount: existingTurns.length || Number(existing.turnCount || 0),
    syncedAt: nowIso(),
  });
}

function reconcileAntigravityBackgroundVerifications(
  adapter,
  norm,
  config,
  dataDir,
  convId,
  convDispatch,
  baselineDirtyByRepo,
) {
  if (adapter.id !== 'antigravity' || !convId || !isSafeKey(convId)) return false;
  const pendingList = Array.isArray(convDispatch?.pendingBackgroundVerifications)
    ? convDispatch.pendingBackgroundVerifications
    : [];
  if (pendingList.length === 0) return false;

  const alreadyReconciled = new Set(
    Array.isArray(convDispatch?.reconciledBackgroundTaskIds)
      ? convDispatch.reconciledBackgroundTaskIds
      : [],
  );
  const resolvedIds = new Set();
  const remaining = [];
  for (const pending of pendingList) {
    if (!pending || !pending.taskId) continue;
    if (alreadyReconciled.has(pending.taskId)) {
      resolvedIds.add(pending.taskId);
      continue;
    }
    if (pending.qid && hasHandledQid(dataDir, pending.qid)) {
      // Already classified & recorded directly by bin/fold-run.mjs upon completion
      resolvedIds.add(pending.taskId);
      continue;
    }
    remaining.push(pending);
  }

  let reconciledAny = false;
  const txPath = safeStr(norm.transcriptPath || convDispatch?.transcriptPath);
  if (
    remaining.length > 0 &&
    txPath &&
    typeof adapter.readBackgroundTaskCompletions === 'function'
  ) {
    const minOffsetByTaskId = Object.create(null);
    for (const p of remaining) {
      minOffsetByTaskId[p.taskId] = Number(p.launchedTranscriptOffset || 0);
    }
    const completions = adapter.readBackgroundTaskCompletions(
      txPath,
      remaining.map((p) => p.taskId),
      { minOffsetByTaskId },
    );
    for (const pending of remaining) {
      const comp = completions[pending.taskId];
      if (!comp) continue;
      resolvedIds.add(pending.taskId);
      if (comp.status === 'canceled') continue;
      if (comp.status !== 'finished') continue;

      const convNow = getConversationRuntime(dataDir, convId);
      const liveCwd = pending.cwd || norm.cwd || norm.workspacePath || convNow?.cwd || '';
      const liveProjectRoot = resolveProjectRootForFiles(convNow?.editedFiles || [], liveCwd);
      const projectConfig = loadProjectGateConfig(liveProjectRoot);

      const bgOutcome = classifyVerificationOutcome({
        commandLine: pending.command,
        exitCode: comp.exitCode,
        // A finished Antigravity background task MUST carry a verified host exit code 0;
        // null/unparseable exit codes (e.g. `Command timed out.`) ALWAYS fail closed.
        hasExplicitError: comp.exitCode !== 0,
        timedOut: /^\s*Command timed out\b/im.test(comp.outputText || ''),
        outputText: comp.outputText,
        projectRoot: liveProjectRoot,
        cwd: liveCwd,
        editedFiles: convNow?.editedFiles || [],
        baselineDirtyByRepo,
        projectConfig,
        runAntiCheat: config.antiCheatEnabled !== false,
        antiCheatOptions: {
          disabledRules: projectConfig.disabledRules,
          ignorePaths: projectConfig.ignorePaths,
        },
      });

      if (!bgOutcome.isVerification) continue;

      if (bgOutcome.verified) {
        const liveWsInfo = computeWorkspaceCodeFingerprint(
          liveProjectRoot,
          convNow?.editedFiles || [],
          liveCwd,
          null,
          baselineDirtyByRepo,
        );
        const liveWriteSeq = Number(convNow?.lastWriteSeq || 0);
        const sameProjectRoot =
          !pending.projectRoot ||
          !liveProjectRoot ||
          normalizedRealRepoKey(pending.projectRoot) === normalizedRealRepoKey(liveProjectRoot);
        const workspaceUnchanged =
          sameProjectRoot &&
          liveWriteSeq <= pending.launchedWriteSeq &&
          liveWsInfo.fingerprint === pending.launchedFingerprint;

        if (workspaceUnchanged) {
          recordVerificationResult(dataDir, convId, {
            passed: true,
            genuine: true,
            fakeGreen: false,
            fingerprint: liveWsInfo.fingerprint,
            command: pending.command,
            category: bgOutcome.category || pending.category || 'test',
            cwd: liveProjectRoot || liveCwd,
          });
          reconciledAny = true;
        }
      } else {
        recordVerificationResult(dataDir, convId, {
          passed: false,
          genuine: false,
          fakeGreen: Boolean(bgOutcome.fakeGreen),
          command: pending.command,
          category: bgOutcome.category || pending.category || 'test',
          cwd: liveProjectRoot || liveCwd,
        });
        reconciledAny = true;
      }
    }
  }

  if (resolvedIds.size > 0) {
    try {
      updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
        const entry = state.conversations[convId] || makeEmpty();
        if (txPath && !entry.transcriptPath) {
          entry.transcriptPath = txPath.slice(0, 320);
        }
        entry.pendingBackgroundVerifications = (entry.pendingBackgroundVerifications || []).filter(
          (item) => !resolvedIds.has(item.taskId),
        );
        const mergedReconciled = [
          ...(entry.reconciledBackgroundTaskIds || []),
          ...Array.from(resolvedIds),
        ];
        entry.reconciledBackgroundTaskIds = mergedReconciled.slice(-64);
        entry.updatedAt = stamp;
        state.conversations[convId] = entry;
      });
    } catch {
      // Best-effort cleanup of resolved background verifications
    }
  }

  return reconciledAny;
}

function handleStop(adapter, norm, config, dataDir) {
  // 1. Subagents bypass stop verification gate and shard sync
  if (norm.isSubagent) return {};
  if (config.enabled === false) return {};

  const convId = safeStr(norm.conversationId);
  const baselineDirtyByRepo = convId ? loadRepoBaselineSnapshots(dataDir, convId) : null;
  const dispatchState = loadDispatchState(dataDir);
  const convDispatch = (convId && dispatchState.conversations[convId]) || null;

  // 1b. Reconcile any >10s backgrounded Antigravity verification tasks from transcript SYSTEM_MESSAGE
  reconcileAntigravityBackgroundVerifications(
    adapter,
    norm,
    config,
    dataDir,
    convId,
    convDispatch,
    baselineDirtyByRepo,
  );

  const convState = convId ? getConversationRuntime(dataDir, convId) : null;
  const lastAssistantText = extractLastAssistantText(norm);

  // 2. Evaluate anti-fake-green Stop verification gate FIRST
  const verdict = evaluateStopGate({
    host: adapter.id,
    config,
    convState,
    baselineDirtyByRepo,
    cwd: norm.cwd,
    workspacePath: norm.workspacePath,
    isSubagent: norm.isSubagent,
    continuationActive: norm.continuationActive,
    fullyIdle: norm.fullyIdle,
    terminationReason: norm.terminationReason,
    lastAssistantText,
    epochId: convDispatch?.epochId || 'epoch-0',
    stopBlocksInEpoch: convDispatch?.stopBlocksInEpoch || 0,
  });

  if (verdict.decision === 'block' || verdict.shouldContinue) {
    if (convId) {
      recordStopDecision(dataDir, convId, {
        action: 'block',
        fingerprint: verdict.nudgeFingerprint || verdict.currentFingerprint,
      });
      if (verdict.antiCheatFindings && verdict.antiCheatFindings.length > 0) {
        updateRuntimeState(dataDir, (rt) => {
          rt.totals.totalFakeGreenBlocks += 1;
        });
      }
      updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
        const entry = state.conversations[convId] || makeEmpty();
        entry.stopBlocksInEpoch = (entry.stopBlocksInEpoch || 0) + 1;
        entry.updatedAt = stamp;
        state.conversations[convId] = entry;
      });
    }
    // Short-circuit: skip cold shard sync when blocking stop to minimize latency
    return {
      action: 'block',
      shouldContinue: true,
      reason: verdict.reason,
    };
  }

  // 2b. Non-blocking Stop warning (`anti-cheat-only` mode on Antigravity):
  // never force-continue or swallow the agent's reply; queue a one-time 0-token reminder per fingerprint.
  if (verdict.action === 'warn') {
    if (convId) {
      recordStopDecision(dataDir, convId, {
        action: 'warn',
        fingerprint: verdict.nudgeFingerprint || verdict.currentFingerprint,
      });
      if (
        adapter.capabilities?.zeroTokenInlineFeedback === 'native' &&
        config.feedbackEnabled !== false &&
        verdict.warningMarkdown
      ) {
        enqueueFeedback(dataDir, convId, {
          kind: 'unverified_warn',
          markdown: verdict.warningMarkdown,
        });
      }
      try {
        syncColdSessionShard(adapter, norm, convState, verdict, lastAssistantText, dataDir);
      } catch {
        // Cold shard sync failure must never block graceful stop
      }
    }
    return { action: 'allow' };
  }

  // 3. Stop allowed -> record allow and perform incremental cold session shard sync
  if (convId) {
    recordStopDecision(dataDir, convId, { action: 'allow' });
    try {
      syncColdSessionShard(adapter, norm, convState, verdict, lastAssistantText, dataDir);
    } catch {
      // Cold shard sync failure must never block graceful stop
    }
  }

  return { action: 'allow' };
}

/**
 * Dispatch a single normalized hook event for the specified host adapter.
 *
 * @param {{ host: string, event: string, payload?: object, dataDir?: string }} params
 */
export function dispatchHookEvent({ host, event, payload = {}, dataDir = '' }) {
  const adapter = getAdapter(host);
  if (!adapter) return {};

  const norm = adapter.normalizeHookPayload(event, payload);
  const canonicalEvent = norm.event || safeStr(event).toLowerCase();
  const resolvedDataDir = resolveDefaultDataDir(dataDir);
  const config = loadConfig(resolvedDataDir);

  let decision = {};
  switch (canonicalEvent) {
    case 'pre-tool':
      decision = handlePreTool(adapter, norm, config, resolvedDataDir);
      break;
    case 'post-tool':
      decision = handlePostTool(adapter, norm, config, resolvedDataDir);
      break;
    case 'pre-invocation':
      decision = handlePreInvocation(adapter, norm, config, resolvedDataDir);
      break;
    case 'post-invocation':
      decision = handlePostInvocation(adapter, norm, config, resolvedDataDir);
      break;
    case 'pre-compact':
      decision = handlePreCompact(adapter, norm, config, resolvedDataDir);
      break;
    case 'session-start':
      decision = handleSessionStart(adapter, norm, config, resolvedDataDir);
      break;
    case 'stop':
      decision = handleStop(adapter, norm, config, resolvedDataDir);
      break;
    default:
      decision = {};
      break;
  }

  return adapter.formatHookResponse(canonicalEvent, decision);
}

async function main() {
  try {
    const cli = parseCliArgs(process.argv.slice(2));
    const rawPayload = await readStdinJson({ fallback: {} });
    const response = dispatchHookEvent({
      host: cli.host,
      event: cli.event,
      payload: rawPayload && typeof rawPayload === 'object' ? rawPayload : {},
      dataDir: cli.dataDir,
    });
    process.stdout.write(`${JSON.stringify(response || {})}\n`);
  } catch {
    // Fail-safe: never stall or crash host hook loop
    process.stdout.write('{}\n');
  }
  process.exit(0);
}

function normalizeEntryPath(p) {
  let resolved = resolve(p);
  try {
    resolved = typeof realpathSync.native === 'function' ? realpathSync.native(resolved) : realpathSync(resolved);
  } catch {
    // Keep resolved path when target cannot be realpathed
  }
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

if (process.argv[1] && normalizeEntryPath(process.argv[1]) === normalizeEntryPath(__filename)) {
  main();
}
