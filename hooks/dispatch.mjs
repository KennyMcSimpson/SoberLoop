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

import { createHash, randomBytes } from 'node:crypto';
import { closeSync, openSync, readFileSync, readSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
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
  getGitRepoRootSync,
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
  getSiblingSessionFileHashes,
  loadConfig,
  loadRepoBaselineSnapshots,
  loadSessionShard,
  peekPendingHandoff,
  pruneConversationFileHashRing,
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
const REMOTE_SHELL_HEADS = new Set(['ssh', 'scp', 'sftp']);
const REMOTE_SHELL_LOCAL_EXEC_RE =
  /(?:proxycommand|localcommand|permitlocalcommand|proxyjump|remotecommand|knownhostscommand)/i;
const SHELL_BENIGN_OUTPUT_HEADS = new Set([
  ...SHELL_READONLY_INSPECT_HEADS,
  'echo',
  'printf',
  'write-host',
  'write-output',
  'select-string',
  'findstr',
]);
const GIT_HISTORY_INSPECT_SUBCOMMANDS = new Set([
  'status',
  'diff',
  'log',
  'show',
  'rev-parse',
  'ls-files',
  'describe',
  'blame',
  'shortlog',
  'grep',
  'cat-file',
  'check-ignore',
  'for-each-ref',
  'name-rev',
  'ls-remote',
  'branch',
  'tag',
  'remote',
]);
const GIT_HISTORY_INDEX_SUBCOMMANDS = new Set(['add', 'rm', 'mv']);
const GIT_OR_DOTGIT_MENTION_RE = /\bgit(?:\.exe)?\b|\.git(?:[\\/"'\s;=|&)]|$)/i;
const GIT_SAFE_LONG_GLOBAL_FLAGS = new Set(['--no-pager', '--no-optional-locks', '--no-advice']);
const SHELL_WRITE_OR_MUTATE_FLAGS = new Set([
  '-i',
  '--in-place',
  '-w',
  '--write',
  '-o',
  '--output',
  '--output-file',
  '--ext-diff',
  '--textconv',
  '--exec-path',
  '--git-dir',
  '--work-tree',
  '--config-env',
  '--upload-pack',
  '--receive-pack',
  '--exec',
]);

function isSafeGitGlobalFlag(tok) {
  if (tok === '-P') return true;
  return GIT_SAFE_LONG_GLOBAL_FLAGS.has(String(tok ?? '').toLowerCase());
}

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
      if (!isSafeGitGlobalFlag(tokens[idx])) {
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

function recordGitHistoryTouchedRepos(dataDir, convId, repoRoots) {
  if (!convId || !isSafeKey(convId) || !Array.isArray(repoRoots) || repoRoots.length === 0) return;
  const cleanRoots = [];
  const seen = new Set();
  for (const r of repoRoots) {
    const key = normalizedRealRepoKey(r);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    cleanRoots.push(key);
  }
  if (cleanRoots.length === 0) return;
  try {
    const prevList = loadDispatchState(dataDir).conversations[convId]?.gitHistoryTouchedRepos || [];
    const prevSet = new Set(prevList);
    if (cleanRoots.every((r) => prevSet.has(r))) return;
    updateDispatchState(dataDir, (state, stamp, makeEmpty) => {
      const entry = state.conversations[convId] || makeEmpty();
      const merged = [...(entry.gitHistoryTouchedRepos || [])];
      for (const r of cleanRoots) {
        if (!merged.includes(r)) merged.push(r);
      }
      entry.gitHistoryTouchedRepos = merged.slice(-16);
      entry.updatedAt = stamp;
      state.conversations[convId] = entry;
    });
  } catch {
    // Best-effort git history attribution tracking
  }
}

function isWindowsTrailingSlashBeforeQuote(str, quoteOpenIdx, backslashIdx) {
  if (backslashIdx < 0 || str[backslashIdx] !== '\\' || str[backslashIdx + 1] !== '"') {
    return false;
  }
  const inner = str.slice(quoteOpenIdx + 1, backslashIdx + 1);
  if (!/^(?:[A-Za-z]:\\|\\\\)/.test(inner)) return false;
  const nextCh = str[backslashIdx + 2];
  return nextCh === undefined || /[\s;&|)}]/.test(nextCh);
}

function deobfuscateShellForGitMatch(raw) {
  if (typeof raw !== 'string' || !raw) return '';
  let s = raw;
  for (let pass = 0; pass < 4; pass += 1) {
    const next = s
      .replace(/(^|[\s;&|({/])(["'])\2([A-Za-z0-9._-])/g, '$1$3')
      .replace(/([A-Za-z0-9._-])(["'])([A-Za-z0-9._-]*)\2/g, '$1$3')
      .replace(/(["'])([A-Za-z0-9._-]+)\1([A-Za-z0-9._-])/g, '$2$3');
    if (next === s) break;
    s = next;
  }
  return s.replace(/[^\s;&|(){}]+/g, (word) => {
    // Preserve Windows drive/UNC paths untouched while decoding POSIX/PowerShell inline escapes
    if (/^(?:[A-Za-z]:\\|\\\\)/.test(word)) return word;
    const slashIdx = word.lastIndexOf('/');
    if (slashIdx !== -1) {
      const head = word.slice(0, slashIdx + 1);
      const tail = word.slice(slashIdx + 1).replace(/[\\`](?=[A-Za-z])/g, '');
      return `${head}${tail}`;
    }
    return word.replace(/[\\`](?=[A-Za-z])/g, '');
  });
}

function splitShellCommandClauses(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  const clauses = [];
  let start = 0;
  let quote = '';
  let quoteOpenIdx = -1;
  let parenDepth = 0;
  let braceDepth = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < raw.length) {
        if (raw[i + 1] === '"' && isWindowsTrailingSlashBeforeQuote(raw, quoteOpenIdx, i)) {
          // Literal Windows path trailing backslash: let the next `"` close the quote
          continue;
        }
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = '';
        quoteOpenIdx = -1;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      quoteOpenIdx = i;
      continue;
    }
    if (ch === '(') {
      parenDepth += 1;
      continue;
    }
    if (ch === ')') {
      if (parenDepth > 0) parenDepth -= 1;
      continue;
    }
    if (ch === '{') {
      const prevCh = i > 0 ? raw[i - 1] : '';
      const nextCh = raw[i + 1] || '';
      if ((!prevCh || /[\s;&|(]/.test(prevCh)) && (!nextCh || /[\s\r\n]/.test(nextCh))) {
        braceDepth += 1;
        continue;
      }
    }
    if (ch === '}' && braceDepth > 0) {
      braceDepth -= 1;
      continue;
    }
    if (parenDepth > 0 || braceDepth > 0) continue;
    if (ch === ';' || ch === '\n' || ch === '\r') {
      const part = raw.slice(start, i).trim();
      if (part) clauses.push(part);
      start = i + 1;
    } else if ((ch === '&' && raw[i + 1] === '&') || (ch === '|' && raw[i + 1] === '|')) {
      const part = raw.slice(start, i).trim();
      if (part) clauses.push(part);
      i += 1;
      start = i + 1;
    } else if (ch === '|') {
      const part = raw.slice(start, i).trim();
      if (part) clauses.push(part);
      start = i + 1;
    }
  }
  const tail = raw.slice(start).trim();
  if (tail) clauses.push(tail);
  return clauses;
}

const PURE_STDERR_REDIR_TOKEN_RE = /^(?:2>&1|1>&2|2>&2|2>(?:\/dev\/null|\$null|nul))$/i;

function tokenizeClauseTolerant(clause) {
  if (typeof clause !== 'string' || !clause.trim()) {
    return { ok: false, tokens: [], envAssignments: [], hasFileRedirect: false, hasCommandSubst: false };
  }
  const rawTokenObjs = [];
  let cur = '';
  let hasTok = false;
  let tokHasUnquotedRedir = false;
  let quote = '';
  let quoteOpenIdx = -1;
  let hasFileRedirect = false;
  let hasCommandSubst = false;

  const pushCur = () => {
    if (!hasTok) return;
    rawTokenObjs.push({ value: cur, hasUnquotedRedir: tokHasUnquotedRedir });
    cur = '';
    hasTok = false;
    tokHasUnquotedRedir = false;
  };

  for (let i = 0; i < clause.length; i += 1) {
    const ch = clause[i];
    if (quote) {
      if (quote === '"' && ch === '$' && clause[i + 1] === '(') {
        hasCommandSubst = true;
      }
      if (ch === '\\' && quote === '"' && i + 1 < clause.length) {
        if (clause[i + 1] === '"' && isWindowsTrailingSlashBeforeQuote(clause, quoteOpenIdx, i)) {
          cur += '\\';
          continue;
        }
        const next = clause[i + 1];
        if (next === '"' || next === '\\' || next === '$' || next === '`') {
          cur += next;
          i += 1;
          continue;
        }
      }
      if (ch === quote) {
        quote = '';
        quoteOpenIdx = -1;
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      quoteOpenIdx = i;
      hasTok = true;
      continue;
    }
    if (/\s/.test(ch)) {
      pushCur();
      continue;
    }
    if (ch === '>' || ch === '<') {
      tokHasUnquotedRedir = true;
    }
    if (ch === '$' && clause[i + 1] === '(') {
      hasCommandSubst = true;
    }
    if (ch === '`') {
      // Distinguish single-word PowerShell escape (``g`i`t``) from POSIX backtick command subst (`` `git commit` ``)
      const next = clause[i + 1] || '';
      const restOfWord = clause.slice(i + 1).split(/\s/, 1)[0] || '';
      const hasClosingBacktickAfterSpace =
        clause.indexOf('`', i + 1) > i + 1 + restOfWord.length;
      if (/[A-Za-z]/.test(next) && !hasClosingBacktickAfterSpace) {
        cur += next;
        hasTok = true;
        i += 1;
        continue;
      }
      hasCommandSubst = true;
      cur += ch;
      hasTok = true;
      continue;
    }
    if (ch === '\\' && i + 1 < clause.length && /[A-Za-z]/.test(clause[i + 1])) {
      // Unescape POSIX single/multi-letter escapes (`g\i\t`, `/usr/bin/g\it`) without corrupting Windows `C:\dir` paths
      if (!cur.includes(':') && !cur.includes('\\')) {
        cur += clause[i + 1];
        hasTok = true;
        i += 1;
        continue;
      }
    }
    cur += ch;
    hasTok = true;
  }
  if (quote) {
    return { ok: false, tokens: [], envAssignments: [], hasFileRedirect, hasCommandSubst };
  }
  pushCur();

  // Filter pure stderr redirections (`2>&1`, `2>$null`, `2>/dev/null`, `2>nul`) & flag ANY other unquoted `>`/`<`
  const cleanedTokens = [];
  for (let i = 0; i < rawTokenObjs.length; i += 1) {
    const obj = rawTokenObjs[i];
    const tok = obj.value;
    if (obj.hasUnquotedRedir) {
      if (PURE_STDERR_REDIR_TOKEN_RE.test(tok)) {
        continue;
      }
      if (
        tok === '2>' &&
        i + 1 < rawTokenObjs.length &&
        !rawTokenObjs[i + 1].hasUnquotedRedir &&
        /^(?:\/dev\/null|\$null|nul)$/i.test(rawTokenObjs[i + 1].value)
      ) {
        i += 1;
        continue;
      }
      hasFileRedirect = true;
      continue;
    }
    cleanedTokens.push(tok);
  }

  // Extract leading `KEY=VALUE` env assignments and skip PowerShell call operator `&`
  const envAssignments = [];
  let startIdx = 0;
  while (startIdx < cleanedTokens.length) {
    const tok = cleanedTokens[startIdx];
    if (tok === '&' && startIdx === 0) {
      startIdx += 1;
      continue;
    }
    const envMatch = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(tok);
    if (envMatch) {
      envAssignments.push({ key: envMatch[1], value: envMatch[2] });
      startIdx += 1;
      continue;
    }
    break;
  }

  const tokens = cleanedTokens.slice(startIdx);
  return {
    ok: tokens.length > 0,
    tokens,
    envAssignments,
    hasFileRedirect,
    hasCommandSubst,
  };
}

function hasUnsafeShellPathExpansion(str) {
  if (!str) return true;
  return /[$%`]/.test(str) || str.startsWith('~');
}

function extractSafeDirTargetFromTokens(tokens, startIdx = 1) {
  let target = '';
  for (let i = startIdx; i < tokens.length; i += 1) {
    const t = String(tokens[i] ?? '');
    const low = t.toLowerCase();
    if (t === '--' || low === '-path' || low === '-literalpath') {
      target = safeStr(tokens[i + 1]);
      break;
    }
    if (t.startsWith('-')) continue;
    target = safeStr(t);
    break;
  }
  if (hasUnsafeShellPathExpansion(target) || /^[A-Za-z]{2,}:/.test(target)) return '';
  return target;
}

function extractEmbeddedDirHints(text, runningCwd) {
  const dirs = [];
  const explicitGitDirs = [];
  if (typeof text !== 'string' || !text) return { dirs, explicitGitDirs };
  const re =
    /(?:^|[\s;({])(?:(-C|--git-dir|--work-tree|GIT_DIR|GIT_WORK_TREE)(?:\s+|=)|(?:cd|set-location|sl|chdir|pushd)\s+(?:(?:--|-P|-L|-Path|-LiteralPath)\s+)*)(?:"([^"]+)"|'([^']+)'|([^\s;&|)'"]+))/gi;
  let m;
  while ((m = re.exec(text)) !== null) {
    const flag = safeStr(m[1]);
    const rawDir = safeStr(m[2] || m[3] || m[4]);
    if (hasUnsafeShellPathExpansion(rawDir) || /^[A-Za-z]{2,}:/.test(rawDir)) continue;
    const resolved = isAbsolute(rawDir) ? resolve(rawDir) : resolve(runningCwd, rawDir);
    dirs.push(resolved);
    if (flag === '-C' || flag.toLowerCase() === '--git-dir' || flag.toUpperCase() === 'GIT_DIR') {
      explicitGitDirs.push(resolved);
    }
  }
  return { dirs, explicitGitDirs };
}

function isSafeGitSubcommandTokens(sub, subArgs) {
  if (GIT_HISTORY_INSPECT_SUBCOMMANDS.has(sub)) {
    for (const arg of subArgs) {
      if (!arg.startsWith('-')) {
        if (sub === 'branch' || sub === 'tag' || sub === 'remote') return false;
        continue;
      }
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
      if (
        (sub === 'branch' || sub === 'tag' || sub === 'remote') &&
        ['-d', '--delete', '-m', '--move', '-c', '--copy', '-f', '--force'].includes(low)
      ) {
        return false;
      }
    }
    return true;
  }
  if (GIT_HISTORY_INDEX_SUBCOMMANDS.has(sub)) {
    return true;
  }
  if (sub === 'fetch') {
    for (const arg of subArgs) {
      const low = arg.split('=')[0].toLowerCase();
      if (
        low === '-u' ||
        low === '--update-head-ok' ||
        low === '--upload-pack' ||
        low === '--exec' ||
        arg.includes(':')
      ) {
        return false;
      }
    }
    return true;
  }
  if (sub === 'push') {
    for (const arg of subArgs) {
      const low = arg.split('=')[0].toLowerCase();
      if (low === '--receive-pack' || low === '--exec') {
        return false;
      }
    }
    return true;
  }
  return false;
}

/**
 * Identify local Git repositories whose commit/ref history could be mutated by `commandLine`.
 * Strictly ignores read-only inspection commands (`git status/diff/log`, including stderr
 * redirections & `GIT_PAGER=cat`), remote `ssh` calls without local-exec options, and benign
 * search/print commands (`rg`, `echo`), while failing closed on unknown Git global flags,
 * `--work-tree`/`--git-dir`, obfuscated `g\it`/`g"i"t`/``g`it``, subshells, and brace groups.
 */
function extractGitHistoryMutationRepoRoots(commandLine, baseCwd) {
  const raw = safeStr(commandLine);
  if (!raw) return [];
  if (isStrictlyReadOnlyInspectCommand(raw)) return [];
  const deobfRaw = deobfuscateShellForGitMatch(raw);
  if (!GIT_OR_DOTGIT_MENTION_RE.test(raw) && !GIT_OR_DOTGIT_MENTION_RE.test(deobfRaw)) return [];

  let runningCwd = safeStr(baseCwd) ? resolve(baseCwd) : process.cwd();
  const dirStack = [];
  const candidateDirs = [];

  const stripTrailingGroupRedirs = (text) =>
    text.replace(/(?:\s*(?:[0-9]*>>?|<)\s*(?:&\d+|"[^"]*"|'[^']*'|[^\s;&|)]+))+$/g, '').trim();
  const safeGroupRedirRe = /^(?:\s*(?:2>&1|1>&2|2>&2|[0-9]*>>?\s*(?:\/dev\/null|\$null|nul)))+$/i;

  const inspectTrailingGroupRedirs = (trailingRedirs) => {
    if (!trailingRedirs || safeGroupRedirRe.test(trailingRedirs) || !trailingRedirs.includes('>')) {
      return;
    }
    candidateDirs.push(runningCwd);
    const targetRe = /[0-9]*>>?\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|)]+))/g;
    let tm;
    while ((tm = targetRe.exec(trailingRedirs)) !== null) {
      const target = safeStr(tm[1] || tm[2] || tm[3]);
      if (!target || target.startsWith('&')) continue;
      const dotGitIdx = target.search(/(?:^|[\\/])\.git(?:[\\/]|$)/i);
      if (dotGitIdx !== -1) {
        const prefix = target.slice(0, dotGitIdx).replace(/[\\/]+$/, '');
        const resolved = prefix
          ? isAbsolute(prefix)
            ? resolve(prefix)
            : resolve(runningCwd, prefix)
          : runningCwd;
        candidateDirs.push(resolved);
      }
    }
  };

  const inspectClause = (clauseRaw, depth = 0) => {
    const clause = safeStr(clauseRaw);
    if (!clause || depth > 4) return;
    const groupTarget = stripTrailingGroupRedirs(clause);
    const trailingRedirs = groupTarget.length < clause.length ? clause.slice(groupTarget.length).trim() : '';
    if (groupTarget.startsWith('(') && groupTarget.endsWith(')') && groupTarget.length > 2) {
      inspectTrailingGroupRedirs(trailingRedirs);
      const savedCwd = runningCwd;
      const savedStackLen = dirStack.length;
      const innerClauses = splitShellCommandClauses(groupTarget.slice(1, -1));
      if (innerClauses.length > 0) {
        for (const sub of innerClauses) inspectClause(sub, depth + 1);
        runningCwd = savedCwd;
        dirStack.length = savedStackLen;
        return;
      }
    }
    if (
      groupTarget.startsWith('{') &&
      groupTarget.endsWith('}') &&
      groupTarget.length > 2 &&
      /^\{\s/.test(groupTarget)
    ) {
      inspectTrailingGroupRedirs(trailingRedirs);
      const innerClauses = splitShellCommandClauses(groupTarget.slice(1, -1));
      if (innerClauses.length > 0) {
        for (const sub of innerClauses) inspectClause(sub, depth + 1);
        return;
      }
    }

    const parsed = tokenizeClauseTolerant(clause);
    if (parsed.ok && parsed.tokens.length > 0) {
      const tokens = parsed.tokens;
      const envGitDirs = [];
      const envWorkTrees = [];
      for (const envItem of parsed.envAssignments) {
        const k = envItem.key.toUpperCase();
        const v = safeStr(envItem.value);
        if (hasUnsafeShellPathExpansion(v)) continue;
        if (k === 'GIT_DIR') {
          envGitDirs.push(isAbsolute(v) ? resolve(v) : resolve(runningCwd, v));
        } else if (k === 'GIT_WORK_TREE') {
          envWorkTrees.push(isAbsolute(v) ? resolve(v) : resolve(runningCwd, v));
        }
      }

      const headBase = (String(tokens[0] ?? '').replace(/\\/g, '/').split('/').pop() || '')
        .toLowerCase()
        .replace(/\.(?:exe|cmd|bat)$/, '');

      if (CD_SYNC_HEADS.has(headBase)) {
        const dirArg = extractSafeDirTargetFromTokens(tokens, 1);
        if (dirArg) {
          if (headBase === 'pushd') dirStack.push(runningCwd);
          runningCwd = isAbsolute(dirArg) ? resolve(dirArg) : resolve(runningCwd, dirArg);
        }
        return;
      }
      if (headBase === 'popd') {
        if (dirStack.length > 0) runningCwd = dirStack.pop();
        return;
      }
      if (REMOTE_SHELL_HEADS.has(headBase)) {
        const hasLocalExecOption = tokens.slice(1).some((arg, i, arr) => {
          if (REMOTE_SHELL_LOCAL_EXEC_RE.test(arg)) return true;
          if (
            arg === '-F' ||
            arg === '-S' ||
            arg === '-J' ||
            arg.startsWith('-F') ||
            arg.startsWith('-S') ||
            arg.startsWith('-J')
          ) {
            return true;
          }
          if (arg === '-o' && i + 1 < arr.length && REMOTE_SHELL_LOCAL_EXEC_RE.test(arr[i + 1])) return true;
          return false;
        });
        if (!hasLocalExecOption && !parsed.hasFileRedirect && !parsed.hasCommandSubst) {
          return;
        }
        candidateDirs.push(runningCwd);
        return;
      }
      if (SHELL_BENIGN_OUTPUT_HEADS.has(headBase) && !parsed.hasFileRedirect && !parsed.hasCommandSubst) {
        return;
      }
      if (headBase === 'git') {
        let gitTargetDir = runningCwd;
        let sawUnknownOrConfigFlag = false;
        const explicitGitDirs = [...envGitDirs];
        const explicitWorkTrees = [...envWorkTrees];
        let idx = 1;
        while (idx < tokens.length && tokens[idx].startsWith('-')) {
          const tok = tokens[idx];
          if (tok === '-C' && idx + 1 < tokens.length) {
            const dirArg = safeStr(tokens[idx + 1]);
            if (!hasUnsafeShellPathExpansion(dirArg)) {
              gitTargetDir = isAbsolute(dirArg) ? resolve(dirArg) : resolve(gitTargetDir, dirArg);
            }
            idx += 2;
            continue;
          }
          if (tok.startsWith('-C') && tok.length > 2) {
            const dirArg = safeStr(tok.slice(2));
            if (!hasUnsafeShellPathExpansion(dirArg)) {
              gitTargetDir = isAbsolute(dirArg) ? resolve(dirArg) : resolve(gitTargetDir, dirArg);
            }
            idx += 1;
            continue;
          }
          if (tok === '--git-dir' && idx + 1 < tokens.length) {
            const dirArg = safeStr(tokens[idx + 1]);
            if (!hasUnsafeShellPathExpansion(dirArg)) {
              explicitGitDirs.push(isAbsolute(dirArg) ? resolve(dirArg) : resolve(gitTargetDir, dirArg));
            }
            idx += 2;
            continue;
          }
          if (tok.startsWith('--git-dir=')) {
            const dirArg = safeStr(tok.slice(10));
            if (!hasUnsafeShellPathExpansion(dirArg)) {
              explicitGitDirs.push(isAbsolute(dirArg) ? resolve(dirArg) : resolve(gitTargetDir, dirArg));
            }
            idx += 1;
            continue;
          }
          if (tok === '--work-tree' && idx + 1 < tokens.length) {
            const dirArg = safeStr(tokens[idx + 1]);
            if (!hasUnsafeShellPathExpansion(dirArg)) {
              explicitWorkTrees.push(isAbsolute(dirArg) ? resolve(dirArg) : resolve(gitTargetDir, dirArg));
            }
            idx += 2;
            continue;
          }
          if (tok.startsWith('--work-tree=')) {
            const dirArg = safeStr(tok.slice(12));
            if (!hasUnsafeShellPathExpansion(dirArg)) {
              explicitWorkTrees.push(isAbsolute(dirArg) ? resolve(dirArg) : resolve(gitTargetDir, dirArg));
            }
            idx += 1;
            continue;
          }
          if (isSafeGitGlobalFlag(tok)) {
            idx += 1;
            continue;
          }
          // Strict fail-closed whitelist: any other global flag (`-c`, `--namespace`, `--exec-path=...`,
          // `--attr-source`, `--config-env`, `-p`, etc.) immediately attributes this repository.
          sawUnknownOrConfigFlag = true;
          break;
        }
        const sub = !sawUnknownOrConfigFlag && idx < tokens.length ? String(tokens[idx] ?? '').toLowerCase() : '';
        const subArgs = !sawUnknownOrConfigFlag && idx < tokens.length ? tokens.slice(idx + 1) : [];
        if (
          !sawUnknownOrConfigFlag &&
          !parsed.hasFileRedirect &&
          !parsed.hasCommandSubst &&
          sub &&
          isSafeGitSubcommandTokens(sub, subArgs)
        ) {
          return;
        }
        // Only omit `gitTargetDir` when an explicit `--git-dir` / `GIT_DIR` overrides repository discovery.
        // Passing only `--work-tree=<empty>` still discovers `.git` from `gitTargetDir`!
        if (explicitGitDirs.length > 0) {
          candidateDirs.push(...explicitGitDirs, ...explicitWorkTrees);
        } else {
          candidateDirs.push(gitTargetDir, ...explicitWorkTrees);
        }
        return;
      }

      const clauseDeobf = deobfuscateShellForGitMatch(clause);
      if (GIT_OR_DOTGIT_MENTION_RE.test(clause) || GIT_OR_DOTGIT_MENTION_RE.test(clauseDeobf)) {
        const hints = extractEmbeddedDirHints(clause, runningCwd);
        candidateDirs.push(runningCwd, ...envGitDirs, ...envWorkTrees, ...hints.dirs);
      }
      return;
    }

    const clauseDeobf = deobfuscateShellForGitMatch(clause);
    if (GIT_OR_DOTGIT_MENTION_RE.test(clause) || GIT_OR_DOTGIT_MENTION_RE.test(clauseDeobf)) {
      const hints = extractEmbeddedDirHints(clause, runningCwd);
      if (/^\s*(?:&\s*)?(?:[^\s]*[\\/])?git(?:\.exe)?\b/i.test(clauseDeobf) && hints.explicitGitDirs.length > 0) {
        candidateDirs.push(...hints.dirs);
      } else {
        candidateDirs.push(runningCwd, ...hints.dirs);
      }
    }
  };

  for (const clause of splitShellCommandClauses(raw)) {
    inspectClause(clause, 0);
  }

  const resolvedRepos = [];
  const seen = new Set();
  for (const dir of candidateDirs) {
    if (!dir) continue;
    const probe = basename(dir).toLowerCase() === '.git' ? dirname(dir) : dir;
    const repoRoot = getGitRepoRootSync(probe);
    if (!repoRoot) continue;
    const key = normalizedRealRepoKey(repoRoot);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    resolvedRepos.push(repoRoot);
  }
  return resolvedRepos;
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
      if (rawFlagName === '-c' || rawFlagName.startsWith('-c')) return false;
      if (!isSafeGitGlobalFlag(rawFlagName)) return false;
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
      if (hasUnsafeShellPathExpansion(dirArg)) return null;
      targetDir = isAbsolute(dirArg) ? resolve(dirArg) : resolve(targetDir, dirArg);
      idx += 2;
      continue;
    }
    if (tok.startsWith('-C') && tok.length > 2) {
      const dirArg = safeStr(tok.slice(2));
      if (hasUnsafeShellPathExpansion(dirArg)) return null;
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
    if (isSafeGitGlobalFlag(rawFlag)) {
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
  let quoteOpenIdx = -1;
  let splitIdx = -1;
  let splitLen = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < raw.length) {
        if (raw[i + 1] === '"' && isWindowsTrailingSlashBeforeQuote(raw, quoteOpenIdx, i)) {
          continue;
        }
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = '';
        quoteOpenIdx = -1;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      quoteOpenIdx = i;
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
  if (hasUnsafeShellPathExpansion(cdTarget)) return '';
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
  if (!convId || !syncDir || !isSafeKey(convId)) return false;
  try {
    // Always invalidate any stale prior token before deciding whether to arm a new one
    clearPendingCleanGitSync(dataDir, convId);
    // Once a session has executed any mutating shell command or write tool, never allow
    // baseline HEAD refreshes (blocks `git update-ref` / `git remote add fake .` laundering).
    if (loadDispatchState(dataDir).conversations[convId]?.hasExecutedShellOrWrite === true) {
      return false;
    }
    ensureRepoBaselineAnchored(dataDir, convId, syncDir);
    const dirty = getWorkspaceDirtyStateSync(syncDir);
    if (!dirty?.isGitRepo || !dirty.repoRoot || !dirty.headSha) return false;

    const convState = getConversationRuntime(dataDir, convId);
    const baselineSnaps = loadRepoBaselineSnapshots(dataDir, convId);
    const repoKey = normalizedRealRepoKey(dirty.repoRoot);

    // Refuse to arm baseline refresh if the session already committed locally or modified files
    const baseHead = Object.entries(convState?.baselineHeadByRepo || {}).find(
      ([k]) => normalizedRealRepoKey(k) === repoKey,
    )?.[1];
    if (!baseHead || !shasEqual(baseHead, dirty.headSha)) return false;
    if (hasSessionIntroducedDirtyInRepo(dirty, convState, baselineSnaps, syncDir)) return false;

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
    return true;
  } catch {
    // Best-effort clean sync pre-check
    return false;
  }
}

function finalizePendingCleanGitSync(dataDir, convId, syncDir, failedCmd) {
  if (!convId || !isSafeKey(convId)) return false;
  try {
    const convDisp = loadDispatchState(dataDir).conversations[convId] || null;
    const prev = convDisp?.pendingGitSync || null;
    if (!prev) return false;

    clearPendingCleanGitSync(dataDir, convId);

    if (failedCmd || !syncDir) return false;
    if (convDisp?.hasExecutedShellOrWrite === true) return false;
    // Reject stale tokens (> 10 minutes old)
    if (prev.tsMs > 0 && Date.now() - prev.tsMs > 10 * 60 * 1000) return false;

    const postDirty = getWorkspaceDirtyStateSync(syncDir);
    if (!postDirty?.isGitRepo || !postDirty.repoRoot || !postDirty.headSha) return false;

    const prevKey = normalizedRealRepoKey(prev.repoRoot);
    const postKey = normalizedRealRepoKey(postDirty.repoRoot);
    if (!prevKey || prevKey !== postKey) return false;
    // If HEAD did not move (e.g. already up-to-date clean `git pull`), treat as clean no-op sync
    if (shasEqual(prev.preHeadSha, postDirty.headSha)) return true;

    const convState = getConversationRuntime(dataDir, convId);
    const baseHead = Object.entries(convState?.baselineHeadByRepo || {}).find(
      ([k]) => normalizedRealRepoKey(k) === postKey,
    )?.[1];
    if (!baseHead || !shasEqual(baseHead, prev.preHeadSha)) return false;

    // Require HEAD to point at a real remote-tracking ref (`refs/remotes/*`) so local
    // cheat-branch commits can NEVER launder `baselineHeadByRepo`, and refuse if the
    // session edited files in this repo or introduced new dirty files during sync.
    if (!isHeadAtRemoteTrackingRefSync(postDirty.repoRoot)) return false;
    const baselineSnaps = loadRepoBaselineSnapshots(dataDir, convId);
    if (hasSessionIntroducedDirtyInRepo(postDirty, convState, baselineSnaps, postDirty.repoRoot)) {
      return false;
    }

    // Advance ONLY `baselineHeadByRepo` to the remote-tracked HEAD (never fold
    // post-sync untracked/dirty files into `baselineDirtyByRepo`).
    recordRepoBaselineHead(dataDir, convId, postDirty.repoRoot, postDirty.headSha, { force: true });
    return true;
  } catch {
    // Best-effort sync refresh
    return false;
  }
}

function pruneStaleFileHashRingEntriesOnDisk(dataDir, convId) {
  if (!convId || !isSafeKey(convId)) return;
  try {
    const conv = getConversationRuntime(dataDir, convId);
    const ring = conv?.fileHashRing && typeof conv.fileHashRing === 'object' ? conv.fileHashRing : null;
    if (!ring) return;
    const staleKeys = [];
    for (const [fileKey, hashes] of Object.entries(ring)) {
      if (!Array.isArray(hashes) || hashes.length === 0) {
        staleKeys.push(fileKey);
        continue;
      }
      const latestHash = safeStr(hashes[hashes.length - 1]).toLowerCase();
      if (!latestHash || !isNotSymlink(fileKey)) {
        staleKeys.push(fileKey);
        continue;
      }
      const st = safeStat(fileKey);
      if (!st || !st.isFile() || st.size > 256 * 1024) {
        staleKeys.push(fileKey);
        continue;
      }
      const liveHash = createHash('sha256').update(readFileSync(fileKey)).digest('hex').slice(0, 16);
      if (liveHash !== latestHash) {
        staleKeys.push(fileKey);
      }
    }
    if (staleKeys.length > 0) {
      pruneConversationFileHashRing(dataDir, convId, { dropFileKeys: staleKeys });
    }
  } catch {
    // Best-effort stale hash pruning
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
    const armedCleanSync = syncDir ? recordPendingCleanGitSync(dataDir, convId, syncDir) : false;
    if (!armedCleanSync) {
      const gitMutatedRepos = extractGitHistoryMutationRepoRoots(norm.commandLine, baseCwd);
      if (gitMutatedRepos.length > 0) {
        for (const repoRoot of gitMutatedRepos) {
          ensureRepoBaselineAnchored(dataDir, convId, repoRoot);
        }
        recordGitHistoryTouchedRepos(dataDir, convId, gitMutatedRepos);
      }
      if (
        !syncDir &&
        !isStrictlyReadOnlyInspectCommand(norm.commandLine) &&
        !evaluateCommandAllowlist(norm.commandLine).allowed
      ) {
        // Mark mutation upfront in PreToolUse to eliminate parallel-tool TOCTOU windows
        markHasExecutedShellOrWrite(dataDir, convId);
      }
    }
  }
  if (convId && isWriteToolInvocation(norm) && norm.filePath) {
    const absTarget = isAbsolute(norm.filePath)
      ? resolve(norm.filePath)
      : baseCwd
        ? resolve(baseCwd, norm.filePath)
        : resolve(norm.filePath);
    if (isCodeFilePath(absTarget)) {
      ensureRepoBaselineAnchored(dataDir, convId, absTarget);
    }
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
      let fileHash = '';
      try {
        if (isNotSymlink(absFile)) {
          const st = safeStat(absFile);
          if (st && st.isFile() && st.size <= 256 * 1024) {
            fileHash = createHash('sha256').update(readFileSync(absFile)).digest('hex').slice(0, 16);
          }
        }
      } catch {
        // Best-effort content hash capture
      }
      recordCodeEditEvent(dataDir, convId, absFile, {
        cwd: baseCwd,
        isSubagent: false,
        fileHash,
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
    const siblingFileHashes = convId ? getSiblingSessionFileHashes(dataDir, convId) : null;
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
      siblingFileHashes,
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
          { siblingFileHashes },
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
                { siblingFileHashes },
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
      let finalizedCleanSync = false;
      if (syncTargetDir) {
        finalizedCleanSync = finalizePendingCleanGitSync(dataDir, convId, syncTargetDir, failedCmd);
      } else {
        clearPendingCleanGitSync(dataDir, convId);
        if (!isStrictlyReadOnlyInspectCommand(norm.commandLine) && !outcome.isVerification) {
          markHasExecutedShellOrWrite(dataDir, convId);
        }
      }
      if (!finalizedCleanSync) {
        const postGitMutatedRepos = extractGitHistoryMutationRepoRoots(norm.commandLine, baseCwd);
        if (postGitMutatedRepos.length > 0) {
          recordGitHistoryTouchedRepos(dataDir, convId, postGitMutatedRepos);
        }
      }
      // Evict reverted/modified `fileHashRing` entries immediately after non-read-only commands
      // so reverted sibling hashes can never linger and shield another session's shell edits.
      if (!isStrictlyReadOnlyInspectCommand(norm.commandLine) && !outcome.isVerification) {
        pruneStaleFileHashRingEntriesOnDisk(dataDir, convId);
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
      const siblingFileHashes = getSiblingSessionFileHashes(dataDir, convId);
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
        siblingFileHashes,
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
          { siblingFileHashes },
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
  const siblingFileHashes = convId ? getSiblingSessionFileHashes(dataDir, convId) : null;
  const lastAssistantText = extractLastAssistantText(norm);

  const touchedReposForStop = [...(convDispatch?.gitHistoryTouchedRepos || [])];
  if (convDispatch?.pendingGitSync?.repoRoot) {
    touchedReposForStop.push(convDispatch.pendingGitSync.repoRoot);
  }

  // 2. Evaluate anti-fake-green Stop verification gate FIRST
  const verdict = evaluateStopGate({
    host: adapter.id,
    config,
    convState,
    baselineDirtyByRepo,
    siblingFileHashes,
    gitHistoryTouchedRepos: touchedReposForStop,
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

  // 2b. Non-blocking Stop warning (`advisory` or `anti-cheat-only` mode):
  // never force-continue or repeat/swallow the agent's reply; queue a one-time 0-token reminder per fingerprint.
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
          kind:
            verdict.reasonCode === 'warn_anti_cheat_violation'
              ? 'anti_cheat_warn'
              : 'unverified_warn',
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

  // 3. Stop allowed -> record allow, clear stale anti-cheat dedupe ONLY after an actual clean scan,
  //    prune clean/reverted fileHashRing entries, and perform incremental cold shard sync
  if (convId) {
    const cleanScannedAllowReasons = new Set([
      'no_code_changes',
      'verified_fresh',
      'honest_blocked_or_question',
    ]);
    const shouldClearAntiCheatNudge =
      (!verdict.antiCheatFindings || verdict.antiCheatFindings.length === 0) &&
      cleanScannedAllowReasons.has(verdict.reasonCode);
    recordStopDecision(dataDir, convId, {
      action: 'allow',
      clearAntiCheatNudge: shouldClearAntiCheatNudge,
    });
    if (verdict.reasonCode === 'no_code_changes') {
      pruneConversationFileHashRing(dataDir, convId, { keepAbsPaths: [] });
    } else if (verdict.reasonCode === 'verified_fresh') {
      pruneConversationFileHashRing(dataDir, convId, { keepAbsPaths: verdict.codeFiles || [] });
    }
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
