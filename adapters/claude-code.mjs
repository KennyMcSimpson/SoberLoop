import { closeSync, existsSync, openSync, readFileSync, readSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import {
  atomicWriteFile,
  ensureDir,
  isSymlink,
  resolvePluginRoot,
  safeStat,
  withLock,
  writeJsonAtomic,
} from '../core/fs-utils.mjs';

const HOST_ID = 'claude-code';
const DISPLAY_NAME = 'Claude Code';
const TOOL_MATCHER = 'Bash|Write|Edit|MultiEdit';

const MAX_INCREMENTAL_READ_BYTES = 8 * 1024 * 1024;
const MAX_OVERSIZED_LINE_SCAN_BYTES = 8 * 1024 * 1024;
const OVERSIZED_SCAN_CHUNK_BYTES = 64 * 1024;
const COMPACTION_DROP_MIN_PREV_TOKENS = 25_000;
const COMPACTION_DROP_MIN_RATIO = 0.35;

const CAPABILITIES = Object.freeze({
  commandFolding: 'native',
  humanInputPinning: 'native',
  compactionEvent: 'native',
  oscillationProbe: 'native',
  stopVerificationGate: 'native',
  zeroTokenInlineFeedback: 'none',
  oneClickForkLaunch: 'pending-slot',
});

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toNonNegInt(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return Math.floor(num);
}

function normalizeEventName(event) {
  const lower = safeStr(event).toLowerCase();
  if (!lower) return '';
  if (lower === 'pre-tool' || lower === 'pretooluse') return 'pre-tool';
  if (lower === 'post-tool' || lower === 'posttooluse') return 'post-tool';
  if (lower === 'pre-invocation' || lower === 'userpromptsubmit') return 'pre-invocation';
  if (lower === 'post-invocation') return 'post-invocation';
  if (lower === 'session-start' || lower === 'sessionstart') return 'session-start';
  if (lower === 'pre-compact' || lower === 'precompact') return 'pre-compact';
  if (lower === 'post-compact' || lower === 'postcompact') return 'post-compact';
  if (lower === 'stop' || lower === 'subagentstop') return 'stop';
  return lower;
}

function extractIntegerExitCode(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

function extractToolResponseText(value) {
  if (typeof value === 'string') return value;
  if (!value || typeof value !== 'object') return '';
  if (Array.isArray(value)) {
    return value
      .map((item) => extractToolResponseText(item))
      .filter(Boolean)
      .join('\n');
  }
  const parts = [];
  for (const key of ['stdout', 'stderr', 'output', 'content', 'text', 'error', 'message']) {
    const field = value[key];
    if (typeof field === 'string' && field.trim()) {
      parts.push(field);
    } else if (Array.isArray(field)) {
      const nested = extractToolResponseText(field);
      if (nested) parts.push(nested);
    }
  }
  return parts.join('\n');
}

function deepCloneJson(obj) {
  if (!obj || typeof obj !== 'object') return {};
  return JSON.parse(JSON.stringify(obj));
}

function buildDispatchCommand(eventName, options = {}) {
  const nodeBin = safeStr(options?.nodeExecutable) || 'node';
  const pluginRoot = safeStr(options?.pluginRoot) || resolvePluginRoot();
  const scriptPath = safeStr(options?.dispatchScriptPath) || join(pluginRoot, 'hooks', 'dispatch.mjs');
  const posixPath = resolve(scriptPath).replace(/\\/g, '/');
  return `${nodeBin} "${posixPath}" --host ${HOST_ID} --event ${eventName}`;
}

function isSoberLoopCommandForEvent(command, eventName) {
  if (typeof command !== 'string') return false;
  return (
    command.includes('dispatch.mjs') &&
    command.includes(`--host ${HOST_ID}`) &&
    command.includes(`--event ${eventName}`)
  );
}

function buildSoberLoopHooksMap(options = {}) {
  return {
    SessionStart: [
      {
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('session-start', options),
            timeout: 5,
          },
        ],
      },
    ],
    UserPromptSubmit: [
      {
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('pre-invocation', options),
            timeout: 5,
          },
        ],
      },
    ],
    PreToolUse: [
      {
        matcher: TOOL_MATCHER,
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('pre-tool', options),
            timeout: 5,
          },
        ],
      },
    ],
    PostToolUse: [
      {
        matcher: TOOL_MATCHER,
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('post-tool', options),
            timeout: 5,
          },
        ],
      },
    ],
    PreCompact: [
      {
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('pre-compact', options),
            timeout: 5,
          },
        ],
      },
    ],
    Stop: [
      {
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('stop', options),
            timeout: 10,
          },
        ],
      },
    ],
  };
}

function mergeClaudeHooks(existingHooks, desiredHooks) {
  const next = deepCloneJson(existingHooks);
  let addedCount = 0;
  let updatedCount = 0;
  let existingCount = 0;

  const eventPairs = [
    ['SessionStart', 'session-start'],
    ['UserPromptSubmit', 'pre-invocation'],
    ['PreToolUse', 'pre-tool'],
    ['PostToolUse', 'post-tool'],
    ['PreCompact', 'pre-compact'],
    ['Stop', 'stop'],
  ];

  for (const [hookKey, eventName] of eventPairs) {
    const desiredEntry = desiredHooks[hookKey][0];
    const currentList = Array.isArray(next[hookKey]) ? [...next[hookKey]] : [];

    const matchIdx = currentList.findIndex(
      (item) =>
        item &&
        typeof item === 'object' &&
        Array.isArray(item.hooks) &&
        item.hooks.some((h) => isSoberLoopCommandForEvent(h?.command, eventName)),
    );

    if (matchIdx === -1) {
      currentList.push(deepCloneJson(desiredEntry));
      addedCount += 1;
    } else if (JSON.stringify(currentList[matchIdx]) === JSON.stringify(desiredEntry)) {
      existingCount += 1;
    } else {
      currentList[matchIdx] = deepCloneJson(desiredEntry);
      updatedCount += 1;
    }
    next[hookKey] = currentList;
  }

  return { merged: next, addedCount, updatedCount, existingCount };
}

function resolveTargetConfigPath(options, detectInstalledFn) {
  const explicitConfigPath = safeStr(options?.configPath);
  if (explicitConfigPath) {
    return { ok: true, configPath: explicitConfigPath };
  }

  const rawScope = safeStr(options?.scope).toLowerCase();
  if (rawScope === 'local') {
    const repoRoot = safeStr(options?.repoRoot) || safeStr(options?.cwd);
    if (!repoRoot) {
      return {
        ok: false,
        configPath: '',
        error: 'scope="local" requires repoRoot or cwd',
      };
    }
    return {
      ok: true,
      configPath: join(resolve(repoRoot), '.claude', 'settings.local.json'),
    };
  }

  if (rawScope && rawScope !== 'global') {
    return {
      ok: false,
      configPath: '',
      error: `Unsupported scope "${rawScope}": expected "local" or "global"`,
    };
  }

  const env = options?.env || process.env;
  const homeDir = safeStr(options?.homeDir) || homedir();
  const detected = detectInstalledFn(env, homeDir);
  return { ok: true, configPath: detected.configPath };
}

function readStrictHostConfigObject(configPath) {
  if (isSymlink(configPath)) {
    return {
      ok: false,
      error: `Refusing to overwrite symlinked Claude Code settings file: ${configPath}`,
    };
  }
  if (!existsSync(configPath)) {
    return { ok: true, config: {} };
  }
  const st = safeStat(configPath);
  if (!st || !st.isFile()) {
    return {
      ok: false,
      error: `Refusing to overwrite non-file Claude Code settings path: ${configPath}`,
    };
  }
  let rawText;
  try {
    rawText = readFileSync(configPath, 'utf8');
  } catch (err) {
    return {
      ok: false,
      error: `Failed to read host config ${configPath}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText.replace(/^\uFEFF/, ''));
  } catch (err) {
    return {
      ok: false,
      error: `Refusing to overwrite unparseable or JSONC host config: ${configPath} (${err instanceof Error ? err.message : String(err)})`,
    };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      error: `Refusing to overwrite unparseable or JSONC host config: ${configPath} (top-level value must be a JSON object)`,
    };
  }
  return { ok: true, config: deepCloneJson(parsed) };
}

function writeConfigBackup(configPath) {
  if (!existsSync(configPath)) {
    return { ok: true, backupPath: null };
  }
  const originalBackupPath = `${configPath}.soberloop.bak`;
  const prevBackupPath = `${configPath}.soberloop.prev.bak`;
  const targetBackupPath = existsSync(originalBackupPath) ? prevBackupPath : originalBackupPath;
  if (isSymlink(targetBackupPath)) {
    return {
      ok: false,
      backupPath: null,
      error: `Refusing to overwrite symlinked backup file: ${targetBackupPath}`,
    };
  }
  const prevBytes = readFileSync(configPath);
  atomicWriteFile(targetBackupPath, prevBytes);
  return { ok: true, backupPath: targetBackupPath };
}

function skipOversizedLineFromFd(
  fd,
  scanStartOffset,
  fileSize,
  maxScanBytes = MAX_OVERSIZED_LINE_SCAN_BYTES,
) {
  const remaining = Math.max(0, fileSize - scanStartOffset);
  const scanLimit = Math.min(remaining, maxScanBytes);
  if (scanLimit <= 0) {
    return { nextOffset: scanStartOffset, scannedBytes: 0, foundNewline: false };
  }

  const chunkSize = Math.min(OVERSIZED_SCAN_CHUNK_BYTES, scanLimit);
  const scanBuf = Buffer.allocUnsafe(chunkSize);
  let scanOffset = scanStartOffset;
  let scannedBytes = 0;

  while (scannedBytes < scanLimit && scanOffset < fileSize) {
    const toRead = Math.min(chunkSize, scanLimit - scannedBytes, fileSize - scanOffset);
    if (toRead <= 0) break;
    const n = readSync(fd, scanBuf, 0, toRead, scanOffset);
    if (n <= 0) break;
    const nl = scanBuf.subarray(0, n).indexOf(0x0a);
    scannedBytes += n;
    if (nl !== -1) {
      return {
        nextOffset: scanOffset + nl + 1,
        scannedBytes,
        foundNewline: true,
      };
    }
    scanOffset += n;
  }

  return {
    nextOffset: scanOffset,
    scannedBytes,
    foundNewline: false,
  };
}

/**
 * Incrementally tail-read a Claude Code JSONL transcript from `lastByteOffset`.
 * Detects native `compact_boundary` / `summary` events as well as context-window
 * drops (>= 35% from >= 25,000 tokens).
 *
 * @param {string} transcriptPath
 * @param {number} [lastByteOffset]
 * @param {{ maxBytes?: number, prevContextTokens?: number[], prevState?: object }} [options]
 */
export function readClaudeTranscriptIncremental(transcriptPath, lastByteOffset = 0, options = {}) {
  const requestedOffset =
    Number.isFinite(Number(lastByteOffset)) && Number(lastByteOffset) >= 0
      ? Math.floor(Number(lastByteOffset))
      : 0;

  const prevRecent = Array.isArray(options?.prevContextTokens)
    ? options.prevContextTokens.map((n) => toNonNegInt(n)).filter((n) => n > 0).slice(-2)
    : Array.isArray(options?.prevState?.recentContextTokens)
      ? options.prevState.recentContextTokens.map((n) => toNonNegInt(n)).filter((n) => n > 0).slice(-2)
      : [];

  const emptyFail = (reason) => ({
    supported: true,
    ok: false,
    reason,
    transcriptPath: typeof transcriptPath === 'string' ? transcriptPath : '',
    startOffset: requestedOffset,
    nextByteOffset: requestedOffset,
    fileSize: 0,
    bytesRead: 0,
    reset: false,
    steps: [],
    newStepCount: 0,
    skippedOversizedLines: 0,
    hasAnyUserInput: Boolean(options?.prevState?.hasAnyUserInput),
    isSubagent: Boolean(options?.prevState?.isSubagent),
    peakContextTokens: toNonNegInt(options?.prevState?.peakContextTokens),
    latestContextTokens: prevRecent.length > 0 ? prevRecent[prevRecent.length - 1] : 0,
    recentContextTokens: prevRecent,
    silentCompactionDetected: false,
    compactionDrop: null,
  });

  if (typeof transcriptPath !== 'string' || !transcriptPath.trim()) {
    return emptyFail('invalid-path');
  }
  if (isSymlink(transcriptPath)) {
    return emptyFail('symlink-rejected');
  }
  const st = safeStat(transcriptPath);
  if (!st || !st.isFile()) {
    return emptyFail('not-found');
  }

  let startOffset = requestedOffset;
  let reset = false;
  if (startOffset > st.size) {
    startOffset = 0;
    reset = true;
  }

  if (startOffset === st.size) {
    return {
      supported: true,
      ok: true,
      transcriptPath,
      startOffset,
      nextByteOffset: st.size,
      fileSize: st.size,
      bytesRead: 0,
      reset,
      steps: [],
      newStepCount: 0,
      skippedOversizedLines: 0,
      hasAnyUserInput: Boolean(options?.prevState?.hasAnyUserInput),
      isSubagent: Boolean(options?.prevState?.isSubagent),
      peakContextTokens: toNonNegInt(options?.prevState?.peakContextTokens),
      latestContextTokens: prevRecent.length > 0 ? prevRecent[prevRecent.length - 1] : 0,
      recentContextTokens: prevRecent,
      silentCompactionDetected: false,
      compactionDrop: null,
    };
  }

  const maxBytes =
    Number.isFinite(Number(options?.maxBytes)) && Number(options.maxBytes) > 0
      ? Math.floor(Number(options.maxBytes))
      : MAX_INCREMENTAL_READ_BYTES;

  const toRead = Math.min(st.size - startOffset, maxBytes);
  const buf = Buffer.allocUnsafe(toRead);
  let bytesRead = 0;
  let oversizedSkip = null;
  let fd;
  try {
    fd = openSync(transcriptPath, 'r');
    bytesRead = readSync(fd, buf, 0, toRead, startOffset);
    if (
      bytesRead === maxBytes &&
      startOffset + bytesRead < st.size &&
      buf.subarray(0, bytesRead).indexOf(0x0a) === -1
    ) {
      oversizedSkip = skipOversizedLineFromFd(fd, startOffset + bytesRead, st.size);
    }
  } catch {
    return emptyFail('read-failed');
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }

  const slice = buf.subarray(0, bytesRead);
  const steps = [];
  let lineStart = 0;
  let consumedBytes = 0;
  let skippedOversizedLines = 0;

  if (oversizedSkip) {
    consumedBytes = oversizedSkip.nextOffset - startOffset;
    bytesRead += oversizedSkip.scannedBytes;
    skippedOversizedLines += 1;
  } else {
    while (lineStart < bytesRead) {
      const nl = slice.indexOf(0x0a, lineStart);
      if (nl === -1) {
        const tailText = slice.subarray(lineStart, bytesRead).toString('utf8').replace(/^\uFEFF/, '').trim();
        if (!tailText) {
          consumedBytes = bytesRead;
        } else {
          try {
            const parsed = JSON.parse(tailText);
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              steps.push(parsed);
              consumedBytes = bytesRead;
            }
          } catch {
            // Leave incomplete trailing line unconsumed
          }
        }
        break;
      }

      const lineText = slice.subarray(lineStart, nl).toString('utf8').replace(/^\uFEFF/, '').trim();
      consumedBytes = nl + 1;
      lineStart = nl + 1;
      if (!lineText) continue;

      try {
        const parsed = JSON.parse(lineText);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          steps.push(parsed);
        }
      } catch {
        // Skip malformed line safely
      }
    }
  }

  let hasAnyUserInput = reset ? false : Boolean(options?.prevState?.hasAnyUserInput);
  let sawSidechain = reset ? false : Boolean(options?.prevState?.isSubagent);
  const recentContextTokens = reset ? [] : [...prevRecent];
  let peakContextTokens = reset ? 0 : toNonNegInt(options?.prevState?.peakContextTokens);
  let silentCompactionDetected = false;
  let compactionDrop = null;

  for (const entry of steps) {
    if (!entry || typeof entry !== 'object') continue;
    const entryType = safeStr(entry.type).toLowerCase();
    const subtype = safeStr(entry.subtype).toLowerCase();

    if (entry.isSidechain === true) {
      sawSidechain = true;
    }
    if (entryType === 'user' && entry.isSidechain !== true && entry.isMeta !== true) {
      hasAnyUserInput = true;
    }

    if (
      (entryType === 'system' && subtype === 'compact_boundary') ||
      entryType === 'summary'
    ) {
      silentCompactionDetected = true;
    }

    const usage = entry.message?.usage || entry.usage;
    if (usage && typeof usage === 'object') {
      const ctxTokens =
        toNonNegInt(usage.input_tokens) +
        toNonNegInt(usage.cache_read_input_tokens) +
        toNonNegInt(usage.cache_creation_input_tokens);
      if (ctxTokens > 0) {
        if (ctxTokens > peakContextTokens) peakContextTokens = ctxTokens;
        if (recentContextTokens.length > 0) {
          const prevCtx = recentContextTokens[recentContextTokens.length - 1];
          if (prevCtx >= COMPACTION_DROP_MIN_PREV_TOKENS && ctxTokens < prevCtx) {
            const dropRatio = (prevCtx - ctxTokens) / prevCtx;
            if (dropRatio >= COMPACTION_DROP_MIN_RATIO) {
              silentCompactionDetected = true;
              compactionDrop = {
                previousTokens: prevCtx,
                currentTokens: ctxTokens,
                dropRatio: Number(dropRatio.toFixed(4)),
              };
            }
          }
        }
        recentContextTokens.push(ctxTokens);
        if (recentContextTokens.length > 2) recentContextTokens.shift();
      }
    }
  }

  const latestContextTokens =
    recentContextTokens.length > 0 ? recentContextTokens[recentContextTokens.length - 1] : 0;

  return {
    supported: true,
    ok: true,
    transcriptPath,
    startOffset,
    nextByteOffset: startOffset + consumedBytes,
    fileSize: st.size,
    bytesRead,
    reset,
    steps,
    newStepCount: steps.length,
    skippedOversizedLines,
    hasAnyUserInput,
    isSubagent: hasAnyUserInput ? false : sawSidechain,
    peakContextTokens,
    latestContextTokens,
    recentContextTokens,
    silentCompactionDetected,
    compactionDrop,
  };
}

export const claudeCodeAdapter = {
  id: HOST_ID,
  displayName: DISPLAY_NAME,
  capabilities: CAPABILITIES,

  shellFlavor(platform = process.platform) {
    // Claude Code's Bash tool runs POSIX bash on macOS/Linux and Git Bash on Windows.
    if (platform === 'win32' || platform === 'darwin' || platform === 'linux') {
      return 'posix';
    }
    return 'unsupported';
  },

  detectHostInstalled(env = process.env, homeDir = homedir()) {
    const safeEnv = env && typeof env === 'object' ? env : process.env;
    const home = safeStr(homeDir) || homedir();
    const configDir = safeStr(safeEnv.CLAUDE_CONFIG_DIR) || join(home, '.claude');
    const configPath = join(configDir, 'settings.json');

    if (safeStat(configPath)?.isFile()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected Claude Code settings.json',
      };
    }
    if (safeStat(configDir)?.isDirectory()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected Claude Code config directory',
      };
    }
    if (safeStat(join(home, '.claude.json'))?.isFile()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected ~/.claude.json user state file',
      };
    }
    return {
      installed: false,
      configPath,
      reason: 'Claude Code config directory not found',
    };
  },

  normalizeHookPayload(event, rawPayload) {
    const raw =
      rawPayload && typeof rawPayload === 'object' && !Array.isArray(rawPayload)
        ? rawPayload
        : {};
    const rawHookEvent = safeStr(raw.hook_event_name || raw.event);
    const canonicalEvent = normalizeEventName(event || rawHookEvent);

    const conversationId =
      safeStr(raw.session_id) ||
      safeStr(raw.sessionId) ||
      safeStr(raw.conversation_id) ||
      safeStr(raw.conversationId);

    const toolName = safeStr(raw.tool_name || raw.toolName);
    const toolInput =
      raw.tool_input && typeof raw.tool_input === 'object' && !Array.isArray(raw.tool_input)
        ? raw.tool_input
        : raw.toolInput && typeof raw.toolInput === 'object' && !Array.isArray(raw.toolInput)
          ? raw.toolInput
          : {};

    const commandLine =
      (typeof toolInput.command === 'string' && toolInput.command) ||
      (typeof toolInput.cmd === 'string' && toolInput.cmd) ||
      '';

    const filePath =
      safeStr(toolInput.file_path) ||
      safeStr(toolInput.filePath) ||
      safeStr(toolInput.path) ||
      safeStr(toolInput.notebook_path);

    const cwd = safeStr(raw.cwd) || safeStr(toolInput.cwd);
    const workspacePath = safeStr(raw.workspace_path) || safeStr(raw.project_dir) || cwd;

    const toolResp = raw.tool_response ?? raw.tool_result ?? raw.result ?? null;
    const toolResultText = extractToolResponseText(toolResp);

    const exitCode =
      extractIntegerExitCode(raw.exit_code) ??
      extractIntegerExitCode(raw.exitCode) ??
      (toolResp && typeof toolResp === 'object'
        ? extractIntegerExitCode(toolResp.exit_code) ?? extractIntegerExitCode(toolResp.exitCode)
        : null);

    const hasExplicitError = Boolean(
      raw.is_error === true ||
        raw.isError === true ||
        toolResp?.is_error === true ||
        toolResp?.isError === true ||
        toolResp?.interrupted === true ||
        (exitCode !== null && exitCode !== 0) ||
        Boolean(raw.error || toolResp?.error),
    );

    const userPrompt =
      (typeof raw.prompt === 'string' && raw.prompt) ||
      (typeof raw.user_prompt === 'string' && raw.user_prompt) ||
      '';

    const isSubagent = Boolean(
      rawHookEvent.toLowerCase() === 'subagentstop' ||
        raw.is_subagent === true ||
        raw.isSubagent === true ||
        safeStr(raw.agent_id) ||
        safeStr(raw.parent_session_id),
    );

    const continuationActive = Boolean(raw.stop_hook_active === true || raw.stopHookActive === true);
    const fullyIdle = raw.fully_idle !== undefined ? Boolean(raw.fully_idle) : true;
    const transcriptPath = safeStr(raw.transcript_path || raw.transcriptPath);
    const invocationKey = safeStr(raw.tool_use_id || raw.toolUseId || raw.turn_id || raw.uuid);
    const sourceLower = safeStr(raw.source).toLowerCase();

    const isCompactionEvent = Boolean(
      canonicalEvent === 'pre-compact' ||
        canonicalEvent === 'post-compact' ||
        sourceLower === 'compact',
    );

    return {
      host: HOST_ID,
      event: canonicalEvent,
      conversationId,
      cwd,
      workspacePath,
      toolName,
      commandLine,
      filePath,
      toolResultText,
      hasExplicitError,
      exitCode,
      userPrompt,
      isSubagent,
      continuationActive,
      fullyIdle,
      transcriptPath,
      invocationKey,
      isCompactionEvent,
      raw,
    };
  },

  formatHookResponse(event, decision = {}) {
    const canonicalEvent = normalizeEventName(event);
    const dec = decision && typeof decision === 'object' ? decision : {};
    const action = safeStr(dec.action).toLowerCase();
    const reason = safeStr(dec.reason || dec.message);

    const rewrittenCommand =
      typeof dec.rewrittenCommand === 'string' && dec.rewrittenCommand.trim()
        ? dec.rewrittenCommand
        : typeof dec.command === 'string' && dec.command.trim() && action === 'rewrite'
          ? dec.command
          : '';

    const additionalContext =
      typeof dec.additionalContext === 'string' && dec.additionalContext.trim()
        ? dec.additionalContext
        : typeof dec.context === 'string' && dec.context.trim()
          ? dec.context
          : typeof dec.text === 'string' && dec.text.trim()
            ? dec.text
            : '';

    if (canonicalEvent === 'pre-tool') {
      if (action === 'deny' || action === 'block') {
        return {
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: reason || 'Blocked by SoberLoop protection policy.',
          },
        };
      }
      if (rewrittenCommand) {
        const hookSpecificOutput = {
          hookEventName: 'PreToolUse',
          updatedInput: {
            command: rewrittenCommand,
          },
        };
        if (dec.allowPermissionOverride === true) {
          hookSpecificOutput.permissionDecision = 'allow';
        }
        return { hookSpecificOutput };
      }
      return {};
    }

    if (canonicalEvent === 'pre-invocation') {
      if (additionalContext) {
        return {
          hookSpecificOutput: {
            hookEventName: 'UserPromptSubmit',
            additionalContext,
          },
        };
      }
      return {};
    }

    if (canonicalEvent === 'session-start') {
      if (additionalContext) {
        return {
          hookSpecificOutput: {
            hookEventName: 'SessionStart',
            additionalContext,
          },
        };
      }
      return {};
    }

    if (canonicalEvent === 'post-tool') {
      if (additionalContext) {
        return {
          hookSpecificOutput: {
            hookEventName: 'PostToolUse',
            additionalContext,
          },
        };
      }
      return {};
    }

    if (canonicalEvent === 'stop') {
      if (
        action === 'block' ||
        action === 'continue' ||
        action === 'deny' ||
        dec.shouldContinue === true ||
        dec.block === true
      ) {
        return {
          decision: 'block',
          reason:
            reason ||
            'Detected unverified code changes before stopping. Run verification checks first.',
        };
      }
      return {};
    }

    return {};
  },

  buildHostConfigPatch(options = {}) {
    const resolvedPath = resolveTargetConfigPath(options, (env, homeDir) =>
      this.detectHostInstalled(env, homeDir),
    );
    if (!resolvedPath.ok) {
      return {
        ok: false,
        host: HOST_ID,
        configPath: '',
        changed: false,
        addedCount: 0,
        updatedCount: 0,
        existingCount: 0,
        before: null,
        after: null,
        patch: null,
        error: resolvedPath.error,
      };
    }

    const configPath = resolvedPath.configPath;
    let before;
    if (options?.existingConfig !== undefined) {
      if (
        !options.existingConfig ||
        typeof options.existingConfig !== 'object' ||
        Array.isArray(options.existingConfig)
      ) {
        return {
          ok: false,
          host: HOST_ID,
          configPath,
          changed: false,
          addedCount: 0,
          updatedCount: 0,
          existingCount: 0,
          before: null,
          after: null,
          patch: null,
          error: `Refusing to overwrite unparseable or JSONC host config: ${configPath} (existingConfig must be a JSON object)`,
        };
      }
      before = deepCloneJson(options.existingConfig);
    } else {
      const loaded = readStrictHostConfigObject(configPath);
      if (!loaded.ok) {
        return {
          ok: false,
          host: HOST_ID,
          configPath,
          changed: false,
          addedCount: 0,
          updatedCount: 0,
          existingCount: 0,
          before: null,
          after: null,
          patch: null,
          error: loaded.error,
        };
      }
      before = loaded.config;
    }

    const desiredHooks = buildSoberLoopHooksMap(options);
    const existingHooks =
      before.hooks && typeof before.hooks === 'object' && !Array.isArray(before.hooks)
        ? before.hooks
        : {};

    const { merged, addedCount, updatedCount, existingCount } = mergeClaudeHooks(
      existingHooks,
      desiredHooks,
    );

    const after = {
      ...deepCloneJson(before),
      hooks: merged,
    };

    return {
      ok: true,
      host: HOST_ID,
      configPath,
      changed: addedCount > 0 || updatedCount > 0,
      addedCount,
      updatedCount,
      existingCount,
      before,
      after,
      patch: { hooks: desiredHooks },
    };
  },

  installHooks(options = {}) {
    const preview = this.buildHostConfigPatch(options);
    if (preview.ok === false) {
      return {
        ok: false,
        dryRun: options?.dryRun === true,
        host: HOST_ID,
        configPath: preview.configPath || '',
        backupPath: null,
        changed: false,
        addedCount: 0,
        updatedCount: 0,
        existingCount: 0,
        error: preview.error,
      };
    }

    if (options?.dryRun === true) {
      return {
        ok: true,
        dryRun: true,
        host: HOST_ID,
        configPath: preview.configPath,
        backupPath: null,
        changed: preview.changed,
        addedCount: preview.addedCount,
        updatedCount: preview.updatedCount,
        existingCount: preview.existingCount,
        after: preview.after,
      };
    }

    ensureDir(dirname(preview.configPath));
    const lockPath = `${preview.configPath}.soberloop.lock`;

    return withLock(lockPath, () => {
      const livePatch = this.buildHostConfigPatch({
        ...options,
        configPath: preview.configPath,
        existingConfig: undefined,
      });

      if (livePatch.ok === false) {
        return {
          ok: false,
          dryRun: false,
          host: HOST_ID,
          configPath: livePatch.configPath || preview.configPath,
          backupPath: null,
          changed: false,
          addedCount: 0,
          updatedCount: 0,
          existingCount: 0,
          error: livePatch.error,
        };
      }

      if (!livePatch.changed) {
        return {
          ok: true,
          dryRun: false,
          host: HOST_ID,
          configPath: livePatch.configPath,
          backupPath: null,
          changed: false,
          addedCount: 0,
          updatedCount: 0,
          existingCount: livePatch.existingCount,
          after: livePatch.after,
        };
      }

      if (existsSync(livePatch.configPath) && isSymlink(livePatch.configPath)) {
        return {
          ok: false,
          dryRun: false,
          host: HOST_ID,
          configPath: livePatch.configPath,
          backupPath: null,
          changed: false,
          error: 'Refusing to overwrite symlinked Claude Code settings file',
        };
      }

      const backupRes = writeConfigBackup(livePatch.configPath);
      if (!backupRes.ok) {
        return {
          ok: false,
          dryRun: false,
          host: HOST_ID,
          configPath: livePatch.configPath,
          backupPath: null,
          changed: false,
          error: backupRes.error,
        };
      }

      writeJsonAtomic(livePatch.configPath, livePatch.after);
      return {
        ok: true,
        dryRun: false,
        host: HOST_ID,
        configPath: livePatch.configPath,
        backupPath: backupRes.backupPath,
        changed: true,
        addedCount: livePatch.addedCount,
        updatedCount: livePatch.updatedCount,
        existingCount: livePatch.existingCount,
        after: livePatch.after,
      };
    });
  },

  readTranscriptIncremental(transcriptPath, lastByteOffset = 0, options = {}) {
    return readClaudeTranscriptIncremental(transcriptPath, lastByteOffset, options);
  },
};

export default claudeCodeAdapter;
