import { existsSync, readFileSync } from 'node:fs';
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

const HOST_ID = 'cursor';
const DISPLAY_NAME = 'Cursor';

const CAPABILITIES = Object.freeze({
  commandFolding: 'limited',
  humanInputPinning: 'session-start-only',
  compactionEvent: 'native',
  oscillationProbe: 'native',
  stopVerificationGate: 'native',
  zeroTokenInlineFeedback: 'none',
  oneClickForkLaunch: 'pending-slot',
});

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function normalizeEventName(event) {
  const lower = safeStr(event).toLowerCase();
  if (!lower) return '';
  if (lower === 'pre-tool' || lower === 'beforeshellexecution' || lower === 'pretooluse') {
    return 'pre-tool';
  }
  if (
    lower === 'post-tool' ||
    lower === 'aftershellexecution' ||
    lower === 'afterfileedit' ||
    lower === 'posttooluse'
  ) {
    return 'post-tool';
  }
  if (lower === 'pre-invocation' || lower === 'beforesubmitprompt') return 'pre-invocation';
  if (lower === 'post-invocation') return 'post-invocation';
  if (lower === 'session-start' || lower === 'sessionstart') return 'session-start';
  if (lower === 'pre-compact' || lower === 'precompact') return 'pre-compact';
  if (lower === 'stop' || lower === 'subagentstop') return 'stop';
  return lower;
}

function extractIntegerExitCode(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

function extractCursorOutputText(raw) {
  if (typeof raw.output === 'string' && raw.output) return raw.output;
  if (typeof raw.tool_output === 'string' && raw.tool_output) return raw.tool_output;
  const parts = [];
  if (typeof raw.stdout === 'string' && raw.stdout.trim()) parts.push(raw.stdout);
  if (typeof raw.stderr === 'string' && raw.stderr.trim()) parts.push(raw.stderr);
  if (typeof raw.error === 'string' && raw.error.trim()) parts.push(raw.error);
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
    sessionStart: [{ command: buildDispatchCommand('session-start', options) }],
    beforeSubmitPrompt: [{ command: buildDispatchCommand('pre-invocation', options) }],
    beforeShellExecution: [{ command: buildDispatchCommand('pre-tool', options) }],
    afterShellExecution: [{ command: buildDispatchCommand('post-tool', options) }],
    afterFileEdit: [{ command: buildDispatchCommand('post-tool', options) }],
    preCompact: [{ command: buildDispatchCommand('pre-compact', options) }],
    stop: [{ command: buildDispatchCommand('stop', options) }],
  };
}

function mergeCursorHooks(existingHooks, desiredHooks) {
  const next = deepCloneJson(existingHooks);
  let addedCount = 0;
  let updatedCount = 0;
  let existingCount = 0;

  const eventPairs = [
    ['sessionStart', 'session-start'],
    ['beforeSubmitPrompt', 'pre-invocation'],
    ['beforeShellExecution', 'pre-tool'],
    ['afterShellExecution', 'post-tool'],
    ['afterFileEdit', 'post-tool'],
    ['preCompact', 'pre-compact'],
    ['stop', 'stop'],
  ];

  for (const [hookKey, eventName] of eventPairs) {
    const desiredEntry = desiredHooks[hookKey][0];
    const currentList = Array.isArray(next[hookKey]) ? [...next[hookKey]] : [];

    const matchIdx = currentList.findIndex(
      (item) => item && typeof item === 'object' && isSoberLoopCommandForEvent(item.command, eventName),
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
      configPath: join(resolve(repoRoot), '.cursor', 'hooks.json'),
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
      error: `Refusing to overwrite symlinked Cursor hooks file: ${configPath}`,
    };
  }
  if (!existsSync(configPath)) {
    return { ok: true, config: {} };
  }
  const st = safeStat(configPath);
  if (!st || !st.isFile()) {
    return {
      ok: false,
      error: `Refusing to overwrite non-file Cursor hooks path: ${configPath}`,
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

export const cursorAdapter = {
  id: HOST_ID,
  displayName: DISPLAY_NAME,
  capabilities: CAPABILITIES,

  shellFlavor(platform = process.platform) {
    if (platform === 'win32') return 'powershell';
    if (platform === 'darwin' || platform === 'linux') return 'posix';
    return 'unsupported';
  },

  detectHostInstalled(env = process.env, homeDir = homedir()) {
    const safeEnv = env && typeof env === 'object' ? env : process.env;
    const home = safeStr(homeDir) || homedir();
    const configDir = safeStr(safeEnv.CURSOR_CONFIG_DIR) || join(home, '.cursor');
    const configPath = join(configDir, 'hooks.json');

    if (safeStat(configPath)?.isFile()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected Cursor hooks.json',
      };
    }
    if (safeStat(configDir)?.isDirectory()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected Cursor config directory',
      };
    }
    return {
      installed: false,
      configPath,
      reason: 'Cursor config directory not found',
    };
  },

  normalizeHookPayload(event, rawPayload) {
    const raw =
      rawPayload && typeof rawPayload === 'object' && !Array.isArray(rawPayload)
        ? rawPayload
        : {};
    const rawHookEvent = safeStr(raw.hook_event_name || raw.event);
    const rawHookLower = rawHookEvent.toLowerCase();
    const canonicalEvent = normalizeEventName(event || rawHookEvent);

    const conversationId =
      safeStr(raw.conversation_id) ||
      safeStr(raw.conversationId) ||
      safeStr(raw.session_id) ||
      safeStr(raw.sessionId);

    const toolInput =
      raw.tool_input && typeof raw.tool_input === 'object' && !Array.isArray(raw.tool_input)
        ? raw.tool_input
        : {};

    let toolName = safeStr(raw.tool_name || raw.toolName);
    if (!toolName) {
      if (rawHookLower === 'beforeshellexecution' || rawHookLower === 'aftershellexecution') {
        toolName = 'Shell';
      } else if (rawHookLower === 'afterfileedit') {
        toolName = 'FileEdit';
      }
    }

    const commandLine =
      (typeof raw.command === 'string' && raw.command) ||
      (typeof toolInput.command === 'string' && toolInput.command) ||
      '';

    const filePath =
      safeStr(raw.file_path) ||
      safeStr(raw.filePath) ||
      safeStr(toolInput.file_path) ||
      safeStr(toolInput.path);

    const primaryWorkspace =
      Array.isArray(raw.workspace_roots) && typeof raw.workspace_roots[0] === 'string'
        ? raw.workspace_roots[0].trim()
        : '';

    const cwd = safeStr(raw.cwd) || primaryWorkspace;
    const workspacePath = primaryWorkspace || cwd;

    const toolResultText = extractCursorOutputText(raw);
    const exitCode =
      extractIntegerExitCode(raw.exit_code) ?? extractIntegerExitCode(raw.exitCode);

    const statusLower = safeStr(raw.status).toLowerCase();
    const hasExplicitError = Boolean(
      raw.is_error === true ||
        raw.isError === true ||
        statusLower === 'error' ||
        (exitCode !== null && exitCode !== 0) ||
        Boolean(raw.error),
    );

    const userPrompt =
      (typeof raw.prompt === 'string' && raw.prompt) ||
      (typeof raw.user_prompt === 'string' && raw.user_prompt) ||
      '';

    const isSubagent = Boolean(
      rawHookLower === 'subagentstop' ||
        raw.is_subagent === true ||
        raw.isSubagent === true ||
        safeStr(raw.parent_conversation_id),
    );

    const loopCount = Number(raw.loop_count ?? raw.loopCount ?? 0);
    const continuationActive = Boolean(
      raw.stop_hook_active === true ||
        raw.stopHookActive === true ||
        (Number.isFinite(loopCount) && loopCount > 0),
    );

    const fullyIdle =
      raw.fully_idle !== undefined
        ? Boolean(raw.fully_idle)
        : statusLower
          ? statusLower === 'completed'
          : true;

    const transcriptPath = safeStr(raw.transcript_path || raw.transcriptPath);
    const invocationKey = safeStr(raw.generation_id || raw.generationId || raw.tool_use_id);
    const isCompactionEvent = Boolean(canonicalEvent === 'pre-compact');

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

    const additionalContext =
      typeof dec.additionalContext === 'string' && dec.additionalContext.trim()
        ? dec.additionalContext
        : typeof dec.context === 'string' && dec.context.trim()
          ? dec.context
          : typeof dec.text === 'string' && dec.text.trim()
            ? dec.text
            : '';

    if (canonicalEvent === 'pre-invocation') {
      // Cursor beforeSubmitPrompt cannot inject context; never fabricate additional_context.
      if (action === 'deny' || action === 'block') {
        return {
          continue: false,
          user_message: reason || 'Blocked by SoberLoop policy.',
        };
      }
      return { continue: true };
    }

    if (canonicalEvent === 'session-start') {
      if (additionalContext) {
        return { additional_context: additionalContext };
      }
      return {};
    }

    if (canonicalEvent === 'pre-tool') {
      if (action === 'deny' || action === 'block') {
        return {
          permission: 'deny',
          user_message: reason || 'Blocked by SoberLoop protection policy.',
          agent_message: reason || 'Blocked by SoberLoop protection policy.',
        };
      }
      // Cursor beforeShellExecution supports allow/deny/ask without native command rewriting.
      return { permission: 'allow' };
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
          followup_message:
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

    const { merged, addedCount, updatedCount, existingCount } = mergeCursorHooks(
      existingHooks,
      desiredHooks,
    );

    const existingVersion = Number.isInteger(before.version) ? before.version : 1;
    const versionChanged = before.version !== existingVersion;

    const after = {
      ...deepCloneJson(before),
      version: existingVersion,
      hooks: merged,
    };

    return {
      ok: true,
      host: HOST_ID,
      configPath,
      changed: addedCount > 0 || updatedCount > 0 || versionChanged,
      addedCount,
      updatedCount,
      existingCount,
      before,
      after,
      patch: { version: 1, hooks: desiredHooks },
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
          error: 'Refusing to overwrite symlinked Cursor hooks file',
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

  readTranscriptIncremental(transcriptPath, lastByteOffset = 0) {
    return {
      supported: false,
      ok: false,
      reason: 'cursor-transcript-tail-unsupported',
      transcriptPath: typeof transcriptPath === 'string' ? transcriptPath : '',
      nextByteOffset:
        Number.isFinite(Number(lastByteOffset)) && Number(lastByteOffset) >= 0
          ? Math.floor(Number(lastByteOffset))
          : 0,
      steps: [],
      silentCompactionDetected: false,
    };
  },
};

export default cursorAdapter;
