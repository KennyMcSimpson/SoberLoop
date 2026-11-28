import { existsSync, readFileSync, realpathSync } from 'node:fs';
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

const HOST_ID = 'gemini-cli';
const DISPLAY_NAME = 'Gemini CLI';
const TOOL_MATCHER = 'run_shell_command|write_file|replace';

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

function tryRealPath(targetPath) {
  try {
    return typeof realpathSync.native === 'function'
      ? realpathSync.native(targetPath)
      : realpathSync(targetPath);
  } catch {
    return '';
  }
}

function normalizeEventName(event) {
  const lower = safeStr(event).toLowerCase();
  if (!lower) return '';
  if (lower === 'pre-tool' || lower === 'beforetool') return 'pre-tool';
  if (lower === 'post-tool' || lower === 'aftertool') return 'post-tool';
  if (lower === 'pre-invocation' || lower === 'beforeagent') return 'pre-invocation';
  if (lower === 'post-invocation' || lower === 'sessionend') return 'post-invocation';
  if (lower === 'session-start' || lower === 'sessionstart') return 'session-start';
  if (lower === 'pre-compact' || lower === 'precompress' || lower === 'precompact') {
    return 'pre-compact';
  }
  if (lower === 'stop' || lower === 'afteragent') return 'stop';
  return lower;
}

function extractIntegerExitCode(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

function extractResponseText(value) {
  if (typeof value === 'string') return value;
  if (!value || typeof value !== 'object') return '';
  if (Array.isArray(value)) {
    return value
      .map((item) => extractResponseText(item))
      .filter(Boolean)
      .join('\n');
  }
  const parts = [];
  for (const key of ['llmContent', 'returnDisplay', 'stdout', 'stderr', 'output', 'content', 'error']) {
    const field = value[key];
    if (typeof field === 'string' && field.trim()) {
      parts.push(field);
    } else if (field && typeof field === 'object') {
      const nested = extractResponseText(field);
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
            timeout: 5000,
          },
        ],
      },
    ],
    BeforeAgent: [
      {
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('pre-invocation', options),
            timeout: 5000,
          },
        ],
      },
    ],
    BeforeTool: [
      {
        matcher: TOOL_MATCHER,
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('pre-tool', options),
            timeout: 5000,
          },
        ],
      },
    ],
    AfterTool: [
      {
        matcher: TOOL_MATCHER,
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('post-tool', options),
            timeout: 5000,
          },
        ],
      },
    ],
    PreCompress: [
      {
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('pre-compact', options),
            timeout: 5000,
          },
        ],
      },
    ],
    AfterAgent: [
      {
        hooks: [
          {
            type: 'command',
            command: buildDispatchCommand('stop', options),
            timeout: 10000,
          },
        ],
      },
    ],
  };
}

function mergeGeminiHooks(existingHooks, desiredHooks) {
  const next = deepCloneJson(existingHooks);
  let addedCount = 0;
  let updatedCount = 0;
  let existingCount = 0;

  const eventPairs = [
    ['SessionStart', 'session-start'],
    ['BeforeAgent', 'pre-invocation'],
    ['BeforeTool', 'pre-tool'],
    ['AfterTool', 'post-tool'],
    ['PreCompress', 'pre-compact'],
    ['AfterAgent', 'stop'],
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
      configPath: join(resolve(repoRoot), '.gemini', 'settings.json'),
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
      error: `Refusing to overwrite symlinked Gemini CLI settings file: ${configPath}`,
    };
  }
  if (!existsSync(configPath)) {
    return { ok: true, config: {} };
  }
  const st = safeStat(configPath);
  if (!st || !st.isFile()) {
    return {
      ok: false,
      error: `Refusing to overwrite non-file Gemini CLI settings path: ${configPath}`,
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

export const geminiCliAdapter = {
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
    const explicitHome = safeStr(safeEnv.GEMINI_CLI_HOME);
    const rawConfigDir = explicitHome || join(home, '.gemini');
    const configDir = tryRealPath(rawConfigDir) || rawConfigDir;
    const configPath = join(configDir, 'settings.json');

    if (safeStat(configPath)?.isFile()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected Gemini CLI settings.json',
      };
    }
    if (
      safeStat(join(configDir, 'google_accounts.json'))?.isFile() ||
      safeStat(join(configDir, 'oauth_creds.json'))?.isFile()
    ) {
      return {
        installed: true,
        configPath,
        reason: 'Detected Gemini CLI account credentials metadata',
      };
    }
    if (explicitHome && safeStat(configDir)?.isDirectory()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected GEMINI_CLI_HOME directory',
      };
    }

    return {
      installed: false,
      configPath,
      reason: 'Gemini CLI settings.json not found',
    };
  },

  normalizeHookPayload(event, rawPayload) {
    const raw =
      rawPayload && typeof rawPayload === 'object' && !Array.isArray(rawPayload)
        ? rawPayload
        : {};
    const canonicalEvent = normalizeEventName(event || raw.hook_event_name || raw.event);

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
      safeStr(toolInput.absolute_path);

    const cwd = safeStr(raw.cwd) || safeStr(toolInput.dir_path) || safeStr(toolInput.directory);
    const workspacePath = safeStr(raw.workspace_path) || cwd;

    const toolResp = raw.tool_response ?? raw.tool_result ?? null;
    const toolResultText = extractResponseText(toolResp);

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
        (exitCode !== null && exitCode !== 0) ||
        Boolean(raw.error || toolResp?.error),
    );

    const userPrompt =
      (typeof raw.prompt === 'string' && raw.prompt) ||
      (typeof raw.user_prompt === 'string' && raw.user_prompt) ||
      '';

    const isSubagent = Boolean(
      raw.is_subagent === true ||
        raw.isSubagent === true ||
        safeStr(raw.parent_session_id),
    );

    const continuationActive = Boolean(raw.stop_hook_active === true || raw.stopHookActive === true);
    const fullyIdle = raw.fully_idle !== undefined ? Boolean(raw.fully_idle) : true;
    const transcriptPath = safeStr(raw.transcript_path || raw.transcriptPath);
    const invocationKey = safeStr(raw.tool_call_id || raw.tool_use_id || raw.turn_id);
    const sourceLower = safeStr(raw.source).toLowerCase();

    const isCompactionEvent = Boolean(
      canonicalEvent === 'pre-compact' ||
        canonicalEvent === 'post-compact' ||
        sourceLower === 'compact' ||
        Boolean(safeStr(raw.trigger) && canonicalEvent === 'pre-compact'),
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
          decision: 'deny',
          reason: reason || 'Blocked by SoberLoop protection policy.',
        };
      }
      if (rewrittenCommand) {
        return {
          decision: 'allow',
          hookSpecificOutput: {
            tool_input: {
              command: rewrittenCommand,
            },
          },
        };
      }
      return { decision: 'allow' };
    }

    if (
      canonicalEvent === 'pre-invocation' ||
      canonicalEvent === 'session-start' ||
      canonicalEvent === 'post-tool'
    ) {
      if (additionalContext) {
        return {
          hookSpecificOutput: {
            additionalContext,
          },
        };
      }
      return {};
    }

    if (canonicalEvent === 'stop') {
      if (
        action === 'deny' ||
        action === 'block' ||
        action === 'continue' ||
        dec.shouldContinue === true ||
        dec.block === true
      ) {
        return {
          decision: 'deny',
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

    const { merged, addedCount, updatedCount, existingCount } = mergeGeminiHooks(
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
          error: 'Refusing to overwrite symlinked Gemini CLI settings file',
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
      reason: 'gemini-cli-transcript-tail-unsupported',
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

export default geminiCliAdapter;
