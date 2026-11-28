import { spawnSync } from 'node:child_process';
import { accessSync, constants as fsConstants, readFileSync, realpathSync } from 'node:fs';
import { basename, delimiter, dirname, extname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { isUnsafePathValue } from './allowlist.mjs';
import { canonicalRealKey, isPathInsideRoot, safeStat } from './fs-utils.mjs';

const DEFAULT_TIMEOUT_MS = 300_000;
const DEFAULT_MAX_BUFFER_BYTES = 32 * 1024 * 1024;
const MAX_CMD_SHIM_BYTES = 64 * 1024;
export const LOCAL_NODE_BIN_TOOLS = new Set(['vitest', 'jest', 'tsc', 'eslint', 'biome']);
const JS_ENTRY_EXT_RE = /\.(?:mjs|cjs|js)$/i;
const DRIVE_RELATIVE_PATH_RE = /^[A-Za-z]:(?![\\/])/;
const NODE_CALL_LINE_RE = /(?:%_prog%|%NODE_EXE%|\bnode(?:\.exe)?\b)/i;
const SHIM_VAR_ASSIGN_RE = /^\s*SET\s+(?:"([A-Za-z0-9_]+)=([^"\r\n]+)"|([A-Za-z0-9_]+)=([^\r\n]+))\s*$/i;
const DP0_QUOTED_JS_RE = /["'](?:%dp0%|%~dp0|%basedir%|!dp0!)[\\/]*([^"'\r\n]+?\.(?:mjs|cjs|js))["']/gi;
const DP0_BARE_JS_RE = /(?:^|\s)(?:%dp0%|%~dp0|%basedir%|!dp0!)[\\/]*([^\s"'\r\n]+?\.(?:mjs|cjs|js))(?=\s|$)/gi;
const SHIM_VAR_REF_RE = /%([A-Za-z0-9_]+)%/g;

function isUnsafeExecutableRef(rawRef) {
  if (typeof rawRef !== 'string' || !rawRef.trim()) return true;
  const trimmed = rawRef.trim();
  if (isUnsafePathValue(trimmed)) return true;
  if (trimmed.includes('..')) return true;
  if (DRIVE_RELATIVE_PATH_RE.test(trimmed)) return true;
  return false;
}

function isNodeModulesBinDir(dirPath) {
  if (typeof dirPath !== 'string' || !dirPath) return false;
  const parent = dirname(dirPath);
  if (parent === dirPath) return false;
  return (
    basename(dirPath).toLowerCase() === '.bin' &&
    basename(parent).toLowerCase() === 'node_modules'
  );
}

function realPathNative(targetPath) {
  if (typeof realpathSync.native === 'function') {
    return realpathSync.native(targetPath);
  }
  return realpathSync(targetPath);
}

function isRegularFile(targetPath) {
  const st = safeStat(targetPath);
  return Boolean(st && st.isFile());
}

function isPosixExecutable(targetPath) {
  if (!isRegularFile(targetPath)) return false;
  try {
    accessSync(targetPath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function listSearchPathDirs() {
  const rawSearchPath = process.env.PATH || process.env.Path || '';
  if (typeof rawSearchPath !== 'string' || !rawSearchPath) return [];

  const dirs = [];
  const seen = new Set();
  for (const part of rawSearchPath.split(delimiter)) {
    const cleaned = part.trim().replace(/^"(.*)"$/, '$1').trim();
    if (!cleaned) continue;
    const dedupeKey = process.platform === 'win32' ? cleaned.toLowerCase() : cleaned;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    dirs.push(cleaned);
  }
  return dirs;
}

function resolveRealJsInsideNodeModules(candidateJsPath, allowedNodeModulesDir) {
  if (!candidateJsPath || !JS_ENTRY_EXT_RE.test(candidateJsPath)) return null;
  if (!isRegularFile(candidateJsPath)) return null;

  let realJsPath;
  try {
    realJsPath = realPathNative(candidateJsPath);
  } catch {
    return null;
  }

  if (!isRegularFile(realJsPath) || !JS_ENTRY_EXT_RE.test(realJsPath)) return null;
  if (!allowedNodeModulesDir) return null;

  const realNmRoot = canonicalRealKey(allowedNodeModulesDir);
  const realJsKey = canonicalRealKey(realJsPath);
  if (!isPathInsideRoot(realJsKey, realNmRoot)) return null;

  return realJsPath;
}

function extractRelativeJsFromLine(line, cmdDir, varMap) {
  // Expand single-level static SET variables (e.g. %NPM_CLI_JS%) first.
  const expanded = line.replace(SHIM_VAR_REF_RE, (full, varName) => {
    const upper = varName.toUpperCase();
    if (upper === 'DP0' || upper === 'BASEDIR' || upper === '_PROG' || upper === 'NODE_EXE') {
      return full;
    }
    const mapped = varMap.get(upper);
    return mapped !== undefined ? mapped : full;
  });

  const candidates = [];

  DP0_QUOTED_JS_RE.lastIndex = 0;
  let m;
  while ((m = DP0_QUOTED_JS_RE.exec(expanded)) !== null) {
    if (m[1] && !m[1].includes('%')) {
      candidates.push(m[1]);
    }
  }

  DP0_BARE_JS_RE.lastIndex = 0;
  while ((m = DP0_BARE_JS_RE.exec(expanded)) !== null) {
    if (m[1] && !m[1].includes('%')) {
      candidates.push(m[1]);
    }
  }

  if (candidates.length === 0) return null;

  // Prefer the last matching script path on the invocation line (actual entry script).
  const relRaw = candidates[candidates.length - 1].replace(/[\\/]+/g, '/');
  return resolve(cmdDir, relRaw);
}

/**
 * Parse a Windows `.cmd` Node shim and return its verified real JS entrypoint
 * strictly contained within `allowedNodeModulesDir` (never executing via cmd.exe).
 *
 * @param {string} cmdFilePath
 * @param {string} [allowedNodeModulesDir]
 * @returns {string | null}
 */
export function parseNodeCmdShim(cmdFilePath, allowedNodeModulesDir) {
  if (typeof cmdFilePath !== 'string' || !cmdFilePath.trim()) {
    return null;
  }
  if (isUnsafeExecutableRef(cmdFilePath)) {
    return null;
  }

  const absCmdPath = resolve(cmdFilePath.trim());
  const st = safeStat(absCmdPath);
  if (!st || !st.isFile() || st.size === 0 || st.size > MAX_CMD_SHIM_BYTES) {
    return null;
  }

  const cmdDir = dirname(absCmdPath);
  const effectiveNodeModulesDir =
    typeof allowedNodeModulesDir === 'string' && allowedNodeModulesDir.trim()
      ? resolve(allowedNodeModulesDir.trim())
      : isNodeModulesBinDir(cmdDir)
        ? dirname(cmdDir)
        : join(cmdDir, 'node_modules');

  let content;
  try {
    content = readFileSync(absCmdPath, 'utf8');
  } catch {
    return null;
  }

  const lines = content.split(/\r?\n/);
  const varMap = new Map();
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('::') || /^REM\b/i.test(trimmed)) continue;
    const match = trimmed.match(SHIM_VAR_ASSIGN_RE);
    if (!match) continue;
    const key = (match[1] || match[3] || '').toUpperCase();
    const val = (match[2] || match[4] || '').trim();
    if (!key || !val) continue;
    if (/(?:%dp0%|%~dp0|%basedir%|!dp0!)/i.test(val) && JS_ENTRY_EXT_RE.test(val)) {
      varMap.set(key, val);
    }
  }

  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('::') || /^REM\b/i.test(trimmed) || /^@?ECHO\b/i.test(trimmed)) {
      continue;
    }
    if (!NODE_CALL_LINE_RE.test(trimmed)) continue;

    const candidateJs = extractRelativeJsFromLine(trimmed, cmdDir, varMap);
    if (!candidateJs) continue;

    const verifiedJs = resolveRealJsInsideNodeModules(candidateJs, effectiveNodeModulesDir);
    if (verifiedJs) {
      return verifiedJs;
    }
  }

  return null;
}

function resolveWindowsPackageManagerShim(pkgName, searchDirs) {
  const candidateDirs = [];
  const seen = new Set();

  const pushDir = (dirPath) => {
    if (!dirPath) return;
    const key = dirPath.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    candidateDirs.push(dirPath);
  };

  pushDir(dirname(process.execPath));
  for (const dirPath of searchDirs) {
    pushDir(dirPath);
  }

  const relativeCliCandidates =
    pkgName === 'npm'
      ? [['node_modules', 'npm', 'bin', 'npm-cli.js']]
      : pkgName === 'pnpm'
        ? [
            ['node_modules', 'pnpm', 'bin', 'pnpm.cjs'],
            ['node_modules', 'pnpm', 'dist', 'pnpm.cjs'],
            ['node_modules', 'corepack', 'dist', 'pnpm.js'],
          ]
        : [
            ['node_modules', 'yarn', 'bin', 'yarn.js'],
            ['node_modules', 'corepack', 'dist', 'yarn.js'],
          ];

  for (const dirPath of candidateDirs) {
    // Check standalone .exe first if present in this directory (e.g. standalone pnpm.exe)
    const directExe = join(dirPath, `${pkgName}.exe`);
    if (isRegularFile(directExe)) {
      return {
        ok: true,
        executable: directExe,
        prefixArgs: [],
        resolvedKind: 'exe',
      };
    }

    const cmdPath = join(dirPath, `${pkgName}.cmd`);
    if (!isRegularFile(cmdPath)) continue;

    const nmDir = join(dirPath, 'node_modules');
    for (const segments of relativeCliCandidates) {
      const cliCandidate = join(dirPath, ...segments);
      const verifiedCli = resolveRealJsInsideNodeModules(cliCandidate, nmDir);
      if (verifiedCli) {
        return {
          ok: true,
          executable: process.execPath,
          prefixArgs: [verifiedCli],
          resolvedKind: 'node-shim',
        };
      }
    }

    const parsedFromCmd = parseNodeCmdShim(cmdPath, nmDir);
    if (parsedFromCmd) {
      return {
        ok: true,
        executable: process.execPath,
        prefixArgs: [parsedFromCmd],
        resolvedKind: 'node-shim',
      };
    }

    // Standalone Windows Yarn install layout: <YarnRoot>/bin/yarn.cmd -> yarn.js or ../lib/cli.js
    if (
      pkgName === 'yarn' &&
      basename(dirPath).toLowerCase() === 'bin' &&
      basename(dirname(dirPath)).toLowerCase() === 'yarn'
    ) {
      const yarnRoot = dirname(dirPath);
      for (const standaloneCandidate of [join(dirPath, 'yarn.js'), join(yarnRoot, 'lib', 'cli.js')]) {
        const verifiedStandalone = resolveRealJsInsideNodeModules(standaloneCandidate, yarnRoot);
        if (verifiedStandalone) {
          return {
            ok: true,
            executable: process.execPath,
            prefixArgs: [verifiedStandalone],
            resolvedKind: 'node-shim',
          };
        }
      }
    }
  }

  return null;
}

function resolveExplicitPath(rawPath, workDir) {
  if (isUnsafeExecutableRef(rawPath)) {
    return { ok: false, reason: `Rejected unsafe executable path: ${rawPath}` };
  }

  const absPath = resolve(workDir, rawPath);
  if (process.platform === 'win32') {
    const ext = extname(absPath).toLowerCase();
    if (ext === '.exe') {
      if (isRegularFile(absPath)) {
        return { ok: true, executable: absPath, prefixArgs: [], resolvedKind: 'exe' };
      }
      return { ok: false, reason: `Executable not found: ${rawPath}` };
    }
    if (ext === '.cmd') {
      if (!isRegularFile(absPath)) {
        return { ok: false, reason: `Command shim not found: ${rawPath}` };
      }
      const parentDir = dirname(absPath);
      const nmCandidate = isNodeModulesBinDir(parentDir)
        ? dirname(parentDir)
        : join(parentDir, 'node_modules');
      const verifiedJs = parseNodeCmdShim(absPath, nmCandidate);
      if (verifiedJs) {
        return {
          ok: true,
          executable: process.execPath,
          prefixArgs: [verifiedJs],
          resolvedKind: 'node-shim',
        };
      }
      return { ok: false, reason: `Unsupported non-Node .cmd shim without shell fallback: ${rawPath}` };
    }

    const exeCandidate = `${absPath}.exe`;
    if (isRegularFile(exeCandidate)) {
      return { ok: true, executable: exeCandidate, prefixArgs: [], resolvedKind: 'exe' };
    }
    const cmdCandidate = `${absPath}.cmd`;
    if (isRegularFile(cmdCandidate)) {
      const parentDir = dirname(cmdCandidate);
      const nmCandidate = isNodeModulesBinDir(parentDir)
        ? dirname(parentDir)
        : join(parentDir, 'node_modules');
      const verifiedJs = parseNodeCmdShim(cmdCandidate, nmCandidate);
      if (verifiedJs) {
        return {
          ok: true,
          executable: process.execPath,
          prefixArgs: [verifiedJs],
          resolvedKind: 'node-shim',
        };
      }
    }
    return { ok: false, reason: `Executable not found without shell fallback: ${rawPath}` };
  }

  if (isPosixExecutable(absPath)) {
    return { ok: true, executable: absPath, prefixArgs: [], resolvedKind: 'bin' };
  }
  return { ok: false, reason: `Executable not found: ${rawPath}` };
}

/**
 * Resolve a command name to a direct executable without ever falling back to shell invocation.
 *
 * @param {string} cmdName
 * @param {string} [cwd]
 * @returns {{ ok: true, executable: string, prefixArgs: string[], resolvedKind: string } | { ok: false, reason: string }}
 */
export function resolveDirectExecutable(cmdName, cwd = process.cwd()) {
  if (typeof cmdName !== 'string') {
    return { ok: false, reason: 'Command name must be a non-empty string' };
  }
  const trimmedCmd = cmdName.trim();
  if (!trimmedCmd || /[\0\r\n]/.test(trimmedCmd)) {
    return { ok: false, reason: 'Invalid command name' };
  }
  if (isUnsafeExecutableRef(trimmedCmd)) {
    return { ok: false, reason: `Rejected unsafe executable reference: ${trimmedCmd}` };
  }

  const workDir = typeof cwd === 'string' && cwd.trim() ? resolve(cwd.trim()) : process.cwd();
  const lowerCmd = trimmedCmd.toLowerCase();

  if (trimmedCmd === 'node' || (process.platform === 'win32' && (lowerCmd === 'node' || lowerCmd === 'node.exe'))) {
    return {
      ok: true,
      executable: process.execPath,
      prefixArgs: [],
      resolvedKind: 'node',
    };
  }

  if (trimmedCmd.includes('/') || trimmedCmd.includes('\\')) {
    return resolveExplicitPath(trimmedCmd, workDir);
  }

  const searchDirs = listSearchPathDirs();

  if (process.platform === 'win32') {
    const hasExeExt = lowerCmd.endsWith('.exe');
    const hasCmdExt = lowerCmd.endsWith('.cmd');
    const baseName = hasExeExt || hasCmdExt ? trimmedCmd.slice(0, -4) : trimmedCmd;
    const baseLower = baseName.toLowerCase();

    if (LOCAL_NODE_BIN_TOOLS.has(baseLower)) {
      const localNmDir = join(workDir, 'node_modules');
      const localBinDir = join(localNmDir, '.bin');

      if (!hasCmdExt) {
        const localBinExe = join(localBinDir, `${baseName}.exe`);
        if (isRegularFile(localBinExe)) {
          return {
            ok: true,
            executable: localBinExe,
            prefixArgs: [],
            resolvedKind: 'exe',
          };
        }
      }

      if (!hasExeExt) {
        const localBinCmd = join(localBinDir, `${baseName}.cmd`);
        if (isRegularFile(localBinCmd)) {
          const verifiedJs = parseNodeCmdShim(localBinCmd, localNmDir);
          if (verifiedJs) {
            return {
              ok: true,
              executable: process.execPath,
              prefixArgs: [verifiedJs],
              resolvedKind: 'node-shim',
            };
          }
        }
      }
    }

    if (baseLower === 'npm' || baseLower === 'pnpm' || baseLower === 'yarn') {
      const pkgMgrHit = resolveWindowsPackageManagerShim(baseLower, searchDirs);
      if (pkgMgrHit) return pkgMgrHit;
    }

    if (!hasCmdExt) {
      const exeFileName = hasExeExt ? trimmedCmd : `${trimmedCmd}.exe`;
      for (const dirPath of searchDirs) {
        const candidateExe = join(dirPath, exeFileName);
        if (isRegularFile(candidateExe)) {
          return {
            ok: true,
            executable: candidateExe,
            prefixArgs: [],
            resolvedKind: 'exe',
          };
        }
      }
    }

    return {
      ok: false,
      reason: `Unable to resolve direct executable or verified Node shim for "${trimmedCmd}" without shell fallback`,
    };
  }

  // POSIX (macOS / Linux)
  if (LOCAL_NODE_BIN_TOOLS.has(lowerCmd)) {
    const localPosixBin = join(workDir, 'node_modules', '.bin', trimmedCmd);
    if (isPosixExecutable(localPosixBin)) {
      return {
        ok: true,
        executable: localPosixBin,
        prefixArgs: [],
        resolvedKind: 'bin',
      };
    }
  }

  for (const dirPath of searchDirs) {
    const candidateBin = join(dirPath, trimmedCmd);
    if (isPosixExecutable(candidateBin)) {
      return {
        ok: true,
        executable: candidateBin,
        prefixArgs: [],
        resolvedKind: 'bin',
      };
    }
  }

  return {
    ok: false,
    reason: `Executable not found in allowed local bin or PATH: ${trimmedCmd}`,
  };
}

/**
 * Execute an already-resolved binary directly via `spawnSync` with `shell: false` and `windowsHide: true`.
 *
 * @param {string} executable
 * @param {string[]} [commandArgs]
 * @param {{ cwd?: string, env?: Record<string, string>, timeout?: number, maxBuffer?: number, input?: string | Buffer }} [execOptions]
 * @returns {{ exitCode: number, signal: string | null, stdout: string, stderr: string, durationMs: number, timedOut: boolean, maxBufferExceeded: boolean, spawnError: string | null }}
 */
export function runCommandDirect(executable, commandArgs = [], execOptions = {}) {
  if (typeof executable !== 'string' || !executable.trim()) {
    return {
      exitCode: 127,
      signal: null,
      stdout: '',
      stderr: '',
      durationMs: 0,
      timedOut: false,
      maxBufferExceeded: false,
      spawnError: 'Invalid executable path',
    };
  }

  const argList = Array.isArray(commandArgs) ? commandArgs.map((item) => String(item)) : [];
  const timeoutVal =
    Number.isFinite(Number(execOptions?.timeout)) && Number(execOptions.timeout) > 0
      ? Number(execOptions.timeout)
      : DEFAULT_TIMEOUT_MS;
  const maxBufferVal =
    Number.isFinite(Number(execOptions?.maxBuffer)) && Number(execOptions.maxBuffer) > 0
      ? Number(execOptions.maxBuffer)
      : DEFAULT_MAX_BUFFER_BYTES;

  const spawnCfg = {
    cwd: typeof execOptions?.cwd === 'string' && execOptions.cwd.trim() ? execOptions.cwd : process.cwd(),
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    timeout: timeoutVal,
    maxBuffer: maxBufferVal,
  };

  if (execOptions?.env && typeof execOptions.env === 'object') {
    spawnCfg.env = execOptions.env;
  }
  if (execOptions?.input !== undefined) {
    spawnCfg.input = execOptions.input;
  }

  const startedAt = performance.now();
  const procResult = spawnSync(executable, argList, spawnCfg);
  const durationMs = Math.max(0, Math.round(performance.now() - startedAt));

  const errCode = procResult.error?.code;
  const timedOut = errCode === 'ETIMEDOUT';
  const maxBufferExceeded = errCode === 'ENOBUFS';
  const spawnError =
    procResult.error && !timedOut && !maxBufferExceeded
      ? procResult.error.message || String(procResult.error)
      : null;

  let exitCode;
  if (typeof procResult.status === 'number') {
    exitCode = procResult.status;
  } else if (timedOut) {
    exitCode = 124;
  } else if (maxBufferExceeded) {
    exitCode = 1;
  } else if (procResult.error) {
    exitCode = 127;
  } else {
    exitCode = 1;
  }

  const capturedStdout =
    typeof procResult.stdout === 'string'
      ? procResult.stdout
      : Buffer.isBuffer(procResult.stdout)
        ? procResult.stdout.toString('utf8')
        : '';
  const capturedStderr =
    typeof procResult.stderr === 'string'
      ? procResult.stderr
      : Buffer.isBuffer(procResult.stderr)
        ? procResult.stderr.toString('utf8')
        : '';

  return {
    exitCode,
    signal: procResult.signal || null,
    stdout: capturedStdout,
    stderr: capturedStderr,
    durationMs,
    timedOut,
    maxBufferExceeded,
    spawnError,
  };
}
