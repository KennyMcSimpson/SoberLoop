import { execFile, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { stat as statAsync } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { promisify } from 'node:util';
import { resolveNearestRealPath, safeStat, truncateText } from './fs-utils.mjs';

const execFileAsync = promisify(execFile);

const MAX_BUFFER_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_STATUS_LINES = 40;
const DEFAULT_MAX_DIFF_STAT_LINES = 40;
const DEFAULT_MAX_DIFF_CHARS = 4000;
const DEFAULT_DIFF_MAX_BYTES = 65_536;
const MAX_FINGERPRINT_FILES = 500;
const MAX_SINGLE_FILE_HASH_BYTES = 256 * 1024;
const MAX_TOTAL_HASH_BYTES = 2 * 1024 * 1024;

// Hardened git prefix flags: neutralize untrusted .git/config fsmonitor/pager/diff.external hooks
// and prevent octal escaping of non-ASCII paths on Windows.
const SAFE_GIT_PREFIX_ARGS = [
  '-c',
  'core.quotepath=false',
  '-c',
  'core.fsmonitor=false',
  '-c',
  'core.pager=cat',
  '-c',
  'diff.external=',
];

function makeEmptyAnchor(workspacePath, error = '') {
  return {
    isGitRepo: false,
    workspacePath: typeof workspacePath === 'string' ? workspacePath : '',
    repoRoot: '',
    branch: '',
    headSha: '',
    headSubject: '',
    statusShort: '',
    diffStat: '',
    diffSnippet: '',
    dirtyCount: 0,
    untrackedCount: 0,
    focusedPaths: [],
    error,
  };
}

function makeEmptyDirtyState() {
  return {
    isGitRepo: false,
    repoRoot: '',
    headSha: '',
    branch: '',
    dirtyFiles: [],
    untrackedFiles: [],
    dirtyFingerprint: '',
  };
}

function buildGitExecOptions(cwd, timeoutMs, maxBuffer = MAX_BUFFER_BYTES) {
  return {
    cwd,
    encoding: 'utf-8',
    timeout: timeoutMs,
    maxBuffer,
    shell: false,
    windowsHide: true,
    env: {
      ...process.env,
      GIT_OPTIONAL_LOCKS: '0',
      GIT_TERMINAL_PROMPT: '0',
    },
  };
}

function formatGitError(err) {
  const stderr =
    typeof err?.stderr === 'string'
      ? err.stderr.trim()
      : Buffer.isBuffer(err?.stderr)
        ? err.stderr.toString('utf-8').trim()
        : '';
  return stderr || (err instanceof Error ? err.message : String(err));
}

function execGitSafeSync(cwd, args, timeoutMs, maxBuffer = MAX_BUFFER_BYTES) {
  try {
    const stdout = execFileSync('git', [...SAFE_GIT_PREFIX_ARGS, ...args], {
      ...buildGitExecOptions(cwd, timeoutMs, maxBuffer),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return {
      ok: true,
      stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
      error: '',
    };
  } catch (err) {
    return {
      ok: false,
      stdout: '',
      error: formatGitError(err),
    };
  }
}

async function execGitSafeAsync(cwd, args, timeoutMs, maxBuffer = MAX_BUFFER_BYTES) {
  try {
    const { stdout } = await execFileAsync(
      'git',
      [...SAFE_GIT_PREFIX_ARGS, ...args],
      buildGitExecOptions(cwd, timeoutMs, maxBuffer),
    );
    return {
      ok: true,
      stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
      error: '',
    };
  } catch (err) {
    return {
      ok: false,
      stdout: '',
      error: formatGitError(err),
    };
  }
}

function strictTruncateMultiline(text, maxChars) {
  if (typeof text !== 'string' || !text) return '';
  const limit = Number.isFinite(maxChars) && maxChars > 0 ? Math.floor(maxChars) : DEFAULT_MAX_DIFF_CHARS;
  if (text.length <= limit) return text;
  const suffix = '\n... [truncated]';
  if (limit <= suffix.length) {
    return text.slice(0, limit);
  }
  let cut = text.slice(0, limit - suffix.length);
  const lastCode = cut.charCodeAt(cut.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cut = cut.slice(0, -1);
  }
  return cut.trimEnd() + suffix;
}

function trimToMaxUtf8Bytes(text, maxBytes) {
  if (typeof text !== 'string' || !text) return '';
  const limit = Number.isFinite(Number(maxBytes)) && Number(maxBytes) > 0
    ? Math.floor(Number(maxBytes))
    : DEFAULT_DIFF_MAX_BYTES;
  if (Buffer.byteLength(text, 'utf8') <= limit) return text;
  const suffix = '\n... [diff truncated]';
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  if (limit <= suffixBytes) {
    return Buffer.from(text, 'utf8').subarray(0, limit).toString('utf8');
  }
  const budget = limit - suffixBytes;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (Buffer.byteLength(text.slice(0, mid), 'utf8') <= budget) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  let cut = text.slice(0, lo);
  if (cut.length > 0) {
    const lastCode = cut.charCodeAt(cut.length - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      cut = cut.slice(0, -1);
    }
  }
  return `${cut.trimEnd()}${suffix}`;
}

function normalizeFocusPathspecs(baseDir, repoRoot, rawPaths) {
  const list = Array.isArray(rawPaths)
    ? rawPaths
    : typeof rawPaths === 'string' && rawPaths.trim()
      ? [rawPaths]
      : [];
  if (list.length === 0) return [];

  const rootRealInfo = resolveNearestRealPath(repoRoot);
  const canonicalRoot = rootRealInfo.ok && rootRealInfo.realPath ? rootRealInfo.realPath : resolve(repoRoot);
  const seen = new Set();
  const out = [];

  for (const item of list) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || trimmed.includes('\0') || trimmed.startsWith('-')) continue;

    const candidateAbs = isAbsolute(trimmed) ? resolve(trimmed) : resolve(baseDir, trimmed);
    const candidateRealInfo = resolveNearestRealPath(candidateAbs);
    const candidatePath =
      candidateRealInfo.ok && candidateRealInfo.realPath ? candidateRealInfo.realPath : candidateAbs;

    const rel = relative(canonicalRoot, candidatePath);
    if (!rel) continue;
    if (rel === '..' || rel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(rel)) {
      continue;
    }
    const posixRel = rel.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!posixRel || posixRel === '.' || posixRel.startsWith('-')) continue;
    const dedupeKey = process.platform === 'win32' ? posixRel.toLowerCase() : posixRel;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    out.push(posixRel);
  }

  return out;
}

function parseStatusOutput(statusRes, maxStatusLines = DEFAULT_MAX_STATUS_LINES) {
  // Preserve leading spaces on the first line (e.g. " M file.js"); only trim trailing newlines
  const rawStatus = statusRes.ok ? statusRes.stdout.replace(/[\r\n]+$/, '') : '';
  const allStatusLines = rawStatus
    ? rawStatus.split(/\r?\n/).filter((line) => line.trim().length > 0)
    : [];

  let dirtyCount = 0;
  let untrackedCount = 0;
  for (const line of allStatusLines) {
    if (line.startsWith('??')) {
      untrackedCount += 1;
    } else {
      dirtyCount += 1;
    }
  }

  const limit =
    Number.isFinite(Number(maxStatusLines)) && Number(maxStatusLines) > 0
      ? Math.floor(Number(maxStatusLines))
      : DEFAULT_MAX_STATUS_LINES;

  let statusShort = '';
  if (allStatusLines.length > limit) {
    statusShort = [
      ...allStatusLines.slice(0, limit),
      `... (${allStatusLines.length} total items; truncated to first ${limit} lines)`,
    ].join('\n');
  } else {
    statusShort = allStatusLines.join('\n');
  }

  return { statusShort, dirtyCount, untrackedCount };
}

function capDiffStatLines(statText, maxLines = DEFAULT_MAX_DIFF_STAT_LINES) {
  if (!statText) return '';
  const limit =
    Number.isFinite(Number(maxLines)) && Number(maxLines) > 0
      ? Math.floor(Number(maxLines))
      : DEFAULT_MAX_DIFF_STAT_LINES;
  const lines = statText.split(/\r?\n/).filter((line) => line.length > 0);
  if (lines.length <= limit) return lines.join('\n');

  const lastLine = lines[lines.length - 1];
  const hasSummaryTail = /\bfiles? changed\b/i.test(lastLine);
  if (hasSummaryTail && limit >= 3) {
    const keepHead = limit - 2;
    const omitted = lines.length - 1 - keepHead;
    return [
      ...lines.slice(0, keepHead),
      `... (${omitted} more file stat lines omitted)`,
      lastLine,
    ].join('\n');
  }

  const omitted = lines.length - limit;
  return [
    ...lines.slice(0, limit),
    `... (${omitted} more lines omitted; capped at ${limit})`,
  ].join('\n');
}

function mergeDiffStats(unstagedStatRes, stagedStatRes, maxDiffStatLines = DEFAULT_MAX_DIFF_STAT_LINES) {
  const unstagedStat = unstagedStatRes.ok ? unstagedStatRes.stdout.trim() : '';
  const stagedStat = stagedStatRes.ok ? stagedStatRes.stdout.trim() : '';

  if (unstagedStat && stagedStat) {
    const half = Math.max(4, Math.floor(maxDiffStatLines / 2));
    return `[Unstaged]\n${capDiffStatLines(unstagedStat, half)}\n\n[Staged]\n${capDiffStatLines(stagedStat, half)}`;
  }
  if (unstagedStat) return capDiffStatLines(unstagedStat, maxDiffStatLines);
  if (stagedStat) return `[Staged]\n${capDiffStatLines(stagedStat, maxDiffStatLines)}`;
  return '';
}

function mergeDiffSnippets(unstagedDiffRes, stagedDiffRes, maxDiffChars) {
  const unstagedDiff = unstagedDiffRes.ok ? unstagedDiffRes.stdout.trim() : '';
  const stagedDiff = stagedDiffRes.ok ? stagedDiffRes.stdout.trim() : '';

  let combinedDiff = '';
  if (unstagedDiff && stagedDiff) {
    combinedDiff = `# Unstaged Diff\n${unstagedDiff}\n\n# Staged Diff\n${stagedDiff}`;
  } else if (unstagedDiff) {
    combinedDiff = unstagedDiff;
  } else if (stagedDiff) {
    combinedDiff = `# Staged Diff\n${stagedDiff}`;
  }

  return strictTruncateMultiline(combinedDiff, maxDiffChars);
}

function normalizeAnchorOptions(options) {
  const {
    focusPaths = [],
    maxStatusLines = DEFAULT_MAX_STATUS_LINES,
    maxDiffStatLines = DEFAULT_MAX_DIFF_STAT_LINES,
    maxDiffChars = DEFAULT_MAX_DIFF_CHARS,
    includeDiffSnippet = false,
    timeoutMs = 5000,
  } = options || {};

  const effectiveTimeout =
    Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Math.floor(Number(timeoutMs)) : 5000;
  const effectiveMaxStatusLines =
    Number.isFinite(Number(maxStatusLines)) && Number(maxStatusLines) > 0
      ? Math.floor(Number(maxStatusLines))
      : DEFAULT_MAX_STATUS_LINES;
  const effectiveMaxDiffStatLines =
    Number.isFinite(Number(maxDiffStatLines)) && Number(maxDiffStatLines) > 0
      ? Math.floor(Number(maxDiffStatLines))
      : DEFAULT_MAX_DIFF_STAT_LINES;

  return {
    focusPaths: Array.isArray(focusPaths) ? focusPaths : [],
    maxStatusLines: effectiveMaxStatusLines,
    maxDiffStatLines: effectiveMaxDiffStatLines,
    maxDiffChars,
    includeDiffSnippet: Boolean(includeDiffSnippet),
    effectiveTimeout,
  };
}

function resolveDirectoryCwd(inputPath) {
  if (typeof inputPath !== 'string' || !inputPath.trim()) return '';
  const cleaned = inputPath.trim();
  const st = safeStat(cleaned);
  if (!st) return '';
  if (st.isDirectory()) return cleaned;
  if (st.isFile()) return dirname(cleaned);
  return '';
}

/**
 * Resolve the Git repository root synchronously for a given directory or file path.
 *
 * @param {string} cwd
 * @param {{ timeoutMs?: number }} [options]
 * @returns {string | null}
 */
export function getGitRepoRootSync(cwd, { timeoutMs = 3000 } = {}) {
  const dir = resolveDirectoryCwd(cwd);
  if (!dir) return null;
  const effectiveTimeout =
    Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Math.floor(Number(timeoutMs)) : 3000;
  const res = execGitSafeSync(dir, ['rev-parse', '--show-toplevel'], effectiveTimeout);
  if (!res.ok || !res.stdout.trim()) return null;
  return resolve(res.stdout.trim());
}

/**
 * Deterministically collect current Git repository state anchor synchronously (no shell).
 * Supports `focusPaths`, `maxStatusLines` (default 40), and `maxDiffStatLines` (default 40).
 *
 * @param {string} workspacePath
 * @param {{ focusPaths?: string[], maxStatusLines?: number, maxDiffStatLines?: number, maxDiffChars?: number, includeDiffSnippet?: boolean, timeoutMs?: number }} [options]
 */
export function collectGitAnchorSync(workspacePath, options = {}) {
  const {
    focusPaths,
    maxStatusLines,
    maxDiffStatLines,
    maxDiffChars,
    includeDiffSnippet,
    effectiveTimeout,
  } = normalizeAnchorOptions(options);

  if (typeof workspacePath !== 'string' || !workspacePath.trim()) {
    return makeEmptyAnchor('', 'workspacePath is empty');
  }

  const cwd = workspacePath.trim();
  if (!existsSync(cwd)) {
    return makeEmptyAnchor(cwd, `workspacePath does not exist: ${cwd}`);
  }

  try {
    const stat = statSync(cwd);
    if (!stat.isDirectory()) {
      return makeEmptyAnchor(cwd, `workspacePath is not a directory: ${cwd}`);
    }
  } catch (err) {
    return makeEmptyAnchor(cwd, err instanceof Error ? err.message : String(err));
  }

  const topLevelRes = execGitSafeSync(cwd, ['rev-parse', '--show-toplevel'], effectiveTimeout);
  if (!topLevelRes.ok || !topLevelRes.stdout.trim()) {
    return makeEmptyAnchor(cwd, topLevelRes.error || 'Not a git repository');
  }

  const repoRoot = resolve(topLevelRes.stdout.trim());
  const focusedPaths = normalizeFocusPathspecs(cwd, repoRoot, focusPaths);
  const pathspecTail = focusedPaths.length > 0 ? ['--', ...focusedPaths] : [];
  const execDir = focusedPaths.length > 0 ? repoRoot : cwd;

  let branch = '';
  const branchRes = execGitSafeSync(repoRoot, ['rev-parse', '--abbrev-ref', 'HEAD'], effectiveTimeout);
  if (branchRes.ok && branchRes.stdout.trim()) {
    branch = branchRes.stdout.trim();
  } else {
    const symRes = execGitSafeSync(repoRoot, ['symbolic-ref', '--short', 'HEAD'], effectiveTimeout);
    if (symRes.ok && symRes.stdout.trim()) {
      branch = symRes.stdout.trim();
    }
  }

  const headShaRes = execGitSafeSync(repoRoot, ['rev-parse', '--short', 'HEAD'], effectiveTimeout);
  const headSha = headShaRes.ok ? headShaRes.stdout.trim() : '';

  const headSubjectRes = execGitSafeSync(repoRoot, ['log', '-1', '--pretty=%s'], effectiveTimeout);
  const headSubject = headSubjectRes.ok ? truncateText(headSubjectRes.stdout, 200) : '';

  const statusRes = execGitSafeSync(execDir, ['status', '--short', ...pathspecTail], effectiveTimeout);
  const { statusShort, dirtyCount, untrackedCount } = parseStatusOutput(statusRes, maxStatusLines);

  const unstagedStatRes = execGitSafeSync(
    execDir,
    ['diff', '--no-ext-diff', '--no-textconv', '--stat', ...pathspecTail],
    effectiveTimeout,
  );
  const stagedStatRes = execGitSafeSync(
    execDir,
    ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--stat', ...pathspecTail],
    effectiveTimeout,
  );
  const diffStat = mergeDiffStats(unstagedStatRes, stagedStatRes, maxDiffStatLines);

  let diffSnippet = '';
  if (includeDiffSnippet) {
    const unstagedDiffRes = execGitSafeSync(
      execDir,
      ['diff', '--no-ext-diff', '--no-textconv', '--unified=2', ...pathspecTail],
      effectiveTimeout,
    );
    const stagedDiffRes = execGitSafeSync(
      execDir,
      ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--unified=2', ...pathspecTail],
      effectiveTimeout,
    );
    diffSnippet = mergeDiffSnippets(unstagedDiffRes, stagedDiffRes, maxDiffChars);
  }

  return {
    isGitRepo: true,
    workspacePath: cwd,
    repoRoot,
    branch,
    headSha,
    headSubject,
    statusShort,
    diffStat,
    diffSnippet,
    dirtyCount,
    untrackedCount,
    focusedPaths,
    error: '',
  };
}

/**
 * Deterministically collect current Git repository state anchor asynchronously (non-blocking, no shell).
 * Supports `focusPaths`, `maxStatusLines` (default 40), and `maxDiffStatLines` (default 40).
 *
 * @param {string} workspacePath
 * @param {{ focusPaths?: string[], maxStatusLines?: number, maxDiffStatLines?: number, maxDiffChars?: number, includeDiffSnippet?: boolean, timeoutMs?: number }} [options]
 */
export async function collectGitAnchor(workspacePath, options = {}) {
  const {
    focusPaths,
    maxStatusLines,
    maxDiffStatLines,
    maxDiffChars,
    includeDiffSnippet,
    effectiveTimeout,
  } = normalizeAnchorOptions(options);

  if (typeof workspacePath !== 'string' || !workspacePath.trim()) {
    return makeEmptyAnchor('', 'workspacePath is empty');
  }

  const cwd = workspacePath.trim();
  try {
    const st = await statAsync(cwd);
    if (!st.isDirectory()) {
      return makeEmptyAnchor(cwd, `workspacePath is not a directory: ${cwd}`);
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return makeEmptyAnchor(cwd, `workspacePath does not exist: ${cwd}`);
    }
    return makeEmptyAnchor(cwd, err instanceof Error ? err.message : String(err));
  }

  const topLevelRes = await execGitSafeAsync(cwd, ['rev-parse', '--show-toplevel'], effectiveTimeout);
  if (!topLevelRes.ok || !topLevelRes.stdout.trim()) {
    return makeEmptyAnchor(cwd, topLevelRes.error || 'Not a git repository');
  }

  const repoRoot = resolve(topLevelRes.stdout.trim());
  const focusedPaths = normalizeFocusPathspecs(cwd, repoRoot, focusPaths);
  const pathspecTail = focusedPaths.length > 0 ? ['--', ...focusedPaths] : [];
  const execDir = focusedPaths.length > 0 ? repoRoot : cwd;

  const resolveBranchAsync = async () => {
    const branchRes = await execGitSafeAsync(
      repoRoot,
      ['rev-parse', '--abbrev-ref', 'HEAD'],
      effectiveTimeout,
    );
    if (branchRes.ok && branchRes.stdout.trim()) {
      return branchRes.stdout.trim();
    }
    const symRes = await execGitSafeAsync(
      repoRoot,
      ['symbolic-ref', '--short', 'HEAD'],
      effectiveTimeout,
    );
    return symRes.ok && symRes.stdout.trim() ? symRes.stdout.trim() : '';
  };

  const [
    branch,
    headShaRes,
    headSubjectRes,
    statusRes,
    unstagedStatRes,
    stagedStatRes,
    unstagedDiffRes,
    stagedDiffRes,
  ] = await Promise.all([
    resolveBranchAsync(),
    execGitSafeAsync(repoRoot, ['rev-parse', '--short', 'HEAD'], effectiveTimeout),
    execGitSafeAsync(repoRoot, ['log', '-1', '--pretty=%s'], effectiveTimeout),
    execGitSafeAsync(execDir, ['status', '--short', ...pathspecTail], effectiveTimeout),
    execGitSafeAsync(
      execDir,
      ['diff', '--no-ext-diff', '--no-textconv', '--stat', ...pathspecTail],
      effectiveTimeout,
    ),
    execGitSafeAsync(
      execDir,
      ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--stat', ...pathspecTail],
      effectiveTimeout,
    ),
    includeDiffSnippet
      ? execGitSafeAsync(
          execDir,
          ['diff', '--no-ext-diff', '--no-textconv', '--unified=2', ...pathspecTail],
          effectiveTimeout,
        )
      : Promise.resolve({ ok: true, stdout: '', error: '' }),
    includeDiffSnippet
      ? execGitSafeAsync(
          execDir,
          ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--unified=2', ...pathspecTail],
          effectiveTimeout,
        )
      : Promise.resolve({ ok: true, stdout: '', error: '' }),
  ]);

  const headSha = headShaRes.ok ? headShaRes.stdout.trim() : '';
  const headSubject = headSubjectRes.ok ? truncateText(headSubjectRes.stdout, 200) : '';
  const { statusShort, dirtyCount, untrackedCount } = parseStatusOutput(statusRes, maxStatusLines);
  const diffStat = mergeDiffStats(unstagedStatRes, stagedStatRes, maxDiffStatLines);
  const diffSnippet = includeDiffSnippet
    ? mergeDiffSnippets(unstagedDiffRes, stagedDiffRes, maxDiffChars)
    : '';

  return {
    isGitRepo: true,
    workspacePath: cwd,
    repoRoot,
    branch,
    headSha,
    headSubject,
    statusShort,
    diffStat,
    diffSnippet,
    dirtyCount,
    untrackedCount,
    focusedPaths,
    error: '',
  };
}

const IGNORED_UNTRACKED_SEGMENTS = new Set([
  'node_modules',
  '.git',
  '.local-data',
  '.soberloop',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.venv',
]);

function isIgnoredDirtySegmentPath(relPath) {
  if (typeof relPath !== 'string' || !relPath) return true;
  const segments = relPath.replace(/\\/g, '/').split('/');
  for (const seg of segments) {
    if (IGNORED_UNTRACKED_SEGMENTS.has(seg)) {
      return true;
    }
  }
  return false;
}

function parsePorcelainZ(rawStdout) {
  const entries = [];
  if (!rawStdout) return entries;
  const tokens = rawStdout.split('\0');
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (!token || token.length < 4) continue;
    const xy = token.slice(0, 2);
    const filePath = token.slice(3);
    if (!filePath) continue;
    // In porcelain v1 -z, rename/copy entries are followed by an extra NUL-delimited original path.
    if (xy[0] === 'R' || xy[0] === 'C' || xy[1] === 'R' || xy[1] === 'C') {
      i += 1;
    }
    if (xy === '!!') continue;
    entries.push({ xy, path: filePath.replace(/\\/g, '/') });
  }
  return entries;
}

function computeDirtyFingerprint(repoRoot, headSha, entries) {
  if (!entries || entries.length === 0) return '';

  const sorted = [...entries]
    .sort((a, b) => a.path.localeCompare(b.path))
    .slice(0, MAX_FINGERPRINT_FILES);

  const hash = createHash('sha256');
  hash.update(`head:${headSha || 'unborn'}\n`, 'utf8');

  let hashedContentBytes = 0;
  for (const item of sorted) {
    hash.update(`${item.xy}|${item.path}|`, 'utf8');
    const absFile = join(repoRoot, item.path);
    const st = safeStat(absFile);
    if (!st) {
      hash.update('missing\n', 'utf8');
      continue;
    }
    if (!st.isFile()) {
      hash.update(`dir:${Math.trunc(st.mtimeMs)}\n`, 'utf8');
      continue;
    }
    if (
      st.size <= MAX_SINGLE_FILE_HASH_BYTES &&
      hashedContentBytes + st.size <= MAX_TOTAL_HASH_BYTES
    ) {
      try {
        const content = readFileSync(absFile);
        hashedContentBytes += content.length;
        hash.update(`blob:${content.length}:`, 'utf8');
        hash.update(content);
        hash.update('\n', 'utf8');
        continue;
      } catch {
        // Fallback to stat fingerprint below if file is unreadable
      }
    }
    hash.update(`stat:${st.size}:${Math.trunc(st.mtimeMs)}\n`, 'utf8');
  }

  return hash.digest('hex').slice(0, 16);
}

/**
 * Inspect live Git workspace dirtiness synchronously for ground-truth Stop-gate verification.
 * Captures out-of-band shell modifications (`sed -i`, `git apply`, etc.) via content-sensitive fingerprinting.
 *
 * @param {string} cwd
 * @param {{ timeoutMs?: number }} [options]
 * @returns {{ isGitRepo: boolean, repoRoot: string, headSha: string, branch: string, dirtyFiles: string[], untrackedFiles: string[], dirtyFingerprint: string }}
 */
export function getWorkspaceDirtyStateSync(cwd, { timeoutMs = 4000 } = {}) {
  const dir = resolveDirectoryCwd(cwd);
  if (!dir) return makeEmptyDirtyState();

  const effectiveTimeout =
    Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Math.floor(Number(timeoutMs)) : 4000;

  const repoRoot = getGitRepoRootSync(dir, { timeoutMs: effectiveTimeout });
  if (!repoRoot) return makeEmptyDirtyState();

  let branch = '';
  const branchRes = execGitSafeSync(repoRoot, ['rev-parse', '--abbrev-ref', 'HEAD'], effectiveTimeout);
  if (branchRes.ok && branchRes.stdout.trim()) {
    branch = branchRes.stdout.trim();
  } else {
    const symRes = execGitSafeSync(repoRoot, ['symbolic-ref', '--short', 'HEAD'], effectiveTimeout);
    if (symRes.ok && symRes.stdout.trim()) {
      branch = symRes.stdout.trim();
    }
  }

  const headShaRes = execGitSafeSync(repoRoot, ['rev-parse', '--short', 'HEAD'], effectiveTimeout);
  const headSha = headShaRes.ok ? headShaRes.stdout.trim() : '';

  const statusRes = execGitSafeSync(
    repoRoot,
    ['status', '--porcelain=v1', '-z', '--untracked-files=all'],
    effectiveTimeout,
  );
  if (!statusRes.ok) {
    return {
      isGitRepo: true,
      repoRoot,
      headSha,
      branch,
      dirtyFiles: [],
      untrackedFiles: [],
      dirtyFingerprint: '',
    };
  }

  const parsed = parsePorcelainZ(statusRes.stdout).filter((item) => !isIgnoredDirtySegmentPath(item.path));
  const dirtyFiles = [];
  const untrackedFiles = [];
  for (const item of parsed) {
    if (item.xy === '??') {
      untrackedFiles.push(item.path);
    } else {
      dirtyFiles.push(item.path);
    }
  }

  const dirtyFingerprint = computeDirtyFingerprint(repoRoot, headSha, parsed);

  return {
    isGitRepo: true,
    repoRoot,
    headSha,
    branch,
    dirtyFiles,
    untrackedFiles,
    dirtyFingerprint,
  };
}

/**
 * Retrieve a bounded unified diff for changed target files synchronously.
 * Optimized for fast (<15ms) anti-cheat scanning (e.g. detecting newly introduced `.skip`,
 * deleted assertions, or `@ts-ignore` suppressions).
 *
 * @param {string} cwd
 * @param {string[]} [paths]
 * @param {number | { maxBytes?: number, timeoutMs?: number }} [maxBytesOrOpts]
 * @returns {string}
 */
export function getChangedFilesDiffSync(cwd, paths = [], maxBytesOrOpts = DEFAULT_DIFF_MAX_BYTES) {
  const dir = resolveDirectoryCwd(cwd);
  if (!dir) return '';

  const maxBytes =
    typeof maxBytesOrOpts === 'object' && maxBytesOrOpts !== null
      ? Number(maxBytesOrOpts.maxBytes ?? DEFAULT_DIFF_MAX_BYTES)
      : Number(maxBytesOrOpts ?? DEFAULT_DIFF_MAX_BYTES);
  const timeoutMs =
    typeof maxBytesOrOpts === 'object' && maxBytesOrOpts !== null && Number(maxBytesOrOpts.timeoutMs) > 0
      ? Math.floor(Number(maxBytesOrOpts.timeoutMs))
      : 3000;

  const byteLimit = Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : DEFAULT_DIFF_MAX_BYTES;
  const maxExecBuffer = Math.max(256 * 1024, Math.min(MAX_BUFFER_BYTES, byteLimit * 4));

  const requestedPaths = Array.isArray(paths)
    ? paths.filter((p) => typeof p === 'string' && p.trim().length > 0)
    : typeof paths === 'string' && paths.trim()
      ? [paths.trim()]
      : [];

  let execDir = dir;
  let pathspecTail = [];

  if (requestedPaths.length > 0) {
    const repoRoot = getGitRepoRootSync(dir, { timeoutMs });
    if (!repoRoot) return '';
    const safePaths = normalizeFocusPathspecs(dir, repoRoot, requestedPaths);
    if (safePaths.length === 0) return '';
    execDir = repoRoot;
    pathspecTail = ['--', ...safePaths];
  }

  // Single git call against HEAD covers both staged and unstaged changes relative to HEAD.
  const headDiffRes = execGitSafeSync(
    execDir,
    ['diff', 'HEAD', '--no-ext-diff', '--no-textconv', '--unified=1', ...pathspecTail],
    timeoutMs,
    maxExecBuffer,
  );

  if (headDiffRes.ok) {
    return trimToMaxUtf8Bytes(headDiffRes.stdout.trimEnd(), byteLimit);
  }

  // Fallback for unborn HEAD (initial repository with no commits yet).
  const unstagedRes = execGitSafeSync(
    execDir,
    ['diff', '--no-ext-diff', '--no-textconv', '--unified=1', ...pathspecTail],
    timeoutMs,
    maxExecBuffer,
  );
  const stagedRes = execGitSafeSync(
    execDir,
    ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--unified=1', ...pathspecTail],
    timeoutMs,
    maxExecBuffer,
  );

  const parts = [];
  if (unstagedRes.ok && unstagedRes.stdout.trim()) parts.push(unstagedRes.stdout.trimEnd());
  if (stagedRes.ok && stagedRes.stdout.trim()) parts.push(stagedRes.stdout.trimEnd());
  if (parts.length === 0) return '';

  return trimToMaxUtf8Bytes(parts.join('\n'), byteLimit);
}
