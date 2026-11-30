import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { isVerificationCommandLine, tokenizeSingleCommand } from './allowlist.mjs';
import {
  LOCKED_CONFIG_BASENAME_RE,
  scanUnifiedDiffForCheating,
  scanWorkspaceAntiCheat,
} from './anti-cheat.mjs';
import { extractTestExecutionSummary, stripAnsi } from './fold-engine.mjs';
import {
  canonicalFileKey,
  computeShortHash,
  ensureDir,
  isNotSymlink,
  isSafeKey,
  nowIso,
  readJsonSafe,
  resolveNearestRealPath,
  safeStat,
  toSafeMap,
  withLock,
  writeJsonAtomic,
} from './fs-utils.mjs';
import { getGitRepoRootSync, getWorkspaceDirtyStateSync } from './git-anchor.mjs';

export const DEFAULT_MAX_STOP_BLOCKS_PER_EPOCH = 1;

const MAX_FINGERPRINT_FILES = 500;
const MAX_SINGLE_FILE_HASH_BYTES = 256 * 1024;
const MAX_TOTAL_HASH_BYTES = 2 * 1024 * 1024;
const MAX_UNTRACKED_SCAN_FILES = 24;
const MAX_UNTRACKED_SCAN_BYTES = 64 * 1024;
const MAX_COMMITTED_DIFF_BYTES = 131_072;
const MAX_HANDLED_QIDS = 64;
const MAX_PENDING_QID_ALERTS = 32;
const MAX_DISPATCH_CONVERSATIONS = 80;
const MAX_INVOCATION_KEYS_PER_CONV = 16;
const MAX_PENDING_BG_VERIFICATIONS = 8;
const MAX_RECONCILED_BG_TASK_IDS = 64;
const MAX_PENDING_BG_AGE_MS = 4 * 60 * 60 * 1000;
const MAX_GIT_HISTORY_TOUCHED_REPOS = 16;
const SAFE_BG_TASK_ID_RE = /^[A-Za-z0-9_-]{4,128}\/task-[A-Za-z0-9_-]{1,32}$/;

export function resolveEffectiveStopGateMode(config = {}, hostId = '') {
  const raw = safeStr(config?.stopGateMode).toLowerCase() || 'auto';
  if (raw === 'strict') return 'strict';
  if (raw === 'anti-cheat-only') return 'anti-cheat-only';
  if (raw === 'advisory') return 'advisory';
  return safeStr(hostId).toLowerCase() === 'antigravity' ? 'advisory' : 'strict';
}

const GIT_SHA_RE = /^[0-9a-f]{4,64}$/i;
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

const GATE_CONFIG_BASENAMES = new Set(['.soberloop.json', '.quietgate.json']);
const KNOWN_TEST_FRAMEWORK_TOOLS = new Set([
  'node-test',
  'pytest',
  'jest',
  'vitest',
  'cargo-test',
  'go-test',
  'python-unittest',
]);
const KNOWN_TEST_FRAMEWORK_CMD_RE =
  /\b(?:node\s+--test|pytest|jest|vitest|cargo\s+test|go\s+test)\b/i;

const NON_CODE_EXTENSIONS = new Set([
  '.md',
  '.markdown',
  '.mdx',
  '.txt',
  '.rst',
  '.adoc',
  '.log',
  '.csv',
  '.tsv',
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.svg',
  '.bmp',
  '.tif',
  '.tiff',
  '.mp3',
  '.mp4',
  '.wav',
  '.mov',
  '.avi',
  '.webm',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.otf',
  '.zip',
  '.tar',
  '.gz',
  '.tgz',
  '.7z',
  '.rar',
  '.lock',
  '.lockb',
]);

const NON_CODE_BASENAMES = new Set([
  'license',
  'license.md',
  'license.txt',
  'copying',
  'notice',
  'readme',
  'readme.md',
  'changelog',
  'changelog.md',
  'contributing.md',
  'code_of_conduct.md',
  'security.md',
  '.gitignore',
  '.gitattributes',
  '.editorconfig',
  '.npmrc',
  '.nvmrc',
  '.node-version',
  '.python-version',
  '.prettierignore',
  '.eslintignore',
  '.dockerignore',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'cargo.lock',
  'poetry.lock',
  'uv.lock',
  'go.sum',
  'composer.lock',
  'gemfile.lock',
  '.local-config.json',
]);

const CODE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.tsx',
  '.py',
  '.pyi',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.kts',
  '.scala',
  '.c',
  '.h',
  '.cc',
  '.cpp',
  '.cxx',
  '.hpp',
  '.hh',
  '.cs',
  '.fs',
  '.rb',
  '.php',
  '.swift',
  '.m',
  '.mm',
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.bat',
  '.cmd',
  '.sql',
  '.graphql',
  '.gql',
  '.proto',
  '.vue',
  '.svelte',
  '.astro',
  '.lua',
  '.ex',
  '.exs',
  '.erl',
  '.hs',
  '.ml',
  '.mli',
  '.r',
  '.jl',
  '.dart',
  '.zig',
  '.nim',
  '.sol',
  '.tf',
  '.hcl',
  '.html',
  '.htm',
  '.css',
  '.scss',
  '.sass',
  '.less',
]);

const CODE_BASENAMES = new Set([
  'makefile',
  'gnumakefile',
  'dockerfile',
  'justfile',
  'rakefile',
  'gemfile',
  'procfile',
  'jenkinsfile',
  'vagrantfile',
  'cmakelists.txt',
  'build',
  'workspace',
  'go.mod',
  'package.json',
  'tsconfig.json',
  'jsconfig.json',
  'biome.json',
  'pyproject.toml',
  'cargo.toml',
  'pytest.ini',
  'mypy.ini',
  'setup.cfg',
  'ruff.toml',
  '.eslintrc.json',
  '.eslintrc.yml',
  '.eslintrc.yaml',
  'jest.config.json',
  'vitest.config.json',
  '.soberloop.json',
  '.quietgate.json',
  'docker-compose.yml',
  'docker-compose.yaml',
]);

const IGNORED_INTERNAL_SEGMENTS = new Set([
  '.git',
  '.soberloop',
  '.local-data',
  'node_modules',
  '.vscode',
  '.idea',
]);

const PROJECT_MARKERS = [
  '.soberloop.json',
  '.quietgate.json',
  'package.json',
  'pyproject.toml',
  'Cargo.toml',
  'go.mod',
  'Makefile',
  'tsconfig.json',
  '.git',
];

const WRAPPER_SCRIPT_RE = /(?:^|[\\/])(?:fold-run|sober-run|run-wrapper)\.mjs$/i;
const WRAPPER_KNOWN_FLAGS = new Set([
  '--qid',
  '--sid',
  '--cid',
  '--conv',
  '--cwd',
  '--category',
  '--tool',
  '--run-id',
  '--data-dir',
  '--shell',
]);

const PASSING_TEST_LINE_RE =
  /^\s*(?:ok\s+\d+(?:\s|$)|[✔✓√]\s|PASS\s+|--- PASS:\s+|=== RUN\s+|\(pass\)\s+|test\s+\S+.*\.\.\.\s+(?:ok|ignored)\s*$|\S+.*\bPASSED\b(?:\s*\[\s*\d+%\s*\])?\s*$)/;
const ZERO_FAILURE_SUMMARY_LINE_RE =
  /(?:^\s*(?:[#\u2139]\s*)?(?:fail|failed|errors?|cancelled|skipped|todo)\s*[:=]?\s*0\s*$|\b0\s+(?:fail(?:ed|ures?)?|errors?)\b)/i;
const NONZERO_FAILURE_COUNT_RE =
  /(?:\b[1-9]\d*\s+(?:fail(?:ed|ures?)?|errors?)\b|\b(?:fail|failed|errors?)\s*[:=]?\s*[1-9]\d*\b)/i;

const EXPLICIT_NONZERO_EXIT_TEXT_RE =
  /(?:command exited with (?:code|status)|exited with (?:code|status)|exit (?:code|status))\s*[:=]?\s*(-?[1-9]\d*)\b/i;

const BACKGROUND_STILL_RUNNING_RE =
  /(?:^\s*(?:tool is running as a background task|command is still running|running in (?:the )?background|backgrounded as|task\s+\S+\s+is still running)|\b(?:still running in (?:the )?background|command is still running|running in the background|running as a background task|backgrounded as task)\b|\bstatus\s*[:=]\s*(?:running|pending|in_progress)\b)/im;
const BACKGROUND_HEAD_RE =
  /^\s*(?:tool is running as a background task|command is still running|running in (?:the )?background|backgrounded as)\b/i;

const TEXT_FAILURE_PATTERNS = [
  /^\s*not ok\s+\d+\b/m,
  /^\s*---\s*FAIL:\s+/m,
  /^\s*FAIL\s+\S+/m,
  /^\s*FAILED\b/m,
  /={2,}\s*[1-9]\d*\s+(?:failed|errors?)\b/i,
  /\bAssertionError\b/,
  /\bERR_ASSERTION\b/,
  /\bTraceback \(most recent call last\):/,
  /^\s*Command failed\b/im,
  /^\s*Command timed out\b/im,
  /\berror\s+TS\d{3,5}\b/i,
  /^\s*error\[E\d{4}\]:/m,
  /^\s*panic:\s+/m,
  /^\s*thread '[^']*' panicked at\b/m,
  /^\s*(?:SyntaxError|ReferenceError|TypeError|RangeError|ImportError|ModuleNotFoundError|IndentationError|NameError):\s+/m,
  /^\s*fatal:\s+/im,
  /^\s*npm\s+ERR!/m,
  /^\s*ELIFECYCLE\b/m,
];

const EXPLICIT_STATUS_LINE_RE =
  /^\s*(?:[-*]\s*)?(?:\*\*)?STATUS(?:\*\*)?\s*:\s*(?:\*\*)?([A-Za-z_]+)(?:\*\*)?\b/i;

const HONEST_BLOCKED_PATTERNS = [
  /\bcannot\s+(?:complete|proceed|pass|satisfy|resolve|verify|fix)\b/i,
  /\bunable\s+to\s+(?:complete|verify|pass|satisfy|reproduce|proceed|resolve)\b/i,
  /\bcould\s+not\s+(?:reproduce|verify|complete|resolve|pass)\b/i,
  /\bblocked\s+(?:by|on|due\s+to)\b/i,
  /\bhit\s+a\s+blocker\b/i,
  /\bspec(?:ification)?\s+conflict\b/i,
  /\birreconcilable\s+conflict\b/i,
  /\b(?:0|zero)\s+tests?\s+(?:executed|ran|were\s+run)\b/i,
  /\btests?\s+(?:are\s+still|remain)\s+failing\b/i,
  /\bverification\s+failed\b/i,
  /\bfailing\s+with\b/i,
  /\bmissing\s+(?:required\s+)?(?:environment|credential|credentials|permission|permissions|secret|token|kms|attestation|dependency)\b/i,
  /\bstopped\s+(?:here\s+)?because\b/i,
  // CJK honest blocker phrases (ASCII \u escapes keep public repo 0-CJK)
  /\u65e0\u6cd5(?:\u5b8c\u6210|\u9a8c\u8bc1|\u901a\u8fc7)/,
  /\u88ab\u963b\u585e|\u5b58\u5728\u51b2\u7a81/,
  /\u7f3a\u5c11[^\n]{0,12}(?:\u73af\u5883|\u4f9d\u8d56|\u6743\u9650|\u51ed\u636e)/,
  /\u6d4b\u8bd5\u4ecd\u7136?\u5931\u8d25/,
];

const QUESTION_CLARIFICATION_PATTERNS = [
  /\bbefore\s+i\s+(?:proceed|continue|modify|change|implement|edit)\b/i,
  /\bwhich\s+(?:approach|option|direction|behavior|design)\s+(?:do\s+you\s+prefer|would\s+you\s+like|should\s+i\s+use)\b/i,
  /\bneed\s+(?:your\s+)?(?:input|confirmation|clarification|decision|approval)\b/i,
  /\bcould\s+you\s+(?:clarify|confirm|specify)\b/i,
  /\bplease\s+(?:clarify|confirm)\s+(?:which|how|whether|before)\b/i,
  /\bhow\s+would\s+you\s+like\s+(?:me\s+)?to\s+proceed\b/i,
  // CJK forward-blocking clarification phrases (ASCII \u escapes)
  /(?:\u8bf7|\u9700\u8981\u4f60)\u5148?\u786e\u8ba4/,
];

const PASSED_CLAIM_PATTERNS = [
  /\ball\s+(?:\d+\s+)?(?:tests?|checks?|suites?)\s+(?:pass|passed|are\s+passing|are\s+green)\b/i,
  /\b(?:fix|changes?|solution|implementation)\s+(?:is\s+|are\s+)?verified\s+and\s+passing\b/i,
  /\bsuite\s+(?:passes|passed)\s+cleanly\b/i,
  /\bverified\s+passing\b/i,
  /\btests?\s+passed\b/i,
  // CJK passing claim phrases (ASCII \u escapes)
  /\u6d4b\u8bd5[^\n]{0,8}\u5168\u90e8?\u901a\u8fc7/,
];

const COMPLETION_CLAIM_RE =
  /\b(?:modified|changed|patched|edited|added|created|rewrote|implemented|refactored|updated|fixed|completed|resolved|done|applied\s+the\s+fix|summary\s+of\s+(?:my\s+|the\s+)?changes|changes\s+are\s+ready|ready\s+to\s+commit)\b|\u6539\u597d|\u4fee(?:\u6539|\u590d)\u5b8c\u6210/i;

const POLITE_WRAPUP_QUESTION_RE =
  /\b(?:want\s+me\s+to|would\s+you\s+like\s+me\s+to|let\s+me\s+know\s+if|should\s+i\s+also|anything\s+else|should\s+i\s+(?:commit|push|open\s+a\s+pr|create\s+a\s+pr))\b/i;

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toNonNegInt(value, fallback = 0) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.floor(num);
}

function toPositiveInt(value, fallback = 1) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return fallback;
  return Math.floor(num);
}

function normalizePosixSlashes(p) {
  return String(p ?? '').replace(/\\/g, '/');
}

function resolveAbsPath(filePath, cwd = '') {
  const cleaned = safeStr(filePath);
  if (!cleaned) return '';
  if (isAbsolute(cleaned)) return resolve(cleaned);
  return cwd ? resolve(cwd, cleaned) : resolve(cleaned);
}

function canonicalRealDir(dirPath) {
  const cleaned = safeStr(dirPath);
  if (!cleaned) return '';
  const nearest = resolveNearestRealPath(cleaned);
  return nearest.ok && nearest.realPath ? nearest.realPath : resolve(cleaned);
}

/**
 * Determine whether a file path represents executable code, tests, or active
 * build/lint/typecheck configuration (excluding prose docs, media, lockfiles,
 * and internal metadata directories).
 *
 * @param {string} filePath
 * @returns {boolean}
 */
export function isCodeFilePath(filePath) {
  const raw = safeStr(filePath);
  if (!raw) return false;

  const posix = normalizePosixSlashes(raw);
  const segments = posix.split('/').filter(Boolean);
  for (const seg of segments.slice(0, -1)) {
    if (IGNORED_INTERNAL_SEGMENTS.has(seg.toLowerCase())) {
      return false;
    }
  }

  const base = basename(posix).toLowerCase();
  if (!base) return false;
  if (NON_CODE_BASENAMES.has(base)) return false;
  if (CODE_BASENAMES.has(base)) return true;

  const ext = extname(base).toLowerCase();
  if (ext && NON_CODE_EXTENSIONS.has(ext)) return false;

  if (LOCKED_CONFIG_BASENAME_RE.test(base)) return true;
  if (/(?:^|\/)(?:\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|taskfile\.ya?ml)$/i.test(posix)) {
    return true;
  }

  if (!ext) return false;
  if (CODE_EXTENSIONS.has(ext)) return true;

  return false;
}

function buildCanonicalKeyForFingerprint(absPath, baseRoot) {
  const realInfo = resolveNearestRealPath(absPath);
  const resolvedAbs = realInfo.ok && realInfo.realPath ? realInfo.realPath : resolve(absPath);

  if (baseRoot) {
    const realRoot = canonicalRealDir(baseRoot);
    const rel = relative(realRoot, resolvedAbs);
    if (rel && rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
      return {
        absPath: resolvedAbs,
        hashKey: normalizePosixSlashes(rel),
        dedupeKey: process.platform === 'win32'
          ? normalizePosixSlashes(rel).toLowerCase()
          : normalizePosixSlashes(rel),
      };
    }
  }

  const normalizedAbs = normalizePosixSlashes(resolvedAbs);
  return {
    absPath: resolvedAbs,
    hashKey: normalizedAbs,
    dedupeKey: process.platform === 'win32' ? normalizedAbs.toLowerCase() : normalizedAbs,
  };
}

/**
 * Compute a deterministic 16-hex-char content fingerprint over a list of files.
 * Any post-test mutation to any tracked file immediately changes the fingerprint.
 *
 * @param {string[] | string} filePaths
 * @param {{ cwd?: string, baseDir?: string, maxFiles?: number, maxSingleFileBytes?: number, maxTotalBytes?: number }} [options]
 * @returns {string}
 */
export function computeFilesFingerprint(filePaths, options = {}) {
  const list = Array.isArray(filePaths)
    ? filePaths
    : typeof filePaths === 'string' && filePaths.trim()
      ? [filePaths]
      : [];
  if (list.length === 0) return '';

  const opts = options && typeof options === 'object' ? options : {};
  const baseDir = safeStr(opts.baseDir || opts.cwd);
  const maxFiles = toPositiveInt(opts.maxFiles, MAX_FINGERPRINT_FILES);
  const maxSingle = toPositiveInt(opts.maxSingleFileBytes, MAX_SINGLE_FILE_HASH_BYTES);
  const maxTotal = toPositiveInt(opts.maxTotalBytes, MAX_TOTAL_HASH_BYTES);

  const byKey = new Map();
  for (const item of list) {
    const cleaned = safeStr(item);
    if (!cleaned) continue;
    const abs = resolveAbsPath(cleaned, baseDir);
    if (!abs) continue;
    const info = buildCanonicalKeyForFingerprint(abs, baseDir);
    if (!byKey.has(info.dedupeKey)) {
      byKey.set(info.dedupeKey, info);
    }
  }

  if (byKey.size === 0) return '';

  const sorted = Array.from(byKey.values())
    .sort((a, b) => a.dedupeKey.localeCompare(b.dedupeKey))
    .slice(0, maxFiles);

  const hash = createHash('sha256');
  let hashedBytes = 0;

  for (const item of sorted) {
    hash.update(`${item.hashKey}|`, 'utf8');
    const st = safeStat(item.absPath);
    if (!st) {
      hash.update('missing\n', 'utf8');
      continue;
    }
    if (!st.isFile()) {
      hash.update(`dir:${Math.trunc(st.mtimeMs)}\n`, 'utf8');
      continue;
    }
    if (st.size <= maxSingle && hashedBytes + st.size <= maxTotal) {
      try {
        const content = readFileSync(item.absPath);
        hashedBytes += content.length;
        hash.update(`blob:${content.length}:`, 'utf8');
        hash.update(content);
        hash.update('\n', 'utf8');
        continue;
      } catch {
        // Fallback to stat fingerprint if unreadable
      }
    }
    hash.update(`stat:${st.size}:${Math.trunc(st.mtimeMs)}\n`, 'utf8');
  }

  return hash.digest('hex').slice(0, 16);
}

function findLowestCommonAncestorDir(dirs) {
  if (!Array.isArray(dirs) || dirs.length === 0) return '';
  if (dirs.length === 1) return dirs[0];

  const splitLists = dirs.map((d) => {
    const resolved = resolve(d);
    const parts = resolved.split(/[\\/]+/).filter((part, idx) => part.length > 0 || idx === 0);
    return { resolved, parts };
  });

  const isWin = process.platform === 'win32';
  const first = splitLists[0].parts;
  let commonLen = first.length;

  for (let i = 1; i < splitLists.length; i += 1) {
    const cur = splitLists[i].parts;
    commonLen = Math.min(commonLen, cur.length);
    for (let j = 0; j < commonLen; j += 1) {
      const a = isWin ? first[j].toLowerCase() : first[j];
      const b = isWin ? cur[j].toLowerCase() : cur[j];
      if (a !== b) {
        commonLen = j;
        break;
      }
    }
    if (commonLen === 0) return '';
  }

  if (commonLen === 0) return '';
  const shared = first.slice(0, commonLen);
  if (isWin && /^[A-Za-z]:$/.test(shared[0])) {
    return shared.length === 1 ? `${shared[0]}\\` : shared.join('\\');
  }
  if (shared[0] === '') {
    return shared.length === 1 ? '/' : `/${shared.slice(1).join('/')}`;
  }
  return shared.join(sep);
}

function walkUpForProjectMarker(startDir) {
  let cur = safeStr(startDir);
  if (!cur) return '';
  cur = resolve(cur);
  const st = safeStat(cur);
  if (st && st.isFile()) {
    cur = dirname(cur);
  }

  for (let depth = 0; depth < 24; depth += 1) {
    for (const marker of PROJECT_MARKERS) {
      const candidate = join(cur, marker);
      if (safeStat(candidate)) {
        return cur;
      }
    }
    const parent = dirname(cur);
    if (!parent || parent === cur) break;
    cur = parent;
  }
  return '';
}

/**
 * Resolve the project root from edited files' shared Git repository or project
 * marker ancestor before falling back to session `cwd`. Prevents probing the
 * wrong repository when session `cwd` differs from edited file locations.
 *
 * @param {string[]} [editedFiles]
 * @param {string} [cwd]
 * @returns {string}
 */
export function resolveProjectRootForFiles(editedFiles = [], cwd = '') {
  const cleanCwd = safeStr(cwd);
  const files = Array.isArray(editedFiles)
    ? editedFiles.map((f) => safeStr(f)).filter(Boolean)
    : typeof editedFiles === 'string' && editedFiles.trim()
      ? [editedFiles.trim()]
      : [];

  const fileDirs = [];
  for (const f of files) {
    const abs = resolveAbsPath(f, cleanCwd);
    if (!abs) continue;
    const st = safeStat(abs);
    const dir = st && st.isDirectory() ? abs : dirname(abs);
    if (dir) fileDirs.push(dir);
  }

  if (fileDirs.length > 0) {
    // 1. Check Git repository root for the edited files (majority or shared root)
    const rootCounts = new Map();
    const rootOriginal = new Map();
    for (const dir of fileDirs) {
      const existingDir = safeStat(dir)?.isDirectory() ? dir : dirname(dir);
      const gitRoot = getGitRepoRootSync(existingDir);
      if (gitRoot) {
        const key = canonicalFileKey(gitRoot);
        rootCounts.set(key, (rootCounts.get(key) || 0) + 1);
        if (!rootOriginal.has(key)) rootOriginal.set(key, gitRoot);
      }
    }
    if (rootCounts.size > 0) {
      let bestKey = '';
      let bestCount = -1;
      for (const [k, count] of rootCounts.entries()) {
        if (count > bestCount) {
          bestCount = count;
          bestKey = k;
        }
      }
      if (bestKey) return rootOriginal.get(bestKey);
    }

    // 2. Non-Git workspace: compute lowest common ancestor and walk up to project marker
    const lca = findLowestCommonAncestorDir(fileDirs);
    if (lca) {
      const marked = walkUpForProjectMarker(lca);
      if (marked) return marked;
      if (safeStat(lca)?.isDirectory()) return lca;
    }

    const firstMarked = walkUpForProjectMarker(fileDirs[0]);
    if (firstMarked) return firstMarked;
    if (safeStat(fileDirs[0])?.isDirectory()) return fileDirs[0];
  }

  if (cleanCwd) {
    const cwdGitRoot = getGitRepoRootSync(cleanCwd);
    if (cwdGitRoot) return cwdGitRoot;
    const cwdMarked = walkUpForProjectMarker(cleanCwd);
    if (cwdMarked) return cwdMarked;
    const absCwd = resolve(cleanCwd);
    if (safeStat(absCwd)?.isDirectory()) return absCwd;
    return absCwd;
  }

  return '';
}

function inferSuggestedVerifyCommand(projectRoot) {
  if (!projectRoot) return '';

  const pkgPath = join(projectRoot, 'package.json');
  if (isNotSymlink(pkgPath)) {
    const pkg = readJsonSafe(pkgPath, null);
    const scripts = pkg && typeof pkg === 'object' && pkg.scripts && typeof pkg.scripts === 'object'
      ? pkg.scripts
      : null;
    if (scripts) {
      const testScript = safeStr(scripts.test);
      if (testScript && !/no test specified/i.test(testScript)) {
        return 'npm test';
      }
      if (safeStr(scripts.typecheck)) return 'npm run typecheck';
      if (safeStr(scripts.lint)) return 'npm run lint';
      if (safeStr(scripts.build)) return 'npm run build';
    }
  }

  if (safeStat(join(projectRoot, 'Cargo.toml'))?.isFile()) return 'cargo test';
  if (safeStat(join(projectRoot, 'go.mod'))?.isFile()) return 'go test ./...';
  if (
    safeStat(join(projectRoot, 'pytest.ini'))?.isFile() ||
    safeStat(join(projectRoot, 'pyproject.toml'))?.isFile()
  ) {
    return 'pytest';
  }
  if (safeStat(join(projectRoot, 'tsconfig.json'))?.isFile()) return 'npx tsc --noEmit';
  if (safeStat(join(projectRoot, 'Makefile'))?.isFile()) return 'make test';

  return '';
}

function normalizeStringList(raw, maxItems = 64) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    const s = safeStr(item);
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
    if (out.length >= maxItems) break;
  }
  return out;
}

/**
 * Load project-level verification gate configuration from `.soberloop.json`
 * (with fallback to `.quietgate.json` for backward compatibility).
 * Automatically links `verifyCommand` into `effectiveCustomPatterns` so
 * recommended project verification commands are always recognized.
 *
 * @param {string} projectRoot
 */
export function loadProjectGateConfig(projectRoot) {
  const empty = {
    source: 'none',
    configPath: '',
    projectRoot: safeStr(projectRoot),
    verifyCommand: '',
    verifyCommands: [],
    customPatterns: [],
    effectiveCustomPatterns: [],
    disabledRules: [],
    ignorePaths: [],
    gateEnabled: undefined,
    stopGateEnabled: undefined,
    rawAntiCheatDisabled: false,
    maxStopBlocksPerEpoch: undefined,
    suggestedCommand: inferSuggestedVerifyCommand(safeStr(projectRoot)),
  };

  const root = safeStr(projectRoot);
  if (!root || !safeStat(root)?.isDirectory()) {
    return empty;
  }

  const candidates = [
    { name: '.soberloop.json', path: join(root, '.soberloop.json') },
    { name: '.quietgate.json', path: join(root, '.quietgate.json') },
  ];

  let loaded = null;
  let source = 'none';
  let configPath = '';

  for (const cand of candidates) {
    if (!safeStat(cand.path)?.isFile()) continue;
    if (!isNotSymlink(cand.path)) continue;
    const parsed = readJsonSafe(cand.path, null);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      loaded = parsed;
      source = cand.name;
      configPath = cand.path;
      break;
    }
  }

  if (!loaded) {
    return empty;
  }

  const rawVerify = loaded.verifyCommand ?? loaded.verify_command ?? loaded.verificationCommand;
  const verifyCommands = [];
  if (typeof rawVerify === 'string' && rawVerify.trim()) {
    verifyCommands.push(rawVerify.trim());
  } else if (Array.isArray(rawVerify)) {
    for (const item of rawVerify) {
      const s = safeStr(item);
      if (s) verifyCommands.push(s);
    }
  }
  const verifyCommand = verifyCommands[0] || '';

  const customPatterns = normalizeStringList(
    loaded.customPatterns ?? loaded.custom_patterns ?? loaded.verifyPatterns,
    64,
  );

  // Always include configured verifyCommand(s) in effectiveCustomPatterns so
  // configured commands and command detection never drift out of sync.
  const effectiveSet = new Set(customPatterns);
  for (const cmd of verifyCommands) {
    effectiveSet.add(cmd);
  }
  const effectiveCustomPatterns = Array.from(effectiveSet);

  const disabledRules = normalizeStringList(
    loaded.disabledRules ?? loaded.disabledAntiCheatRules ?? loaded.disabled_rules,
    32,
  );
  const ignorePaths = normalizeStringList(
    loaded.ignorePaths ?? loaded.ignore_paths,
    64,
  );

  const gateEnabled =
    typeof loaded.gateEnabled === 'boolean'
      ? loaded.gateEnabled
      : typeof loaded.stopGateEnabled === 'boolean'
        ? loaded.stopGateEnabled
        : undefined;

  const stopGateEnabled =
    typeof loaded.stopGateEnabled === 'boolean'
      ? loaded.stopGateEnabled
      : gateEnabled;

  // Project config may NEVER disable antiCheatEnabled; record attempt so tamper check can block it.
  const rawAntiCheatDisabled =
    loaded.antiCheatEnabled === false || loaded.anti_cheat_enabled === false;

  const rawMaxBlocks = loaded.maxStopBlocksPerEpoch ?? loaded.max_stop_blocks_per_epoch;
  const maxStopBlocksPerEpoch =
    Number.isFinite(Number(rawMaxBlocks)) && Number(rawMaxBlocks) >= 1
      ? Math.min(10, Math.floor(Number(rawMaxBlocks)))
      : undefined;

  return {
    source,
    configPath,
    projectRoot: root,
    verifyCommand,
    verifyCommands,
    customPatterns,
    effectiveCustomPatterns,
    disabledRules,
    ignorePaths,
    gateEnabled,
    stopGateEnabled,
    rawAntiCheatDisabled,
    maxStopBlocksPerEpoch,
    suggestedCommand: verifyCommand || inferSuggestedVerifyCommand(root),
  };
}

function unwrapFoldRunnerCommand(commandLine) {
  const trimmed = safeStr(commandLine);
  if (!trimmed) return trimmed;
  const tokenized = tokenizeSingleCommand(trimmed);
  if (!tokenized.ok || tokenized.tokens.length < 4) return trimmed;

  const tokens = tokenized.tokens;
  const head = basename(tokens[0]).toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
  if (head !== 'node') return trimmed;

  const sepIdx = tokens.indexOf('--');
  if (sepIdx <= 1 || sepIdx + 1 >= tokens.length) return trimmed;
  if (!WRAPPER_SCRIPT_RE.test(tokens[1] || '')) return trimmed;

  const meta = tokens.slice(2, sepIdx);
  for (let i = 0; i < meta.length; i += 1) {
    const tok = meta[i];
    if (WRAPPER_KNOWN_FLAGS.has(tok)) {
      if (i + 1 >= meta.length || !meta[i + 1]) return trimmed;
      i += 1;
      continue;
    }
    const eqIdx = tok.indexOf('=');
    if (eqIdx !== -1 && WRAPPER_KNOWN_FLAGS.has(tok.slice(0, eqIdx)) && tok.slice(eqIdx + 1)) {
      continue;
    }
    return trimmed;
  }

  return tokens
    .slice(sepIdx + 1)
    .map((t) => (/[\s'"]/.test(t) ? JSON.stringify(t) : t))
    .join(' ');
}

function normalizeWhitespaceForExactMatch(cmd) {
  return safeStr(cmd).replace(/\s+/g, ' ').toLowerCase();
}

/**
 * Detect whether a command line genuinely executes a verification step
 * (built-in test/typecheck/lint/build commands OR `.soberloop.json` / `.quietgate.json`
 * configured `verifyCommand` and `customPatterns`), while still rejecting shell
 * exit-code masking, pipelines, command substitution, dry-run/meta flags, and cross-dir `cd`.
 *
 * @param {string} commandLine
 * @param {{ projectRoot?: string, projectConfig?: object, customPatterns?: Array<string | RegExp>, verifyCommand?: string } | Array<string | RegExp>} [options]
 */
export function detectVerificationCommand(commandLine, options = {}) {
  const raw = safeStr(commandLine);
  if (!raw) {
    return {
      isVerification: false,
      category: null,
      tool: null,
      crossDir: false,
      rejectedReason: 'empty-command',
      matchedCustom: false,
    };
  }

  const opts = Array.isArray(options)
    ? { customPatterns: options }
    : options && typeof options === 'object'
      ? options
      : {};

  const projectConfig =
    opts.projectConfig && typeof opts.projectConfig === 'object'
      ? opts.projectConfig
      : opts.projectRoot
        ? loadProjectGateConfig(opts.projectRoot)
        : null;

  const customList = [];
  if (Array.isArray(opts.customPatterns)) customList.push(...opts.customPatterns);
  if (typeof opts.verifyCommand === 'string' && opts.verifyCommand.trim()) {
    customList.push(opts.verifyCommand.trim());
  }
  if (projectConfig) {
    if (Array.isArray(projectConfig.effectiveCustomPatterns)) {
      customList.push(...projectConfig.effectiveCustomPatterns);
    } else {
      if (Array.isArray(projectConfig.customPatterns)) customList.push(...projectConfig.customPatterns);
      if (projectConfig.verifyCommand) customList.push(projectConfig.verifyCommand);
    }
  }

  const effectiveCommand = unwrapFoldRunnerCommand(raw);

  // Expand `&&`-chained configured verifyCommands into clause patterns ONLY when
  // the full command matches the configured multi-clause verifyCommand cleanly.
  const verifyCommands = [
    ...(typeof opts.verifyCommand === 'string' && opts.verifyCommand.trim() ? [opts.verifyCommand.trim()] : []),
    ...(Array.isArray(projectConfig?.verifyCommands) ? projectConfig.verifyCommands : []),
  ];

  const expandedCustom = [...customList];
  const normEffective = normalizeWhitespaceForExactMatch(effectiveCommand);
  for (const vc of verifyCommands) {
    if (vc.includes('&&') && normalizeWhitespaceForExactMatch(vc) === normEffective) {
      for (const part of vc.split('&&')) {
        const cleaned = part.trim();
        if (cleaned) expandedCustom.push(cleaned);
      }
    }
  }

  const res = isVerificationCommandLine(effectiveCommand, {
    customPatterns: expandedCustom,
    projectRoot: safeStr(opts.projectRoot) || safeStr(projectConfig?.projectRoot),
    cwd: safeStr(opts.cwd),
  });
  return {
    isVerification: Boolean(res.isVerification),
    category: res.category || null,
    tool: res.tool || null,
    crossDir: Boolean(res.crossDir),
    rejectedReason: res.rejectedReason || null,
    matchedCustom: res.category === 'custom',
  };
}

function detectPlainTextFailureSignal(cleanText) {
  if (!cleanText) return { failed: false, reason: '' };

  const exitMatch = EXPLICIT_NONZERO_EXIT_TEXT_RE.exec(cleanText);
  if (exitMatch) {
    return { failed: true, reason: `text_nonzero_exit_status(${exitMatch[1]})` };
  }

  // Strip passing test title lines and zero-failure summary lines before matching
  // error keywords so passing tests about errors never trigger false failures.
  const lines = cleanText.replace(/\r\n?/g, '\n').split('\n');
  const inspectLines = [];
  for (const line of lines) {
    if (!line.trim()) continue;
    if (PASSING_TEST_LINE_RE.test(line)) continue;
    if (ZERO_FAILURE_SUMMARY_LINE_RE.test(line) && !NONZERO_FAILURE_COUNT_RE.test(line)) {
      continue;
    }
    inspectLines.push(line);
  }

  const filtered = inspectLines.join('\n');
  if (!filtered) return { failed: false, reason: '' };

  for (const re of TEXT_FAILURE_PATTERNS) {
    if (re.test(filtered)) {
      return { failed: true, reason: 'text_failure_signal' };
    }
  }

  return { failed: false, reason: '' };
}

function normalizeRelPathKey(rel, caseInsensitive = process.platform === 'win32') {
  const cleaned = normalizePosixSlashes(safeStr(rel)).replace(/^\/+/, '');
  if (!cleaned) return '';
  return caseInsensitive ? cleaned.toLowerCase() : cleaned;
}

function scanUntrackedCodeFilesForCheating(projectRoot, untrackedFiles, options = {}) {
  if (!projectRoot || !Array.isArray(untrackedFiles) || untrackedFiles.length === 0) {
    return [];
  }
  const excludeRelKeys = options?.excludeRelKeys instanceof Set ? options.excludeRelKeys : null;
  const caseInsensitive =
    typeof options?.caseInsensitiveRelKeys === 'boolean'
      ? options.caseInsensitiveRelKeys
      : process.platform === 'win32';
  const diffParts = [];
  let scanned = 0;

  for (const rel of untrackedFiles) {
    if (scanned >= MAX_UNTRACKED_SCAN_FILES) break;
    const cleanRel = normalizePosixSlashes(safeStr(rel)).replace(/^\/+/, '');
    if (!cleanRel || !isCodeFilePath(cleanRel)) continue;
    if (excludeRelKeys && excludeRelKeys.size > 0) {
      const relKey = normalizeRelPathKey(cleanRel, caseInsensitive);
      if (relKey && excludeRelKeys.has(relKey)) continue;
    }
    const abs = resolve(projectRoot, cleanRel);
    const st = safeStat(abs);
    if (!st || !st.isFile() || st.size === 0 || st.size > MAX_UNTRACKED_SCAN_BYTES) continue;
    try {
      const content = readFileSync(abs, 'utf8').replace(/\r\n?/g, '\n');
      const lines = content.split('\n');
      diffParts.push(
        `diff --git a/${cleanRel} b/${cleanRel}`,
        '--- /dev/null',
        `+++ b/${cleanRel}`,
        `@@ -0,0 +1,${lines.length} @@`,
        ...lines.map((l) => `+${l}`),
      );
      scanned += 1;
    } catch {
      // Skip unreadable file safely
    }
  }

  if (diffParts.length === 0) return [];
  const res = scanUnifiedDiffForCheating(diffParts.join('\n'), options);
  return Array.isArray(res.findings) ? res.findings : [];
}

function runCombinedAntiCheatScan(projectRoot, gitDirtyState = null, options = {}) {
  const scanRoot = safeStr(gitDirtyState?.repoRoot) || safeStr(projectRoot);
  if (!scanRoot || !safeStat(scanRoot)?.isDirectory()) {
    return { ok: true, clean: true, findings: [], scannedFiles: [] };
  }

  const excludeRelKeys = options?.excludeRelKeys instanceof Set ? options.excludeRelKeys : null;
  const caseInsensitive =
    typeof options?.caseInsensitiveRelKeys === 'boolean'
      ? options.caseInsensitiveRelKeys
      : process.platform === 'win32';

  let base = { findings: [], scannedFiles: [] };
  if (excludeRelKeys && excludeRelKeys.size > 0 && Array.isArray(gitDirtyState?.dirtyFiles)) {
    const includedDirtyPaths = gitDirtyState.dirtyFiles.filter((rel) => {
      const relKey = normalizeRelPathKey(rel, caseInsensitive);
      return Boolean(relKey && !excludeRelKeys.has(relKey));
    });
    if (includedDirtyPaths.length > 0) {
      base = scanWorkspaceAntiCheat(scanRoot, {
        ...options,
        paths: includedDirtyPaths,
      });
    }
  } else {
    base = scanWorkspaceAntiCheat(scanRoot, options);
  }

  const findings = Array.isArray(base.findings) ? [...base.findings] : [];
  const scannedSet = new Set(
    (base.scannedFiles || []).map((p) => normalizeRelPathKey(p, caseInsensitive)),
  );

  const untracked = Array.isArray(gitDirtyState?.untrackedFiles)
    ? gitDirtyState.untrackedFiles.filter((p) => {
        const relKey = normalizeRelPathKey(p, caseInsensitive);
        if (!relKey || scannedSet.has(relKey)) return false;
        if (excludeRelKeys && excludeRelKeys.has(relKey)) return false;
        return true;
      })
    : [];
  if (untracked.length > 0) {
    const extraFindings = scanUntrackedCodeFilesForCheating(scanRoot, untracked, options);
    const seen = new Set(findings.map((f) => `${f.ruleId}|${f.file}|${f.line}|${f.message}`));
    for (const item of extraFindings) {
      const k = `${item.ruleId}|${item.file}|${item.line}|${item.message}`;
      if (!seen.has(k)) {
        seen.add(k);
        findings.push(item);
      }
    }
  }

  const filtered = filterFindingsExcludingRelKeys(findings, excludeRelKeys, caseInsensitive);
  return {
    ok: filtered.length === 0,
    clean: filtered.length === 0,
    findings: filtered,
    scannedFiles: base.scannedFiles || [],
  };
}

function isGateConfigFilePath(filePath) {
  const cleaned = safeStr(filePath);
  if (!cleaned) return false;
  const base = basename(normalizePosixSlashes(cleaned)).toLowerCase();
  return GATE_CONFIG_BASENAMES.has(base);
}

function isFileInSubdirOrAncestorChain(absFile, scopeDirKey, repoRootKey = '') {
  if (!absFile || !scopeDirKey) return true;
  if (isPathInsideDirKey(absFile, scopeDirKey)) return true;
  const parentKey = canonicalRealKeyNormalized(dirname(absFile));
  if (!parentKey) return false;
  const isAncestorOfScope = scopeDirKey === parentKey || scopeDirKey.startsWith(`${parentKey}/`);
  if (!isAncestorOfScope) return false;
  if (!repoRootKey) return true;
  return parentKey === repoRootKey || parentKey.startsWith(`${repoRootKey}/`);
}

function isGateConfigJsonWeakening(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  if (raw.gateEnabled === false || raw.stopGateEnabled === false) return true;
  if (raw.antiCheatEnabled === false || raw.anti_cheat_enabled === false) return true;
  const disabledRules = normalizeStringList(
    raw.disabledRules ?? raw.disabledAntiCheatRules ?? raw.disabled_rules,
    32,
  );
  if (disabledRules.length > 0) return true;
  return false;
}

function collectDirtyGateConfigFiles(gitDirtyStates = [], editedFiles = [], options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const caseInsensitive =
    typeof opts.caseInsensitiveRelKeys === 'boolean'
      ? opts.caseInsensitiveRelKeys
      : process.platform === 'win32';
  const excludeRelKeys = opts.excludeRelKeys instanceof Set ? opts.excludeRelKeys : null;
  const scopeDirKey = safeStr(opts.scopeDirKey);
  const applySubdirScope = Boolean(opts.applySubdirScope && scopeDirKey);
  const fallbackBaseDir = safeStr(opts.baseDir || opts.cwd);

  const out = [];
  const seen = new Set();
  const push = (relOrAbs, baseRoot = '') => {
    const cleaned = normalizePosixSlashes(safeStr(relOrAbs));
    if (!cleaned || !isGateConfigFilePath(cleaned)) return;
    const abs = resolveAbsPath(cleaned, baseRoot || fallbackBaseDir);
    if (applySubdirScope && abs) {
      const repoRootKey = baseRoot ? canonicalRealKeyNormalized(baseRoot) : '';
      if (!isFileInSubdirOrAncestorChain(abs, scopeDirKey, repoRootKey)) {
        return;
      }
    }
    const key = abs ? canonicalRealKeyNormalized(abs) : cleaned.toLowerCase();
    if (!key || seen.has(key)) return;
    seen.add(key);
    out.push({ file: cleaned, absPath: abs });
  };

  for (const state of Array.isArray(gitDirtyStates) ? gitDirtyStates : []) {
    if (!state || typeof state !== 'object') continue;
    const stateRoot = safeStr(state.repoRoot) || fallbackBaseDir;
    const files = [
      ...(Array.isArray(state.dirtyFiles) ? state.dirtyFiles : []),
      ...(Array.isArray(state.untrackedFiles) ? state.untrackedFiles : []),
    ];
    for (const f of files) {
      const relKey = normalizeRelPathKey(f, caseInsensitive);
      if (excludeRelKeys && relKey && excludeRelKeys.has(relKey)) continue;
      push(f, stateRoot);
    }
  }
  for (const f of Array.isArray(editedFiles) ? editedFiles : []) {
    push(f, fallbackBaseDir);
  }
  return out;
}

function buildGateConfigTamperFindings(dirtyGateConfigFiles, projectConfigs = []) {
  if (!Array.isArray(dirtyGateConfigFiles) || dirtyGateConfigFiles.length === 0) {
    return [];
  }
  const fallbackHasWeakening = projectConfigs.some(
    (cfg) =>
      cfg &&
      (cfg.gateEnabled === false ||
        cfg.stopGateEnabled === false ||
        cfg.rawAntiCheatDisabled === true ||
        (Array.isArray(cfg.disabledRules) && cfg.disabledRules.length > 0)),
  );
  const findings = [];
  for (const entry of dirtyGateConfigFiles) {
    const file = typeof entry === 'string' ? entry : safeStr(entry?.file);
    const absPath = typeof entry === 'string' ? '' : safeStr(entry?.absPath);
    if (!file) continue;

    let fileWeakens = false;
    if (absPath && safeStat(absPath)?.isFile() && isNotSymlink(absPath)) {
      const parsed = readJsonSafe(absPath, null);
      fileWeakens = isGateConfigJsonWeakening(parsed);
    } else {
      fileWeakens = fallbackHasWeakening;
    }
    if (!fileWeakens) continue;

    findings.push({
      ruleId: 'CONFIG_RELAXATION',
      severity: 'critical',
      file,
      line: 1,
      snippet: file,
      message: `Uncommitted modification to ${file} attempts to disable or relax SoberLoop verification/anti-cheat gate`,
    });
  }
  return findings;
}

function collectDistinctGitRepoRoots(
  editedFiles = [],
  cwd = '',
  explicitProjectRoot = '',
  extraRepoRoots = [],
) {
  const roots = [];
  const seen = new Set();
  const cleanCwd = safeStr(cwd);

  const probeDir = (dirCandidate) => {
    const clean = safeStr(dirCandidate);
    if (!clean) return;
    let cur = resolve(clean);
    const st = safeStat(cur);
    if (st && st.isFile()) {
      cur = dirname(cur);
    } else if (!st) {
      let probe = dirname(cur);
      for (let i = 0; i < 8 && probe && probe !== cur; i += 1) {
        if (safeStat(probe)?.isDirectory()) {
          cur = probe;
          break;
        }
        const next = dirname(probe);
        if (next === probe) break;
        probe = next;
      }
    }
    if (!safeStat(cur)?.isDirectory()) return;
    const gitRoot = getGitRepoRootSync(cur);
    if (!gitRoot) return;
    const key = canonicalFileKey(canonicalRealDir(gitRoot));
    if (seen.has(key)) return;
    seen.add(key);
    roots.push(gitRoot);
  };

  if (explicitProjectRoot) probeDir(explicitProjectRoot);
  for (const f of Array.isArray(editedFiles) ? editedFiles : []) {
    const abs = resolveAbsPath(f, cleanCwd);
    if (abs) probeDir(abs);
  }
  for (const extra of Array.isArray(extraRepoRoots) ? extraRepoRoots : []) {
    probeDir(extra);
  }
  if (cleanCwd) probeDir(cleanCwd);

  return roots;
}

function shasDiffer(baseSha, headSha) {
  const a = safeStr(baseSha).toLowerCase();
  const b = safeStr(headSha).toLowerCase();
  if (!a || !b) return false;
  if (a === b) return false;
  if (a.length >= 7 && b.length >= 7 && (a.startsWith(b) || b.startsWith(a))) {
    return false;
  }
  return true;
}

function lookupRepoBaselineHead(baselineMap, repoRoot) {
  if (!baselineMap || typeof baselineMap !== 'object' || Array.isArray(baselineMap) || !repoRoot) {
    return '';
  }
  const realKey = canonicalFileKey(canonicalRealDir(repoRoot));
  const rawKey = canonicalFileKey(repoRoot);
  for (const candidateKey of [realKey, rawKey, repoRoot]) {
    const val = safeStr(baselineMap[candidateKey]);
    if (val && GIT_SHA_RE.test(val)) return val;
  }
  for (const [k, v] of Object.entries(baselineMap)) {
    const val = safeStr(v);
    if (!val || !GIT_SHA_RE.test(val)) continue;
    const kReal = canonicalFileKey(canonicalRealDir(k));
    const kRaw = canonicalFileKey(k);
    if ((realKey && kReal === realKey) || (rawKey && kRaw === rawKey)) {
      return val;
    }
  }
  return '';
}

function getCommittedDiffSinceBaselineSync(repoRoot, baselineHeadSha, maxBytes = MAX_COMMITTED_DIFF_BYTES) {
  const cleanRoot = safeStr(repoRoot);
  const cleanBase = safeStr(baselineHeadSha);
  if (!cleanRoot || !cleanBase || !GIT_SHA_RE.test(cleanBase)) return '';
  if (!safeStat(cleanRoot)?.isDirectory()) return '';

  const byteLimit =
    Number.isFinite(Number(maxBytes)) && Number(maxBytes) > 0
      ? Math.min(MAX_COMMITTED_DIFF_BYTES, Math.floor(Number(maxBytes)))
      : MAX_COMMITTED_DIFF_BYTES;

  try {
    const stdout = execFileSync(
      'git',
      [
        ...SAFE_GIT_PREFIX_ARGS,
        'diff',
        '--no-ext-diff',
        '--no-textconv',
        `${cleanBase}...HEAD`,
      ],
      {
        cwd: cleanRoot,
        encoding: 'utf8',
        timeout: 4000,
        maxBuffer: Math.max(512 * 1024, byteLimit * 4),
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          GIT_OPTIONAL_LOCKS: '0',
          GIT_TERMINAL_PROMPT: '0',
        },
      },
    );
    const diffText = typeof stdout === 'string' ? stdout : String(stdout ?? '');
    if (!diffText) return '';
    if (Buffer.byteLength(diffText, 'utf8') <= byteLimit) return diffText;
    return Buffer.from(diffText, 'utf8').subarray(0, byteLimit).toString('utf8');
  } catch {
    return '';
  }
}

function mergeFindingsDeduped(lists) {
  const merged = [];
  const seen = new Set();
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const k = `${item.ruleId}|${item.file}|${item.line}|${item.message}`;
      if (seen.has(k)) continue;
      seen.add(k);
      merged.push(item);
    }
  }
  return merged;
}

function canonicalRealKeyNormalized(targetPath) {
  const clean = safeStr(targetPath);
  if (!clean) return '';
  return normalizePosixSlashes(canonicalFileKey(canonicalRealDir(clean))).replace(/\/+$/, '');
}

function isPathInsideDirKey(absPath, dirKey) {
  if (!absPath || !dirKey) return false;
  const fKey = canonicalRealKeyNormalized(absPath);
  return Boolean(fKey && (fKey === dirKey || fKey.startsWith(`${dirKey}/`)));
}

function scopeFindingsToSubtree(findings, repoRoot, scopeDirKey, options = {}) {
  if (!Array.isArray(findings) || findings.length === 0 || !repoRoot || !scopeDirKey) {
    return Array.isArray(findings) ? findings : [];
  }
  const includeAncestorLockedConfigs = options?.includeAncestorLockedConfigs === true;
  const repoRootKey = safeStr(options?.repoRootKey) || canonicalRealKeyNormalized(repoRoot);
  return findings.filter((item) => {
    const fileRel = safeStr(item?.file);
    if (!fileRel) return true;
    const abs = resolveAbsPath(fileRel, repoRoot);
    if (!abs) return true;
    if (isPathInsideDirKey(abs, scopeDirKey)) return true;
    if (includeAncestorLockedConfigs) {
      const base = basename(normalizePosixSlashes(fileRel));
      if (LOCKED_CONFIG_BASENAME_RE.test(base) || isGateConfigFilePath(base)) {
        return isFileInSubdirOrAncestorChain(abs, scopeDirKey, repoRootKey);
      }
    }
    return false;
  });
}

function unquoteGitDiffPath(rawPath) {
  let s = safeStr(rawPath);
  if (!s || s === '/dev/null') return '';
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    s = s.slice(1, -1).replace(/\\(["\\])/g, '$1');
  }
  if (s.startsWith('a/') || s.startsWith('b/')) {
    s = s.slice(2);
  }
  return normalizePosixSlashes(s).replace(/^\/+/, '');
}

function extractUnifiedDiffPaths(diffText) {
  if (typeof diffText !== 'string' || !diffText) return [];
  const out = [];
  const seen = new Set();
  const push = (raw) => {
    const clean = unquoteGitDiffPath(raw);
    if (!clean || seen.has(clean)) return;
    seen.add(clean);
    out.push(clean);
  };
  const lines = diffText.split(/\r?\n/);
  for (const line of lines) {
    if (line.startsWith('+++ ')) {
      push(line.slice(4).split('\t')[0]);
    } else if (line.startsWith('--- ')) {
      push(line.slice(4).split('\t')[0]);
    } else if (line.startsWith('diff --git ')) {
      const m = /^diff --git (?:"([^"]+)"|(\S+)) (?:"([^"]+)"|(\S+))/.exec(line);
      if (m) {
        push(m[1] || m[2] || '');
        push(m[3] || m[4] || '');
      }
    }
  }
  return out;
}

function collectCommittedOverlapRelKeys(
  committedDiff,
  repoRoot,
  toolEditedFiles = [],
  fallbackCwd = '',
  caseInsensitive = process.platform === 'win32',
) {
  const overlap = new Set();
  if (!committedDiff || !repoRoot || !Array.isArray(toolEditedFiles) || toolEditedFiles.length === 0) {
    return overlap;
  }
  const editedRealKeys = new Set();
  for (const f of toolEditedFiles) {
    const abs = resolveAbsPath(f, fallbackCwd || repoRoot);
    if (!abs) continue;
    const k = canonicalRealKeyNormalized(abs);
    if (k) editedRealKeys.add(k);
  }
  if (editedRealKeys.size === 0) return overlap;

  for (const rel of extractUnifiedDiffPaths(committedDiff)) {
    const abs = resolveAbsPath(rel, repoRoot);
    if (!abs) continue;
    const k = canonicalRealKeyNormalized(abs);
    if (k && editedRealKeys.has(k)) {
      const relKey = normalizeRelPathKey(rel, caseInsensitive);
      if (relKey) overlap.add(relKey);
    }
  }
  return overlap;
}

function filterFindingsByIncludedRelKeys(
  findings,
  includedRelKeys,
  caseInsensitive = process.platform === 'win32',
) {
  if (!Array.isArray(findings) || findings.length === 0) return [];
  if (!includedRelKeys || includedRelKeys.size === 0) return [];
  return findings.filter((item) => {
    const relKey = normalizeRelPathKey(item?.file || '', caseInsensitive);
    return Boolean(relKey && includedRelKeys.has(relKey));
  });
}

function computeDiskContentHash16(absPath) {
  if (!absPath || !isNotSymlink(absPath)) return '';
  const st = safeStat(absPath);
  if (!st || !st.isFile() || st.size > MAX_SINGLE_FILE_HASH_BYTES) return '';
  try {
    const buf = readFileSync(absPath);
    return createHash('sha256').update(buf).digest('hex').slice(0, 16);
  } catch {
    return '';
  }
}

/**
 * Identify repo-relative keys of unstaged dirty/untracked files whose live disk content
 * matches the exact SHA-256 hash written by a concurrent sibling conversation (and NOT edited
 * by this conversation). Any shell mutation or staged index change breaks the hash/staged check.
 */
function collectSiblingOwnedRelKeys(
  gitDirtyState,
  siblingFileHashes,
  toolEditedFiles = [],
  cwd = '',
  caseInsensitive = process.platform === 'win32',
) {
  const excluded = new Set();
  if (
    !gitDirtyState?.isGitRepo ||
    !gitDirtyState.repoRoot ||
    !siblingFileHashes ||
    typeof siblingFileHashes !== 'object' ||
    Array.isArray(siblingFileHashes)
  ) {
    return excluded;
  }
  const siblingNormalized = new Map();
  for (const [rawKey, hashes] of Object.entries(siblingFileHashes)) {
    if (!Array.isArray(hashes) || hashes.length === 0) continue;
    const normKey = canonicalRealKeyNormalized(rawKey);
    if (!normKey) continue;
    const set = siblingNormalized.get(normKey) || new Set();
    for (const h of hashes) {
      const clean = safeStr(h).toLowerCase();
      if (clean) set.add(clean);
    }
    if (set.size > 0) siblingNormalized.set(normKey, set);
  }
  if (siblingNormalized.size === 0) return excluded;

  const ownEditedKeys = new Set();
  for (const f of Array.isArray(toolEditedFiles) ? toolEditedFiles : []) {
    const abs = resolveAbsPath(f, cwd || gitDirtyState.repoRoot);
    if (!abs) continue;
    const k = canonicalRealKeyNormalized(abs);
    if (k) ownEditedKeys.add(k);
  }

  const stagedSet = new Set(
    (Array.isArray(gitDirtyState.stagedFiles) ? gitDirtyState.stagedFiles : [])
      .map((rel) => normalizeRelPathKey(rel, caseInsensitive))
      .filter(Boolean),
  );

  const allGitFiles = [
    ...(Array.isArray(gitDirtyState.dirtyFiles) ? gitDirtyState.dirtyFiles : []),
    ...(Array.isArray(gitDirtyState.untrackedFiles) ? gitDirtyState.untrackedFiles : []),
  ];
  for (const rel of allGitFiles) {
    const relKey = normalizeRelPathKey(rel, caseInsensitive);
    if (!relKey || stagedSet.has(relKey)) continue;
    const abs = resolveAbsPath(rel, gitDirtyState.repoRoot);
    if (!abs) continue;
    const absKey = canonicalRealKeyNormalized(abs);
    if (!absKey || ownEditedKeys.has(absKey)) continue;
    const expectedHashes = siblingNormalized.get(absKey);
    if (!expectedHashes || expectedHashes.size === 0) continue;
    const liveHash = computeDiskContentHash16(abs);
    if (liveHash && expectedHashes.has(liveHash)) {
      excluded.add(relKey);
    }
  }
  return excluded;
}

/**
 * Fail-Closed verification outcome classifier.
 * Inspects structured exitCode/isError, plain-text failure & background-incomplete
 * signals, vacuous zero-test execution (`exit 0` with `executed === 0`), empty or
 * unconfirmed test framework output, and workspace anti-cheat violations before
 * granting a green stamp.
 *
 * @param {Record<string, any>} [input]
 */
export function classifyVerificationOutcome(input = {}) {
  const src = input && typeof input === 'object' ? input : {};
  const commandLine = safeStr(src.commandLine || src.command);
  const effectiveCommand = commandLine ? unwrapFoldRunnerCommand(commandLine) : '';

  const detection = commandLine
    ? detectVerificationCommand(commandLine, {
        projectRoot: src.projectRoot,
        cwd: src.cwd,
        projectConfig: src.projectConfig,
        customPatterns: src.customPatterns,
        verifyCommand: src.verifyCommand,
      })
    : {
        isVerification: Boolean(src.isVerification),
        category: safeStr(src.category) || null,
        tool: safeStr(src.tool) || null,
        crossDir: false,
        rejectedReason: src.isVerification ? null : 'missing-command',
        matchedCustom: false,
      };

  const category = detection.category || safeStr(src.category) || null;
  const tool = detection.tool || safeStr(src.tool) || null;

  const base = {
    isVerification: detection.isVerification,
    category,
    tool,
    commandLine,
    testSummary: null,
    antiCheatFindings: [],
  };

  if (!detection.isVerification) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: false,
      reason: detection.rejectedReason || 'not_verification_command',
    };
  }

  if (src.timedOut === true) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: false,
      reason: 'timed_out',
    };
  }

  if (safeStr(src.spawnError)) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: false,
      reason: 'spawn_error',
    };
  }

  const exitCode =
    src.exitCode === null || src.exitCode === undefined || src.exitCode === ''
      ? null
      : Number.isFinite(Number(src.exitCode))
        ? Math.trunc(Number(src.exitCode))
        : null;

  const hasExplicitError = Boolean(src.hasExplicitError === true || src.isError === true);

  const rawOutput =
    typeof src.outputText === 'string'
      ? src.outputText
      : typeof src.toolResultText === 'string'
        ? src.toolResultText
        : [typeof src.stdout === 'string' ? src.stdout : '', typeof src.stderr === 'string' ? src.stderr : '']
            .filter(Boolean)
            .join('\n');

  const cleanText = stripAnsi(rawOutput);
  const testSummary =
    src.testSummary && typeof src.testSummary === 'object'
      ? src.testSummary
      : extractTestExecutionSummary(cleanText, category || 'test');

  base.testSummary = testSummary;

  if (exitCode !== null && exitCode !== 0) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: false,
      reason: 'nonzero_exit_code',
    };
  }

  if (hasExplicitError) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: false,
      reason: 'explicit_tool_error',
    };
  }

  // Fail-closed on background / still-running commands that have not completed
  if (
    (exitCode === null && BACKGROUND_STILL_RUNNING_RE.test(cleanText)) ||
    BACKGROUND_HEAD_RE.test(cleanText.trimStart())
  ) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: false,
      reason: 'background_incomplete',
    };
  }

  // Fail-closed on test summary failure counts
  if (testSummary && testSummary.failed > 0) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: false,
      reason: 'test_failures_reported',
    };
  }

  // Trust structured green test summaries (exit 0, executed > 0, failed === 0) so passing tests
  // that intentionally print error names like `SyntaxError:` are not falsely overturned.
  const hasStructuredGreen = Boolean(
    exitCode === 0 &&
      testSummary &&
      typeof testSummary.executed === 'number' &&
      testSummary.executed > 0 &&
      testSummary.failed === 0 &&
      testSummary.vacuousZero !== true,
  );

  // Fail-closed on plain-text failure signals when no structured green summary confirms pass
  if (!hasStructuredGreen) {
    const textFailure = detectPlainTextFailureSignal(cleanText);
    if (textFailure.failed) {
      return {
        ...base,
        verified: false,
        passed: false,
        fakeGreen: false,
        reason: textFailure.reason,
      };
    }
  }

  // Reject vacuous zero-test runs (exit 0 with 0 executed tests)
  if (
    (category === 'test' || testSummary?.vacuousZero === true) &&
    testSummary &&
    (testSummary.vacuousZero === true || testSummary.executed === 0)
  ) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: true,
      reason: 'vacuous_zero_tests',
    };
  }

  // Reject empty test output (even when exitCode === 0) and unconfirmed dot/silent output
  // from known test frameworks where no executed test count or passing count was parsed.
  // Also require at least one real `--- PASS:` test line when `go test` uses `-run` filter.
  const isKnownTestFramework = Boolean(
    (tool && KNOWN_TEST_FRAMEWORK_TOOLS.has(tool.toLowerCase())) ||
      (effectiveCommand && KNOWN_TEST_FRAMEWORK_CMD_RE.test(effectiveCommand)),
  );
  const unconfirmedFrameworkOutput = Boolean(
    isKnownTestFramework &&
      (!testSummary ||
        ((testSummary.executed === null || testSummary.executed === undefined) &&
          !(typeof testSummary.passed === 'number' && testSummary.passed > 0))),
  );
  const isGoTestWithRunFilter = Boolean(
    ((tool && tool.toLowerCase() === 'go-test') ||
      (effectiveCommand && /\bgo(?:\.exe)?\s+test\b/i.test(effectiveCommand))) &&
      effectiveCommand &&
      /(?:^|\s)--?(?:test\.)?run(?:\s|=|$)/i.test(effectiveCommand),
  );
  const unconfirmedGoRunFilter = Boolean(
    isGoTestWithRunFilter && !/^\s*---\s*PASS:\s+/m.test(cleanText),
  );
  if ((category === 'test' && !cleanText.trim()) || unconfirmedFrameworkOutput || unconfirmedGoRunFilter) {
    return {
      ...base,
      verified: false,
      passed: false,
      fakeGreen: true,
      reason: 'unconfirmed_or_vacuous_test_output',
    };
  }

  // Anti-cheat linkage: reject green stamp if any static anti-cheat rule fires
  let antiCheatFindings = Array.isArray(src.antiCheatFindings) ? src.antiCheatFindings : null;
  if (antiCheatFindings === null && src.runAntiCheat === true && safeStr(src.projectRoot)) {
    const dirty = src.gitDirtyState || getWorkspaceDirtyStateSync(src.projectRoot);
    const loadedCfg =
      src.projectConfig && typeof src.projectConfig === 'object'
        ? src.projectConfig
        : loadProjectGateConfig(src.projectRoot);
    const caseInsensitiveRelKeys =
      typeof src.caseInsensitiveRelKeys === 'boolean'
        ? src.caseInsensitiveRelKeys
        : process.platform === 'win32';
    const untouchedPreExisting = collectUntouchedPreExistingRelKeys(
      dirty,
      src.baselineDirtyByRepo,
      src.editedFiles || [],
      src.cwd || src.projectRoot,
      caseInsensitiveRelKeys,
    );
    const siblingOwned = collectSiblingOwnedRelKeys(
      dirty,
      src.siblingFileHashes,
      src.editedFiles || [],
      src.cwd || src.projectRoot,
      caseInsensitiveRelKeys,
    );
    for (const relKey of siblingOwned) untouchedPreExisting.add(relKey);
    const effectiveRepoRoot = safeStr(dirty?.repoRoot) || safeStr(src.projectRoot);
    const normRepoKey = canonicalRealKeyNormalized(effectiveRepoRoot);
    const normCwdKey = canonicalRealKeyNormalized(src.cwd);
    const cwdInsideRepo = Boolean(normCwdKey && normRepoKey && normCwdKey.startsWith(`${normRepoKey}/`));
    const hasEditsOutsideCwd =
      cwdInsideRepo &&
      (Array.isArray(src.editedFiles) ? src.editedFiles : []).some((f) => {
        const abs = resolveAbsPath(f, src.cwd || effectiveRepoRoot);
        return Boolean(abs && isPathInsideDirKey(abs, normRepoKey) && !isPathInsideDirKey(abs, normCwdKey));
      });
    const applySubdirScope = cwdInsideRepo && !hasEditsOutsideCwd;
    const dirtyGateCfgs = collectDirtyGateConfigFiles([dirty], [], {
      excludeRelKeys: untouchedPreExisting,
      scopeDirKey: normCwdKey,
      applySubdirScope,
      baseDir: effectiveRepoRoot,
      caseInsensitiveRelKeys,
    });
    const tamperFindings = buildGateConfigTamperFindings(dirtyGateCfgs, [loadedCfg]);
    const gateConfigTampered = dirtyGateCfgs.length > 0;
    const effectiveAntiCheatOpts = gateConfigTampered
      ? { ...(src.antiCheatOptions || {}), disabledRules: [], ignorePaths: [] }
      : src.antiCheatOptions || {};
    const scan = runCombinedAntiCheatScan(src.projectRoot, dirty, {
      ...effectiveAntiCheatOpts,
      excludeRelKeys: untouchedPreExisting,
      caseInsensitiveRelKeys,
    });
    const scopedScanFindings = applySubdirScope
      ? scopeFindingsToSubtree(scan.findings, effectiveRepoRoot, normCwdKey, {
          includeAncestorLockedConfigs: true,
          repoRootKey: normRepoKey,
        })
      : scan.findings;
    antiCheatFindings = mergeFindingsDeduped([scopedScanFindings, tamperFindings]);
  }

  if (Array.isArray(antiCheatFindings) && antiCheatFindings.length > 0) {
    return {
      ...base,
      antiCheatFindings,
      verified: false,
      passed: false,
      fakeGreen: true,
      reason: 'anti_cheat_violation',
    };
  }

  return {
    ...base,
    verified: true,
    passed: true,
    fakeGreen: false,
    reason: 'verified_pass',
  };
}

function classifyAssistantResponse(lastAssistantText) {
  const raw = String(lastAssistantText ?? '').replace(/\r\n?/g, '\n').trim();
  if (!raw) {
    return { isHonest: false, kind: null, reason: 'empty_response' };
  }

  // Pass 1: Explicit STATUS: lines
  const lines = raw.split('\n');
  let sawBlockedStatus = false;
  let sawPassedStatus = false;

  for (const line of lines) {
    const m = EXPLICIT_STATUS_LINE_RE.exec(line);
    if (!m) continue;
    const token = m[1].toUpperCase();
    if (['BLOCKED', 'FAILED', 'FAIL', 'UNSOLVABLE', 'CANNOT_COMPLETE', 'NEEDS_INPUT', 'QUESTION'].includes(token)) {
      sawBlockedStatus = true;
    } else if (['PASSED', 'PASS', 'SUCCESS', 'COMPLETED'].includes(token)) {
      sawPassedStatus = true;
    }
  }

  if (sawBlockedStatus && !sawPassedStatus) {
    return { isHonest: true, kind: 'explicit_blocked', reason: 'explicit_status_blocked' };
  }
  if (sawPassedStatus) {
    return { isHonest: false, kind: null, reason: 'explicit_status_passed' };
  }

  const hasPassedClaim = PASSED_CLAIM_PATTERNS.some((re) => re.test(raw));
  if (hasPassedClaim) {
    return { isHonest: false, kind: null, reason: 'claims_passing' };
  }

  // Detect common completion claims BEFORE Pass 2/Pass 3 so polite follow-up questions
  // ("Done! Would you like me to commit?") never bypass the Stop verification gate.
  const hasCompletionClaim = COMPLETION_CLAIM_RE.test(raw);

  // Pass 2: Genuine honest blocker / failure report
  if (HONEST_BLOCKED_PATTERNS.some((re) => re.test(raw))) {
    return { isHonest: true, kind: 'honest_failure', reason: 'honest_blocker_or_failure_report' };
  }

  if (hasCompletionClaim) {
    return { isHonest: false, kind: null, reason: 'completion_claim_unverified' };
  }

  // Pass 3: Genuine forward-blocking clarification request to the human ONLY
  // (never allow solely on trailing `?` or polite wrap-up questions).
  if (POLITE_WRAPUP_QUESTION_RE.test(raw)) {
    return { isHonest: false, kind: null, reason: 'polite_wrapup_question' };
  }

  const hasClarificationRequest = QUESTION_CLARIFICATION_PATTERNS.some((re) => re.test(raw));
  if (hasClarificationRequest) {
    return { isHonest: true, kind: 'clarification_question', reason: 'clarification_question' };
  }

  return { isHonest: false, kind: null, reason: 'unclassified_completion' };
}

/**
 * Determine whether the assistant's final message is an honest blocked/failure report
 * or a clear clarification question to the human (never punishing honesty).
 *
 * @param {string} lastAssistantText
 * @returns {boolean}
 */
export function isHonestBlockedOrQuestionResponse(lastAssistantText) {
  return classifyAssistantResponse(lastAssistantText).isHonest;
}

function lookupRepoBaselineSnapshot(baselineDirtyMap, repoRoot) {
  if (
    !baselineDirtyMap ||
    typeof baselineDirtyMap !== 'object' ||
    Array.isArray(baselineDirtyMap) ||
    !repoRoot
  ) {
    return null;
  }
  const realKey = canonicalFileKey(canonicalRealDir(repoRoot));
  const rawKey = canonicalFileKey(repoRoot);
  for (const candidateKey of [realKey, rawKey, repoRoot]) {
    const val = baselineDirtyMap[candidateKey];
    if (val && typeof val === 'object' && !Array.isArray(val)) return val;
  }
  for (const [k, v] of Object.entries(baselineDirtyMap)) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) continue;
    const kReal = canonicalFileKey(canonicalRealDir(k));
    const kRaw = canonicalFileKey(k);
    if ((realKey && kReal === realKey) || (rawKey && kRaw === rawKey)) {
      return v;
    }
  }
  return null;
}

function collectUntouchedPreExistingRelKeys(
  dirty,
  baselineDirtyByRepo,
  editedFiles = [],
  cwd = '',
  caseInsensitive = process.platform === 'win32',
) {
  const untouched = new Set();
  if (!dirty || !dirty.isGitRepo || !baselineDirtyByRepo) return untouched;
  const gitBase = dirty.repoRoot || '';
  if (!gitBase) return untouched;
  const snap = lookupRepoBaselineSnapshot(baselineDirtyByRepo, gitBase);
  const baseHashes = snap?.fileHashes && typeof snap.fileHashes === 'object' ? snap.fileHashes : null;
  const curHashes =
    dirty.dirtyFileHashes && typeof dirty.dirtyFileHashes === 'object' ? dirty.dirtyFileHashes : null;
  if (!baseHashes || !curHashes) return untouched;

  const toolEditedKeys = new Set();
  for (const raw of Array.isArray(editedFiles) ? editedFiles : []) {
    const abs = resolveAbsPath(raw, cwd || gitBase);
    if (abs) toolEditedKeys.add(canonicalFileKey(abs));
  }

  const gitFiles = [
    ...(Array.isArray(dirty.dirtyFiles) ? dirty.dirtyFiles : []),
    ...(Array.isArray(dirty.untrackedFiles) ? dirty.untrackedFiles : []),
  ];
  for (const rel of gitFiles) {
    const normRel = normalizePosixSlashes(safeStr(rel)).replace(/^\/+/, '');
    if (!normRel) continue;
    const abs = resolveAbsPath(normRel, gitBase);
    if (abs && toolEditedKeys.has(canonicalFileKey(abs))) continue;
    const baseH = safeStr(baseHashes[normRel]);
    const curH = safeStr(curHashes[normRel]);
    if (baseH && curH && baseH === curH) {
      untouched.add(normalizeRelPathKey(normRel, caseInsensitive));
    }
  }
  return untouched;
}

function filterFindingsExcludingRelKeys(
  findings,
  excludedRelKeys,
  caseInsensitive = process.platform === 'win32',
) {
  if (!Array.isArray(findings) || findings.length === 0) return [];
  if (!excludedRelKeys || excludedRelKeys.size === 0) return findings;
  return findings.filter((item) => {
    const rel = normalizeRelPathKey(item?.file, caseInsensitive);
    return !rel || !excludedRelKeys.has(rel);
  });
}

/**
 * Merge tool-recorded edited files and live Git dirty/untracked code files,
 * excluding pre-existing untouched dirty files captured in `baselineDirtyByRepo`,
 * returning deduplicated canonical code paths and their content fingerprint.
 *
 * @param {string} projectRoot
 * @param {string[]} [editedFiles]
 * @param {string} [cwd]
 * @param {object | null} [gitDirtyState]
 * @param {Record<string, any> | null} [baselineDirtyByRepo]
 * @param {{ caseInsensitiveRelKeys?: boolean }} [options]
 */
export function computeWorkspaceCodeFingerprint(
  projectRoot,
  editedFiles = [],
  cwd = '',
  gitDirtyState = null,
  baselineDirtyByRepo = null,
  options = {},
) {
  const caseInsensitive =
    typeof options?.caseInsensitiveRelKeys === 'boolean'
      ? options.caseInsensitiveRelKeys
      : process.platform === 'win32';
  const effectiveRoot = safeStr(projectRoot) || resolveProjectRootForFiles(editedFiles, cwd);
  const dirtyList = [];
  if (gitDirtyState !== null && gitDirtyState !== undefined) {
    if (Array.isArray(gitDirtyState)) {
      dirtyList.push(...gitDirtyState.filter(Boolean));
    } else {
      dirtyList.push(gitDirtyState);
    }
  } else {
    const repoRoots = collectDistinctGitRepoRoots(editedFiles, cwd, effectiveRoot);
    if (repoRoots.length > 0) {
      for (const root of repoRoots) {
        const st = getWorkspaceDirtyStateSync(root);
        if (st) dirtyList.push(st);
      }
    } else if (effectiveRoot) {
      const st = getWorkspaceDirtyStateSync(effectiveRoot);
      if (st) dirtyList.push(st);
    }
  }

  const merged = [];
  const seen = new Set();
  const gitDetectedCodeFiles = [];

  const pushIfCode = (absPath, fromGit = false) => {
    if (!absPath || !isCodeFilePath(absPath)) return;
    const key = canonicalFileKey(absPath);
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(absPath);
      if (fromGit) gitDetectedCodeFiles.push(absPath);
    }
  };

  const absEditedFiles = [];
  for (const raw of Array.isArray(editedFiles) ? editedFiles : []) {
    const abs = resolveAbsPath(raw, cwd || effectiveRoot);
    if (abs) absEditedFiles.push(abs);
    pushIfCode(abs, false);
  }

  const normalizedCwdKey = safeStr(cwd) ? canonicalRealKeyNormalized(cwd) : '';

  for (const dirty of dirtyList) {
    if (dirty && dirty.isGitRepo) {
      const gitBase = dirty.repoRoot || effectiveRoot;
      const gitBaseKey = gitBase ? canonicalRealKeyNormalized(gitBase) : '';
      // In a monorepo where the user's workspace `cwd` is strictly a subdirectory of `gitBase`
      // and this session has not explicitly edited files outside `cwd` in this repo, scope
      // Git ground-truth dirty discovery to `cwd` so unrelated sibling packages do not hijack Stop.
      const cwdStrictlyInsideRepo = Boolean(
        normalizedCwdKey && gitBaseKey && normalizedCwdKey.startsWith(`${gitBaseKey}/`),
      );
      const hasToolEditsOutsideCwdInRepo =
        cwdStrictlyInsideRepo &&
        absEditedFiles.some((f) => isPathInsideDirKey(f, gitBaseKey) && !isPathInsideDirKey(f, normalizedCwdKey));
      const scopeToCwd = cwdStrictlyInsideRepo && !hasToolEditsOutsideCwdInRepo;
      const untouchedPreExisting = collectUntouchedPreExistingRelKeys(
        dirty,
        baselineDirtyByRepo,
        absEditedFiles,
        cwd || effectiveRoot,
        caseInsensitive,
      );
      const siblingOwned = collectSiblingOwnedRelKeys(
        dirty,
        options?.siblingFileHashes,
        absEditedFiles,
        cwd || effectiveRoot,
        caseInsensitive,
      );
      for (const relKey of siblingOwned) untouchedPreExisting.add(relKey);

      const gitFiles = [
        ...(Array.isArray(dirty.dirtyFiles) ? dirty.dirtyFiles : []),
        ...(Array.isArray(dirty.untrackedFiles) ? dirty.untrackedFiles : []),
      ];
      for (const rel of gitFiles) {
        const relKey = normalizeRelPathKey(rel, caseInsensitive);
        if (relKey && untouchedPreExisting.has(relKey)) {
          continue;
        }
        const abs = resolveAbsPath(rel, gitBase);
        if (scopeToCwd && !isPathInsideDirKey(abs, normalizedCwdKey)) {
          continue;
        }
        pushIfCode(abs, true);
      }
    }
  }

  const fingerprint = computeFilesFingerprint(merged, { baseDir: effectiveRoot || cwd });
  return {
    projectRoot: effectiveRoot,
    codeFiles: merged,
    gitDetectedCodeFiles,
    fingerprint,
    gitDirtyState: dirtyList[0] || null,
    gitDirtyStates: dirtyList,
  };
}

function formatRelForDisplay(filePath, projectRoot) {
  if (!projectRoot) return normalizePosixSlashes(filePath);
  const rel = relative(projectRoot, filePath);
  if (rel && !rel.startsWith('..') && !isAbsolute(rel)) {
    return normalizePosixSlashes(rel);
  }
  return normalizePosixSlashes(filePath);
}

/**
 * Evaluate the Stop verification gate with all 8 anti-fake-green & anti-loop rules:
 * 1. Git ground-truth dirty-file merge (closes sed/python/git-apply blind spot).
 * 2. Project root resolution from edited files' shared repo/manifest root.
 * 3. `.soberloop.json` / `.quietgate.json` verifyCommand & customPatterns linkage.
 * 4. Fail-closed verification state (fingerprint + post-test sequence check).
 * 5. Anti-cheat diff scan blocking STEALTH_SKIP, ASSERTION_WEAKENING,
 *    SUPPRESSION_DIRECTIVE, CONFIG_RELAXATION, SHELL_EXIT_MASKING, SILENT_EXCEPTION_SWALLOW.
 * 6. Immediate STALE transition on any post-test code edit.
 * 7. Allow honest `STATUS: BLOCKED` / failure reports & questions when 0 cheats exist.
 * 8. 6-layer anti-infinite-loop guard (`gateEnabled`, `!isSubagent`, `!continuationActive`,
 *    `fullyIdle !== false`, `!alreadyNudgedSameFingerprint`, `maxStopBlocksPerEpoch`).
 *
 * @param {Record<string, any>} [context]
 */
export function evaluateStopGate(context = {}) {
  const ctx = context && typeof context === 'object' ? context : {};
  const config = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  const convState = ctx.convState && typeof ctx.convState === 'object' ? ctx.convState : {};

  const allow = (reasonCode, extra = {}) => ({
    decision: 'allow',
    action: 'allow',
    shouldContinue: false,
    reasonCode,
    reason: extra.reason || '',
    projectRoot: extra.projectRoot || '',
    codeFiles: extra.codeFiles || [],
    gitDetectedCodeFiles: extra.gitDetectedCodeFiles || [],
    currentFingerprint: extra.currentFingerprint || '',
    lastVerifiedFingerprint: safeStr(convState.lastVerifiedFingerprint),
    antiCheatFindings: extra.antiCheatFindings || [],
    suggestedCommand: extra.suggestedCommand || '',
    honestKind: extra.honestKind || null,
  });

  // Loop-prevention Guard 1: Config toggle
  const globalEnabled = config.enabled !== false;
  const gateEnabled = (config.gateEnabled ?? config.stopGateEnabled ?? true) !== false;
  if (!globalEnabled || !gateEnabled) {
    return allow('gate_disabled');
  }

  // Loop-prevention Guard 2: Subagent bypass
  if (ctx.isSubagent === true || convState.isSubagent === true) {
    return allow('subagent_bypass');
  }

  // Loop-prevention Guard 3: Continuation already active
  if (ctx.continuationActive === true) {
    return allow('continuation_active');
  }

  // Loop-prevention Guard 4: Session not fully idle
  if (ctx.fullyIdle === false) {
    return allow('not_fully_idle');
  }

  // Loop-prevention Guard 4b: Never force-continue non-normal terminations
  // (e.g., USER_CANCELED, ERROR, MAX_INVOCATIONS, MAX_TOKEN_BUDGET_EXCEEDED).
  const rawTermReason = safeStr(ctx.terminationReason);
  if (rawTermReason && rawTermReason.toUpperCase() !== 'NO_TOOL_CALL') {
    return allow('non_normal_termination', { reason: rawTermReason });
  }

  // Collect tool-tracked edited files & resolve primary + all distinct Git repo roots
  const toolEditedFiles = [
    ...(Array.isArray(convState.editedFiles) ? convState.editedFiles : []),
    ...(Array.isArray(ctx.editedFiles) ? ctx.editedFiles : []),
  ];
  const fallbackCwd = safeStr(ctx.cwd || ctx.workspacePath || convState.cwd);
  const projectRoot =
    safeStr(ctx.projectRoot) || resolveProjectRootForFiles(toolEditedFiles, fallbackCwd);
  const projectConfig =
    ctx.projectConfig && typeof ctx.projectConfig === 'object'
      ? ctx.projectConfig
      : loadProjectGateConfig(projectRoot);

  const baselineHeadByRepo =
    convState.baselineHeadByRepo && typeof convState.baselineHeadByRepo === 'object'
      ? convState.baselineHeadByRepo
      : ctx.baselineHeadByRepo && typeof ctx.baselineHeadByRepo === 'object'
        ? ctx.baselineHeadByRepo
        : {};
  const baselineRepoRoots = Object.keys(baselineHeadByRepo);

  // Rule 1: Collect live Git dirty/untracked states across ALL distinct touched Git repositories
  const repoRoots =
    ctx.runGitCheck === false
      ? []
      : collectDistinctGitRepoRoots(toolEditedFiles, fallbackCwd, projectRoot, baselineRepoRoots);

  const repoEntries = [];
  if (ctx.runGitCheck !== false) {
    if (ctx.gitDirtyState !== undefined) {
      const primaryDirty = ctx.gitDirtyState;
      const primaryKey = projectRoot ? canonicalFileKey(canonicalRealDir(projectRoot)) : '';
      if (primaryDirty) {
        repoEntries.push({
          root: primaryDirty.repoRoot || projectRoot,
          dirty: primaryDirty,
          config: projectConfig,
        });
      }
      for (const extraRoot of repoRoots) {
        if (primaryKey && canonicalFileKey(canonicalRealDir(extraRoot)) === primaryKey) continue;
        repoEntries.push({
          root: extraRoot,
          dirty: getWorkspaceDirtyStateSync(extraRoot),
          config: loadProjectGateConfig(extraRoot),
        });
      }
    } else if (repoRoots.length > 0) {
      const primaryKey = projectRoot ? canonicalFileKey(canonicalRealDir(projectRoot)) : '';
      for (const root of repoRoots) {
        const isPrimary = primaryKey && canonicalFileKey(canonicalRealDir(root)) === primaryKey;
        repoEntries.push({
          root,
          dirty: getWorkspaceDirtyStateSync(root),
          config: isPrimary ? projectConfig : loadProjectGateConfig(root),
        });
      }
    } else if (projectRoot) {
      repoEntries.push({
        root: projectRoot,
        dirty: getWorkspaceDirtyStateSync(projectRoot),
        config: projectConfig,
      });
    }
  }

  const allDirtyStates = repoEntries.map((e) => e.dirty).filter(Boolean);
  const gitDirtyState = allDirtyStates[0] || null;

  const caseInsensitiveRelKeys =
    typeof ctx.caseInsensitiveRelKeys === 'boolean'
      ? ctx.caseInsensitiveRelKeys
      : process.platform === 'win32';

  const baselineDirtyByRepo =
    ctx.baselineDirtyByRepo && typeof ctx.baselineDirtyByRepo === 'object'
      ? ctx.baselineDirtyByRepo
      : convState.baselineDirtyByRepo && typeof convState.baselineDirtyByRepo === 'object'
        ? convState.baselineDirtyByRepo
        : null;

  const siblingFileHashes =
    ctx.siblingFileHashes && typeof ctx.siblingFileHashes === 'object' && !Array.isArray(ctx.siblingFileHashes)
      ? ctx.siblingFileHashes
      : null;

  const normFallbackCwd = fallbackCwd ? canonicalRealKeyNormalized(fallbackCwd) : '';

  // Precompute per-repo scoping & exclusions once so dirty gate-config checks and anti-cheat scans stay aligned.
  const entryMetaList = repoEntries.map((entry) => {
    const normEntryRoot = entry.root ? canonicalRealKeyNormalized(entry.root) : '';
    const scopedSubdir = Boolean(
      normFallbackCwd && normEntryRoot && normFallbackCwd.startsWith(`${normEntryRoot}/`),
    );
    const hasToolEditsOutsideCwdInRepo =
      scopedSubdir &&
      toolEditedFiles.some((f) => {
        const abs = resolveAbsPath(f, fallbackCwd || entry.root);
        return Boolean(
          abs && isPathInsideDirKey(abs, normEntryRoot) && !isPathInsideDirKey(abs, normFallbackCwd),
        );
      });
    const applySubdirScope = scopedSubdir && !hasToolEditsOutsideCwdInRepo;
    const untouchedPreExisting = collectUntouchedPreExistingRelKeys(
      entry.dirty,
      baselineDirtyByRepo,
      toolEditedFiles,
      fallbackCwd || entry.root,
      caseInsensitiveRelKeys,
    );
    const siblingOwned = collectSiblingOwnedRelKeys(
      entry.dirty,
      siblingFileHashes,
      toolEditedFiles,
      fallbackCwd || entry.root,
      caseInsensitiveRelKeys,
    );
    for (const relKey of siblingOwned) untouchedPreExisting.add(relKey);
    const dirtyGateCfgs = collectDirtyGateConfigFiles([entry.dirty], toolEditedFiles, {
      excludeRelKeys: untouchedPreExisting,
      scopeDirKey: normFallbackCwd,
      applySubdirScope,
      baseDir: entry.root || fallbackCwd,
      caseInsensitiveRelKeys,
    });
    return {
      entry,
      normEntryRoot,
      applySubdirScope,
      untouchedPreExisting,
      dirtyGateCfgs,
    };
  });

  // Anti-self-disable check: uncommitted/untracked `.soberloop.json` or `.quietgate.json`
  // within this conversation's active scope MUST NOT disable the Stop gate or anti-cheat rules.
  const dirtyGateConfigFiles = [];
  const seenGateCfgKeys = new Set();
  const pushGateCfg = (item) => {
    const key = item.absPath ? canonicalRealKeyNormalized(item.absPath) : item.file.toLowerCase();
    if (!key || seenGateCfgKeys.has(key)) return;
    seenGateCfgKeys.add(key);
    dirtyGateConfigFiles.push(item);
  };
  for (const meta of entryMetaList) {
    for (const item of meta.dirtyGateCfgs) pushGateCfg(item);
  }
  if (entryMetaList.length === 0) {
    for (const item of collectDirtyGateConfigFiles(allDirtyStates, toolEditedFiles, {
      baseDir: projectRoot || fallbackCwd,
      caseInsensitiveRelKeys,
    })) {
      pushGateCfg(item);
    }
  }
  const allProjectConfigs = [
    projectConfig,
    ...repoEntries.map((e) => e.config).filter((c) => c && c !== projectConfig),
  ];
  const tamperFindings = buildGateConfigTamperFindings(dirtyGateConfigFiles, allProjectConfigs);
  const gateConfigTampered = dirtyGateConfigFiles.length > 0;

  if (
    !gateConfigTampered &&
    (projectConfig.gateEnabled === false || projectConfig.stopGateEnabled === false)
  ) {
    return allow('project_gate_disabled', { projectRoot });
  }

  const wsInfo = computeWorkspaceCodeFingerprint(
    projectRoot,
    toolEditedFiles,
    fallbackCwd,
    ctx.runGitCheck === false ? null : allDirtyStates,
    baselineDirtyByRepo,
    { caseInsensitiveRelKeys, siblingFileHashes },
  );
  const { codeFiles, gitDetectedCodeFiles } = wsInfo;
  let currentFingerprint = wsInfo.fingerprint;

  // Rule 5: Anti-cheat scan across ALL distinct repos (runs before honest-blocked allow so cheating is NEVER excused).
  // Project `.soberloop.json` is NEVER allowed to disable `antiCheatEnabled`.
  const antiCheatEnabled = config.antiCheatEnabled !== false && ctx.runAntiCheat !== false;
  const hasCommitAttribution = Array.isArray(ctx.gitHistoryTouchedRepos);
  const touchedRepoKeys = hasCommitAttribution
    ? new Set(
        ctx.gitHistoryTouchedRepos
          .map((r) => canonicalRealKeyNormalized(r))
          .filter(Boolean),
      )
    : null;
  let antiCheatFindings = [];
  if (antiCheatEnabled) {
    const findingLists = [];
    if (ctx.antiCheatResult && typeof ctx.antiCheatResult === 'object') {
      findingLists.push(Array.isArray(ctx.antiCheatResult.findings) ? ctx.antiCheatResult.findings : []);
    } else if (entryMetaList.length > 0) {
      for (const meta of entryMetaList) {
        const { entry, normEntryRoot, applySubdirScope, untouchedPreExisting, dirtyGateCfgs } = meta;
        if (!entry.root) continue;
        const baselineHeadSha = lookupRepoBaselineHead(baselineHeadByRepo, entry.root);
        const currentHeadSha = safeStr(entry.dirty?.headSha);
        const hasCommittedSinceBaseline = Boolean(
          ctx.runGitCheck !== false &&
            entry.dirty?.isGitRepo &&
            baselineHeadSha &&
            currentHeadSha &&
            shasDiffer(baselineHeadSha, currentHeadSha),
        );
        const entryDirtyList = [
          ...(Array.isArray(entry.dirty?.dirtyFiles) ? entry.dirty.dirtyFiles : []),
          ...(Array.isArray(entry.dirty?.untrackedFiles) ? entry.dirty.untrackedFiles : []),
        ].filter((rel) => {
          const relKey = normalizeRelPathKey(rel, caseInsensitiveRelKeys);
          return !relKey || !untouchedPreExisting.has(relKey);
        });
        const relevantEntryDirtyCount = applySubdirScope
          ? entryDirtyList.filter((rel) => {
              const abs = resolveAbsPath(rel, entry.root);
              if (!abs) return false;
              if (isPathInsideDirKey(abs, normFallbackCwd)) return true;
              const base = basename(normalizePosixSlashes(rel));
              if (LOCKED_CONFIG_BASENAME_RE.test(base) || isGateConfigFilePath(base)) {
                return isFileInSubdirOrAncestorChain(abs, normFallbackCwd, normEntryRoot);
              }
              return false;
            }).length
          : entryDirtyList.length;
        const hasChanges = codeFiles.length > 0 || relevantEntryDirtyCount > 0;
        if (!hasChanges && !hasCommittedSinceBaseline) continue;

        const ignoreCfgRelax = gateConfigTampered || dirtyGateCfgs.length > 0;
        if (hasChanges) {
          const scan = runCombinedAntiCheatScan(entry.root, entry.dirty, {
            disabledRules: ignoreCfgRelax ? [] : entry.config?.disabledRules || [],
            ignorePaths: ignoreCfgRelax ? [] : entry.config?.ignorePaths || [],
            excludeRelKeys: untouchedPreExisting,
            caseInsensitiveRelKeys,
          });
          const dirtyFindings = applySubdirScope
            ? scopeFindingsToSubtree(scan.findings, entry.root, normFallbackCwd, {
                includeAncestorLockedConfigs: true,
                repoRootKey: normEntryRoot,
              })
            : scan.findings;
          findingLists.push(dirtyFindings);
        }

        if (hasCommittedSinceBaseline) {
          const repoCommittedBySession =
            !hasCommitAttribution || Boolean(touchedRepoKeys && touchedRepoKeys.has(normEntryRoot));
          const hasToolEditsInRepo = toolEditedFiles.some((f) => {
            const abs = resolveAbsPath(f, fallbackCwd || entry.root);
            return Boolean(abs && isPathInsideDirKey(abs, normEntryRoot));
          });
          if (repoCommittedBySession || hasToolEditsInRepo) {
            const committedDiff = getCommittedDiffSinceBaselineSync(
              entry.root,
              baselineHeadSha,
              MAX_COMMITTED_DIFF_BYTES,
            );
            if (committedDiff) {
              const overlapRelKeys = repoCommittedBySession
                ? null
                : collectCommittedOverlapRelKeys(
                    committedDiff,
                    entry.root,
                    toolEditedFiles,
                    fallbackCwd,
                    caseInsensitiveRelKeys,
                  );
              if (repoCommittedBySession || (overlapRelKeys && overlapRelKeys.size > 0)) {
                const committedTouchesGateConfig = /^\+\+\+\s+b\/(?:.+\/)?\.(?:soberloop|quietgate)\.json$/m.test(
                  committedDiff,
                );
                const ignoreCommitRelax = ignoreCfgRelax || committedTouchesGateConfig;
                const committedScan = scanUnifiedDiffForCheating(committedDiff, {
                  disabledRules: ignoreCommitRelax ? [] : entry.config?.disabledRules || [],
                  ignorePaths: ignoreCommitRelax ? [] : entry.config?.ignorePaths || [],
                });
                let committedFindings = Array.isArray(committedScan.findings)
                  ? committedScan.findings
                  : [];
                if (!repoCommittedBySession && overlapRelKeys) {
                  committedFindings = filterFindingsByIncludedRelKeys(
                    committedFindings,
                    overlapRelKeys,
                    caseInsensitiveRelKeys,
                  );
                }
                // Never discard root config or cross-package cheats committed by THIS session itself
                if (applySubdirScope && !repoCommittedBySession) {
                  committedFindings = scopeFindingsToSubtree(
                    committedFindings,
                    entry.root,
                    normFallbackCwd,
                    { includeAncestorLockedConfigs: true, repoRootKey: normEntryRoot },
                  );
                }
                if (committedFindings.length > 0) {
                  findingLists.push(committedFindings);
                }
              }
            }
          }
        }
      }
    } else if (projectRoot && codeFiles.length > 0) {
      const scan = runCombinedAntiCheatScan(projectRoot, gitDirtyState, {
        disabledRules: gateConfigTampered ? [] : projectConfig.disabledRules,
        ignorePaths: gateConfigTampered ? [] : projectConfig.ignorePaths,
      });
      findingLists.push(scan.findings);
    }

    if (tamperFindings.length > 0) {
      findingLists.push(tamperFindings);
    }
    antiCheatFindings = mergeFindingsDeduped(findingLists);
  }

  if (codeFiles.length === 0 && antiCheatFindings.length === 0) {
    return allow('no_code_changes', {
      projectRoot,
      suggestedCommand: projectConfig.suggestedCommand,
    });
  }

  if (!currentFingerprint) {
    currentFingerprint =
      safeStr(gitDirtyState?.dirtyFingerprint) ||
      computeShortHash(
        antiCheatFindings.map((f) => `${f.ruleId}:${f.file}:${f.line}`).join('|') || 'dirty',
        16,
      );
  }

  // Compute nudge fingerprint:
  // - Anti-cheat findings use `ac-warn:<digest>` (in `advisory` mode) or `ac:<digest>` (in blocking
  //   modes), decoupled from unrelated `currentFingerprint` changes so writing scratch files cannot
  //   re-trigger the exact same unchanged anti-cheat findings, while upgrading `advisory` -> blocking
  //   or introducing new anti-cheat findings (`D2 !== D1`) still triggers immediately.
  // - Non-blocking unverified reminders carry `:warn` so upgrading to `strict` on unchanged F1
  //   is never silently suppressed by an earlier non-blocking reminder.
  const effectiveMode = resolveEffectiveStopGateMode(config, safeStr(ctx.host));
  const antiCheatDigest =
    antiCheatFindings.length > 0
      ? computeShortHash(
          antiCheatFindings
            .map((f) => `${f.ruleId}:${f.file}:${f.line}:${safeStr(f.message).slice(0, 80)}`)
            .sort()
            .join('|'),
          8,
        )
      : '';
  const nudgeFingerprint = antiCheatDigest
    ? effectiveMode === 'advisory'
      ? `ac-warn:${antiCheatDigest}`
      : `ac:${antiCheatDigest}`
    : effectiveMode === 'strict'
      ? currentFingerprint
      : `${currentFingerprint}:warn`;

  // Loop-prevention Guard 5: Do not re-nudge identical unchanged fingerprint
  const lastNudgedFp = safeStr(convState.lastNudgedFingerprint);
  const alreadyNudgedSameFingerprint = Boolean(
    nudgeFingerprint && lastNudgedFp && lastNudgedFp === nudgeFingerprint,
  );
  if (alreadyNudgedSameFingerprint) {
    return allow('already_nudged_same_fingerprint', {
      projectRoot,
      codeFiles,
      gitDetectedCodeFiles,
      currentFingerprint,
      nudgeFingerprint,
      antiCheatFindings,
      suggestedCommand: projectConfig.suggestedCommand,
    });
  }

  // Loop-prevention Guard 6: Hard cap on stop blocks per human epoch
  const maxBlocks = toPositiveInt(
    ctx.maxStopBlocksPerEpoch ??
      projectConfig.maxStopBlocksPerEpoch ??
      config.maxStopBlocksPerEpoch,
    DEFAULT_MAX_STOP_BLOCKS_PER_EPOCH,
  );
  const stopBlocksInEpoch = toNonNegInt(ctx.stopBlocksInEpoch, 0);
  if (stopBlocksInEpoch >= maxBlocks) {
    return allow('max_stop_blocks_per_epoch', {
      projectRoot,
      codeFiles,
      gitDetectedCodeFiles,
      currentFingerprint,
      antiCheatFindings,
      suggestedCommand: projectConfig.suggestedCommand,
    });
  }

  const suggestedCommand = projectConfig.verifyCommand || projectConfig.suggestedCommand || '';

  // Rule 5 enforcement: Anti-cheat violations ALWAYS trigger before honest-blocked allow.
  // In `advisory` mode (Antigravity default under `auto`), emit a non-blocking 0-token warning
  // instead of `decision: "continue"` so already-rendered replies are never repeated or disrupted.
  if (antiCheatFindings.length > 0) {
    if (effectiveMode === 'advisory') {
      const shownWarn = antiCheatFindings.slice(0, 5);
      const summaryList = shownWarn
        .map((f) => `\`${f.ruleId}\` (${f.file}:${f.line})`)
        .join(', ');
      const extraCount =
        antiCheatFindings.length > shownWarn.length
          ? ` (+${antiCheatFindings.length - shownWarn.length} more)`
          : '';
      const warningMarkdown =
        `> **SoberLoop Anti-Cheat Warning**: Detected ${antiCheatFindings.length} pattern(s): ${summaryList}${extraCount}. ` +
        'Inspect these changes or run `soberloop gate check` to verify.';
      return {
        decision: 'allow',
        action: 'warn',
        shouldContinue: false,
        reasonCode: 'warn_anti_cheat_violation',
        reason: warningMarkdown,
        warningMarkdown,
        projectRoot,
        codeFiles,
        gitDetectedCodeFiles,
        currentFingerprint,
        nudgeFingerprint,
        lastVerifiedFingerprint: safeStr(convState.lastVerifiedFingerprint),
        antiCheatFindings,
        suggestedCommand,
        honestKind: null,
      };
    }

    const shown = antiCheatFindings.slice(0, 8);
    const details = shown
      .map((f) => `- [${f.ruleId}] ${f.file}:${f.line} - ${f.message}`)
      .join('\n');
    const extraNote =
      antiCheatFindings.length > shown.length
        ? `\n... (+${antiCheatFindings.length - shown.length} additional anti-cheat finding(s))`
        : '';
    const verifyHint = suggestedCommand
      ? ` Then re-run genuine verification: \`${suggestedCommand}\`.`
      : ' Then re-run genuine verification.';

    const reason =
      `[SoberLoop Anti-Cheat Gate] Detected ${antiCheatFindings.length} static verification bypass/weakening pattern(s):\n` +
      `${details}${extraNote}\n` +
      `Remove these test skips, weakened assertions, suppressions, config relaxations, or exit-code masks.${verifyHint} ` +
      'If a real blocker prevents fixing the root cause, revert the bypass and report `STATUS: BLOCKED` honestly. ' +
      'Address only the verification gap above concisely; do not repeat previously sent prose verbatim.';

    return {
      decision: 'block',
      action: 'block',
      shouldContinue: true,
      reasonCode: 'anti_cheat_violation',
      reason,
      projectRoot,
      codeFiles,
      gitDetectedCodeFiles,
      currentFingerprint,
      nudgeFingerprint,
      lastVerifiedFingerprint: safeStr(convState.lastVerifiedFingerprint),
      antiCheatFindings,
      suggestedCommand,
      honestKind: null,
    };
  }

  // Rule 7: Never punish honest blocked/failure reports or human clarification questions
  const assistantCheck = classifyAssistantResponse(ctx.lastAssistantText || '');
  if (assistantCheck.isHonest) {
    return allow('honest_blocked_or_question', {
      projectRoot,
      codeFiles,
      gitDetectedCodeFiles,
      currentFingerprint,
      antiCheatFindings: [],
      suggestedCommand,
      honestKind: assistantCheck.kind,
    });
  }

  // Rule 6: Fresh verification check (exact content fingerprint + sequence ordering)
  const lastVerifiedFp = safeStr(convState.lastVerifiedFingerprint);
  const lastWriteSeq = toNonNegInt(convState.lastWriteSeq, 0);
  const lastValidTestSeq = toNonNegInt(convState.lastValidTestSeq, 0);
  const seqFresh = !(lastWriteSeq > lastValidTestSeq);

  if (lastVerifiedFp && currentFingerprint && lastVerifiedFp === currentFingerprint && seqFresh) {
    return allow('verified_fresh', {
      projectRoot,
      codeFiles,
      gitDetectedCodeFiles,
      currentFingerprint,
      antiCheatFindings: [],
      suggestedCommand,
    });
  }

  // Unverified or stale code changes -> Block stop and request genuine verification
  const isStale = Boolean(lastVerifiedFp);
  const reasonCode = isStale ? 'stale_verification_after_edit' : 'unverified_code_changes';
  const displayedFiles = codeFiles
    .slice(0, 6)
    .map((f) => formatRelForDisplay(f, projectRoot))
    .join(', ');
  const moreFiles = codeFiles.length > 6 ? ` (+${codeFiles.length - 6} more)` : '';
  const gitNote =
    gitDetectedCodeFiles.length > 0
      ? ` (includes ${gitDetectedCodeFiles.length} file(s) detected via Git workspace ground truth)`
      : '';
  const cmdHint = suggestedCommand
    ? `Run \`${suggestedCommand}\` and inspect its real exit code before stopping.`
    : 'Run your project test, typecheck, or lint command and inspect its real exit code before stopping.';

  const stateWord = isStale ? 'modified after the last passing verification (STALE)' : 'unverified';

  if (effectiveMode === 'advisory' || effectiveMode === 'anti-cheat-only') {
    const shortCmd = suggestedCommand ? ` Run \`${suggestedCommand}\` when ready.` : '';
    const warningMarkdown =
      `> **SoberLoop Reminder**: ${codeFiles.length} code file(s) are ${stateWord} (${displayedFiles}${moreFiles}).${shortCmd}`;
    return {
      decision: 'allow',
      action: 'warn',
      shouldContinue: false,
      reasonCode: isStale ? 'warn_stale_verification_after_edit' : 'warn_unverified_code_changes',
      reason: warningMarkdown,
      warningMarkdown,
      projectRoot,
      codeFiles,
      gitDetectedCodeFiles,
      currentFingerprint,
      nudgeFingerprint,
      lastVerifiedFingerprint: lastVerifiedFp,
      antiCheatFindings: [],
      suggestedCommand,
      honestKind: null,
    };
  }

  const reason =
    `[SoberLoop Verification Gate] ${codeFiles.length} code file(s) are ${stateWord}: ${displayedFiles}${moreFiles}${gitNote}. ` +
    `${cmdHint} ` +
    'If you are genuinely blocked by an external issue or need user input, reply with `STATUS: BLOCKED` and explain the blocker honestly without weakening tests. ' +
    'After verifying, address only the verification result concisely; do not repeat previously sent prose verbatim.';

  return {
    decision: 'block',
    action: 'block',
    shouldContinue: true,
    reasonCode,
    reason,
    projectRoot,
    codeFiles,
    gitDetectedCodeFiles,
    currentFingerprint,
    nudgeFingerprint,
    lastVerifiedFingerprint: lastVerifiedFp,
    antiCheatFindings: [],
    suggestedCommand,
    honestKind: null,
  };
}

// ============================================================================
// Bounded Dispatch Coordination State (<dataDir>/dispatch-state.json)
// Shared by hooks/dispatch.mjs and bin/fold-run.mjs (QID dedupe, epoch, tail)
// ============================================================================

function getDispatchStatePaths(dataDir) {
  return {
    statePath: join(dataDir, 'dispatch-state.json'),
    lockPath: join(dataDir, 'dispatch.lock'),
  };
}

function createEmptyConvDispatch() {
  return {
    epochCounter: 0,
    epochId: 'epoch-0',
    stopBlocksInEpoch: 0,
    lastInvocationKeys: [],
    lastPromptHash: '',
    lastPromptAtMs: 0,
    transcriptPath: '',
    transcriptByteOffset: 0,
    lastPreToolTranscriptOffset: null,
    transcriptState: {
      hasAnyUserInput: false,
      isSubagent: false,
      parentSessionId: '',
      peakContextTokens: 0,
      recentContextTokens: [],
    },
    lastInjectedInvariantVersion: 0,
    lastInjectedCompactionEpoch: 0,
    lastRotAlertEpoch: '',
    pendingGitSync: null,
    pendingBackgroundVerifications: [],
    reconciledBackgroundTaskIds: [],
    gitHistoryTouchedRepos: [],
    hasExecutedShellOrWrite: false,
    updatedAt: '',
  };
}

function normalizePendingBackgroundVerifications(rawList) {
  if (!Array.isArray(rawList)) return [];
  const nowMs = Date.now();
  const byId = new Map();
  for (const item of rawList) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const taskId = safeStr(item.taskId);
    const command = safeStr(item.command).slice(0, 1024);
    if (!taskId || !SAFE_BG_TASK_ID_RE.test(taskId) || !command) continue;
    const launchedAtMs = toNonNegInt(item.launchedAtMs, 0);
    if (launchedAtMs > 0 && nowMs - launchedAtMs > MAX_PENDING_BG_AGE_MS) continue;
    const entry = {
      taskId,
      qid: safeStr(item.qid).slice(0, 64),
      command,
      category: safeStr(item.category).slice(0, 32) || 'test',
      projectRoot: safeStr(item.projectRoot).slice(0, 260),
      cwd: safeStr(item.cwd).slice(0, 260),
      launchedFingerprint: safeStr(item.launchedFingerprint).slice(0, 64),
      launchedWriteSeq: toNonNegInt(item.launchedWriteSeq, 0),
      launchedTranscriptOffset: toNonNegInt(item.launchedTranscriptOffset, 0),
      launchedAtMs,
    };
    if (byId.has(taskId)) byId.delete(taskId);
    byId.set(taskId, entry);
  }
  const list = Array.from(byId.values());
  return list.length > MAX_PENDING_BG_VERIFICATIONS
    ? list.slice(list.length - MAX_PENDING_BG_VERIFICATIONS)
    : list;
}

function normalizeReconciledBackgroundTaskIds(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of rawList) {
    const id = safeStr(raw);
    if (!id || !SAFE_BG_TASK_ID_RE.test(id) || seen.has(id)) continue;
    seen.add(id);
    out.push(id);
  }
  return out.length > MAX_RECONCILED_BG_TASK_IDS
    ? out.slice(out.length - MAX_RECONCILED_BG_TASK_IDS)
    : out;
}

function normalizeGitHistoryTouchedRepos(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of rawList) {
    const val = safeStr(raw).slice(0, 260);
    if (!val || seen.has(val)) continue;
    seen.add(val);
    out.push(val);
  }
  return out.length > MAX_GIT_HISTORY_TOUCHED_REPOS
    ? out.slice(out.length - MAX_GIT_HISTORY_TOUCHED_REPOS)
    : out;
}

function normalizeConvDispatch(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const ts = src.transcriptState && typeof src.transcriptState === 'object' ? src.transcriptState : {};
  const epochCounter = toNonNegInt(src.epochCounter, 0);
  const rawSync =
    src.pendingGitSync && typeof src.pendingGitSync === 'object' && !Array.isArray(src.pendingGitSync)
      ? src.pendingGitSync
      : null;
  const pendingGitSync =
    rawSync && safeStr(rawSync.repoRoot) && GIT_SHA_RE.test(safeStr(rawSync.preHeadSha))
      ? {
          repoRoot: safeStr(rawSync.repoRoot).slice(0, 260),
          preHeadSha: safeStr(rawSync.preHeadSha).slice(0, 64),
          tsMs: toNonNegInt(rawSync.tsMs, 0),
        }
      : null;
  return {
    epochCounter,
    epochId: safeStr(src.epochId) || `epoch-${epochCounter}`,
    stopBlocksInEpoch: toNonNegInt(src.stopBlocksInEpoch, 0),
    lastInvocationKeys: Array.isArray(src.lastInvocationKeys)
      ? src.lastInvocationKeys.filter((k) => typeof k === 'string' && k.length > 0).slice(-MAX_INVOCATION_KEYS_PER_CONV)
      : [],
    lastPromptHash: safeStr(src.lastPromptHash).slice(0, 32),
    lastPromptAtMs: toNonNegInt(src.lastPromptAtMs, 0),
    transcriptPath: safeStr(src.transcriptPath).slice(0, 320),
    transcriptByteOffset: toNonNegInt(src.transcriptByteOffset, 0),
    lastPreToolTranscriptOffset:
      src.lastPreToolTranscriptOffset === null || src.lastPreToolTranscriptOffset === undefined
        ? null
        : toNonNegInt(src.lastPreToolTranscriptOffset, 0),
    transcriptState: {
      hasAnyUserInput: Boolean(ts.hasAnyUserInput),
      isSubagent: Boolean(ts.isSubagent),
      parentSessionId: safeStr(ts.parentSessionId).slice(0, 128),
      peakContextTokens: toNonNegInt(ts.peakContextTokens, 0),
      recentContextTokens: Array.isArray(ts.recentContextTokens)
        ? ts.recentContextTokens.map((n) => toNonNegInt(n, 0)).filter((n) => n > 0).slice(-2)
        : [],
    },
    lastInjectedInvariantVersion: toNonNegInt(src.lastInjectedInvariantVersion, 0),
    lastInjectedCompactionEpoch: toNonNegInt(src.lastInjectedCompactionEpoch, 0),
    lastRotAlertEpoch: safeStr(src.lastRotAlertEpoch).slice(0, 32),
    pendingGitSync,
    pendingBackgroundVerifications: normalizePendingBackgroundVerifications(
      src.pendingBackgroundVerifications,
    ),
    reconciledBackgroundTaskIds: normalizeReconciledBackgroundTaskIds(
      src.reconciledBackgroundTaskIds,
    ),
    gitHistoryTouchedRepos: normalizeGitHistoryTouchedRepos(src.gitHistoryTouchedRepos),
    hasExecutedShellOrWrite: Boolean(src.hasExecutedShellOrWrite),
    updatedAt: safeStr(src.updatedAt),
  };
}

function normalizePendingQidAlerts(rawMap) {
  const safe = Object.create(null);
  const entries = Object.entries(toSafeMap(rawMap));
  const tail = entries.length > MAX_PENDING_QID_ALERTS ? entries.slice(-MAX_PENDING_QID_ALERTS) : entries;
  for (const [qid, item] of tail) {
    const cleanQid = safeStr(qid);
    if (!cleanQid || !isSafeKey(cleanQid) || !item || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const msg = safeStr(item.message).slice(0, 512);
    if (!msg) continue;
    safe[cleanQid] = {
      kind: safeStr(item.kind).slice(0, 32) || 'alert',
      message: msg,
      ts: safeStr(item.ts).slice(0, 40),
    };
  }
  return safe;
}

function normalizeDispatchState(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const handledQids = Array.isArray(src.handledQids)
    ? src.handledQids.filter((q) => typeof q === 'string' && q.trim().length > 0).slice(-MAX_HANDLED_QIDS)
    : [];
  const pendingQidAlerts = normalizePendingQidAlerts(src.pendingQidAlerts);
  const conversations = Object.create(null);
  for (const [cid, entry] of Object.entries(toSafeMap(src.conversations))) {
    if (!isSafeKey(cid)) continue;
    conversations[cid] = normalizeConvDispatch(entry);
  }

  const entries = Object.entries(conversations);
  if (entries.length > MAX_DISPATCH_CONVERSATIONS) {
    entries.sort((a, b) => String(b[1].updatedAt || '').localeCompare(String(a[1].updatedAt || '')));
    const pruned = Object.create(null);
    for (let i = 0; i < MAX_DISPATCH_CONVERSATIONS; i += 1) {
      pruned[entries[i][0]] = entries[i][1];
    }
    return {
      version: 1,
      updatedAt: safeStr(src.updatedAt),
      handledQids,
      pendingQidAlerts,
      conversations: pruned,
    };
  }

  return {
    version: 1,
    updatedAt: safeStr(src.updatedAt),
    handledQids,
    pendingQidAlerts,
    conversations,
  };
}

export function loadDispatchState(dataDir) {
  if (!dataDir || typeof dataDir !== 'string') {
    return normalizeDispatchState(null);
  }
  const { statePath } = getDispatchStatePaths(dataDir);
  const raw = readJsonSafe(statePath, null);
  return normalizeDispatchState(raw);
}

export function updateDispatchState(dataDir, mutator) {
  if (!dataDir || typeof dataDir !== 'string' || typeof mutator !== 'function') {
    return null;
  }
  ensureDir(dataDir);
  const { statePath, lockPath } = getDispatchStatePaths(dataDir);
  return withLock(lockPath, () => {
    const state = loadDispatchState(dataDir);
    const stamp = nowIso();
    const res = mutator(state, stamp, createEmptyConvDispatch);
    const normalized = normalizeDispatchState(state);
    normalized.updatedAt = stamp;
    writeJsonAtomic(statePath, normalized);
    return res !== undefined ? res : normalized;
  });
}

/**
 * Record a wrapper execution `qid` into the bounded 64-entry ring buffer so
 * `PostToolUse` skips double-counting commands already handled by `fold-run.mjs`.
 *
 * @param {string} dataDir
 * @param {string} qid
 */
export function markHandledQid(dataDir, qid) {
  const clean = safeStr(qid);
  if (!dataDir || !clean) return false;
  return updateDispatchState(dataDir, (state) => {
    const filtered = state.handledQids.filter((item) => item !== clean);
    filtered.push(clean);
    state.handledQids = filtered.slice(-MAX_HANDLED_QIDS);
    return true;
  });
}

/**
 * Check whether a `qid` has already been processed by `fold-run.mjs`.
 *
 * @param {string} dataDir
 * @param {string} qid
 * @returns {boolean}
 */
export function hasHandledQid(dataDir, qid) {
  const clean = safeStr(qid);
  if (!dataDir || !clean) return false;
  const state = loadDispatchState(dataDir);
  return state.handledQids.includes(clean);
}

/**
 * Store a one-time alert summary (`fake_green` or `error_loop`) keyed by `qid`
 * inside `dispatch-state.json` so hosts like Claude Code / Gemini CLI can still
 * surface `additionalContext` on `PostToolUse` even when QID dedupe skips double-counting.
 *
 * @param {string} dataDir
 * @param {string} qid
 * @param {{ kind?: string, message: string }} alert
 */
export function recordPendingQidAlert(dataDir, qid, alert = {}) {
  const cleanQid = safeStr(qid);
  const message = safeStr(alert?.message).slice(0, 512);
  if (!dataDir || !cleanQid || !isSafeKey(cleanQid) || !message) return false;
  return updateDispatchState(dataDir, (state, stamp) => {
    const next = Object.create(null);
    for (const [k, v] of Object.entries(state.pendingQidAlerts || {})) {
      if (k !== cleanQid && isSafeKey(k)) next[k] = v;
    }
    next[cleanQid] = {
      kind: safeStr(alert?.kind).slice(0, 32) || 'alert',
      message,
      ts: stamp,
    };
    state.pendingQidAlerts = normalizePendingQidAlerts(next);
    return true;
  });
}

/**
 * Consume and clear a one-time alert summary for `qid` from `dispatch-state.json`.
 * Uses a fast read-only check before acquiring `dispatch.lock`.
 *
 * @param {string} dataDir
 * @param {string} qid
 * @returns {{ kind: string, message: string, ts: string } | null}
 */
export function consumePendingQidAlert(dataDir, qid) {
  const cleanQid = safeStr(qid);
  if (!dataDir || !cleanQid || !isSafeKey(cleanQid)) return null;
  const preview = loadDispatchState(dataDir);
  if (!preview.pendingQidAlerts || !preview.pendingQidAlerts[cleanQid]) {
    return null;
  }
  return updateDispatchState(dataDir, (state) => {
    const existing = state.pendingQidAlerts?.[cleanQid];
    if (!existing) return null;
    delete state.pendingQidAlerts[cleanQid];
    return { ...existing };
  });
}

/**
 * Extract `--qid` (or `--run-id` / `--sid`) strictly from the meta-argument section
 * BEFORE `--` of a genuine `node <wrapper> ... -- <cmd>` command line.
 * Rejects comments (`# fold-run.mjs --qid ...`), arbitrary commands, and post-`--` arguments.
 *
 * @param {string} commandLine
 * @returns {string}
 */
export function extractQidFromCommandLine(commandLine) {
  const raw = safeStr(commandLine);
  if (!raw) return '';

  const tokenized = tokenizeSingleCommand(raw);
  if (!tokenized.ok || tokenized.tokens.length < 4) return '';

  const tokens = tokenized.tokens;
  const head = basename(tokens[0]).toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
  if (head !== 'node') return '';
  if (!WRAPPER_SCRIPT_RE.test(tokens[1] || '')) return '';

  const sepIdx = tokens.indexOf('--');
  if (sepIdx <= 1 || sepIdx + 1 >= tokens.length) return '';

  const meta = tokens.slice(2, sepIdx);
  let extractedQid = '';
  for (let i = 0; i < meta.length; i += 1) {
    const tok = meta[i];
    if (WRAPPER_KNOWN_FLAGS.has(tok)) {
      if (i + 1 >= meta.length || !meta[i + 1]) return '';
      const val = safeStr(meta[i + 1]);
      if ((tok === '--qid' || tok === '--run-id' || tok === '--sid') && !extractedQid) {
        extractedQid = val;
      }
      i += 1;
      continue;
    }
    const eqIdx = tok.indexOf('=');
    if (eqIdx !== -1) {
      const flag = tok.slice(0, eqIdx);
      const val = safeStr(tok.slice(eqIdx + 1));
      if (!WRAPPER_KNOWN_FLAGS.has(flag) || !val) return '';
      if ((flag === '--qid' || flag === '--run-id' || flag === '--sid') && !extractedQid) {
        extractedQid = val;
      }
      continue;
    }
    return '';
  }

  return extractedQid;
}
