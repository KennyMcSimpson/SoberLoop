import { isAbsolute, resolve } from 'node:path';
import { resolveNearestRealPath } from './fs-utils.mjs';

const UNQUOTED_FORBIDDEN_CHARS = new Set([
  '$',
  '%',
  '|',
  '&',
  ';',
  '>',
  '<',
  '`',
  '(',
  ')',
  '{',
  '}',
]);

// `%` is intentionally permitted inside quotes (e.g., `git log --format="%h %s"`).
// `cmd.exe` is rejected as an unsupported rewrite shell, while PowerShell and POSIX
// treat `%` inside quotes as a literal character.
const DOUBLE_QUOTED_FORBIDDEN_CHARS = new Set(['$', '`']);

const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0085\u2028\u2029]/;

/**
 * Zero-width, BiDi override, BOM, and soft-hyphen characters stripped before
 * sensitive/protected token matching to defeat obfuscation.
 */
export const ZERO_WIDTH_BIDI_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;

/**
 * Dangerous Unicode characters rejected fail-closed across tokenizer, allowlist,
 * and shell quoting/rewriting:
 * - Smart quotes: U+2018..U+201F, U+02BC, U+FF07, U+FF02
 * - Unicode dashes: U+2010..U+2015, U+2212
 * - Zero-width & BiDi controls: U+200B..U+200F, U+202A..U+202E, U+2060..U+206F, U+FEFF, U+00AD
 * - Non-ASCII whitespace: U+00A0, U+1680, U+2000..U+200A, U+202F, U+205F, U+3000
 */
export const DANGEROUS_UNICODE_RE =
  /[\u2018-\u201F\u02BC\uFF07\uFF02\u2010-\u2015\u2212\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/;

const LEADING_ENV_ASSIGN_RE = /^(?:[A-Za-z_][A-Za-z0-9_]*=|env:[A-Za-z_][A-Za-z0-9_]*=)/i;
const SAFE_VERIFICATION_ENV_VARS = new Set([
  'CI',
  'NO_COLOR',
  'FORCE_COLOR',
  'COLOR',
  'CLICOLOR',
  'TZ',
  'LANG',
  'LANGUAGE',
  'NODE_ENV',
  'DEBUG',
  'TMP',
  'TEMP',
  'TMPDIR',
  'PYTHONUTF8',
  'PYTHONIOENCODING',
  'TERM',
]);
const UNC_OR_DEVICE_PATH_RE = /^[\\/]{2}|^[\\/]\?\?[\\/]/;
const FILE_PROTOCOL_RE = /^file:/i;
const PATH_TRAVERSAL_SEG_RE = /(?:^|[\\/:])\.\.(?:[\\/]|$)/;
const PYTHON_BIN_RE = /^(?:python3?(?:\.\d+)?|py)$/;

const SENSITIVE_SUBSTRINGS = Object.freeze([
  '.git/hooks',
  'client_secret',
  '.credentials.json',
  'id_rsa',
  'id_ed25519',
]);

const SENSITIVE_REGEXES = Object.freeze([
  /(?:^|[/:=])\.ssh(?:\/|$)/,
  /(?:^|[/:=])\.env(?=$|[^/\s])/,
  /\.env(?=$|[\s'"`,;:=)}\]/])/,
  /\.(?:sqlite\d*|sqlite-(?:wal|shm|journal)|db|db-(?:wal|shm|journal)|pem|key)(?=$|[\s'"`,;:=)}\]/])/,
]);

const GLOBAL_FORBIDDEN_LONG_FLAGS = new Set([
  '--watch',
  '--watchall',
  '--watch-all',
  '--ui',
  '--interactive',
  '--pdb',
  '--pdbcls',
  '--fix',
  '--fix-dry-run',
  '--fix-type',
  '--unsafe',
  '--unsafe-fixes',
  '--write',
  '--output',
  '--output-file',
  '--outputfile',
  '--eval',
  '--print',
  '--ext-diff',
]);

const GLOBAL_FORBIDDEN_SHORT_FLAGS = new Set(['-w', '-o', '-e']);

// Strict positive allowlist for `node --test`
const NODE_ALLOWED_BOOL_FLAGS = new Set([
  '--test',
  '--test-only',
  '--test-force-exit',
]);

const NODE_ALLOWED_VALUE_FLAGS = new Set([
  '--test-name-pattern',
  '--test-skip-pattern',
  '--test-concurrency',
  '--test-timeout',
  '--test-shard',
  '--test-reporter',
]);

const NODE_ALLOWED_TEST_REPORTERS = new Set(['spec', 'tap', 'dot']);

const PYTEST_FORBIDDEN_LONG_FLAGS = new Set([
  '--pdb',
  '--pdbcls',
  '--trace',
  '--basetemp',
  '--cache-clear',
  '--config',
  '--config-file',
  '--rootdir',
  '--override-ini',
  '--junitxml',
  '--junit-xml',
  '--html',
  '--cov-report',
  '--cov-config',
  '--result-log',
  '--log-file',
  '--pastebin',
  '--import-mode',
  '--confcutdir',
  '--lfnf',
  '--stepwise',
  '--stepwise-skip',
  '--sw',
  '--sw-skip',
  '--plugins',
  '--plugin',
  '--fixtures-per-test',
  '--cache-show',
  '--setup-show',
  '--setup-plan',
  '--setup-only',
  '--markers',
  '--fixtures',
  '--trace-config',
]);

// Canonicalized (`--` + lowercase with hyphens/underscores removed) forbidden flags for vitest/jest
const VITEST_JEST_FORBIDDEN_CANONICAL_FLAGS = new Set([
  '--config',
  '--outputfile',
  '--coverage',
  '--coveragedirectory',
  '--coverageprovider',
  '--coveragereporters',
  '--cache',
  '--cachedirectory',
  '--clearcache',
  '--debug',
  '--update',
  '--updatesnapshot',
  '--updatesnapshots',
  '--reporters',
  '--reporter',
  '--setupfiles',
  '--setupfilesafterenv',
  '--globalsetup',
  '--globalteardown',
  '--runner',
  '--testrunner',
  '--testenvironment',
  '--preset',
  '--transform',
  '--modulenamemapper',
  '--snapshotserializers',
  '--watch',
  '--watchall',
  '--ui',
  '--open',
]);

const VITEST_JEST_DISALLOWED_SUBCOMMANDS = new Set([
  'watch',
  'dev',
  'init',
  'bench',
  'typecheck',
  'related',
  'list',
]);

const PKG_MANAGER_FORBIDDEN_LONG_FLAGS = new Set([
  '--config',
  '--prefix',
  '--dir',
  '--cwd',
  '--userconfig',
  '--globalconfig',
  '--script-shell',
  '--cache',
  '--registry',
  '--preload',
  '--env-file',
  '--update-snapshots',
  '--watch',
  '--logs-dir',
  '--recursive',
]);

const PKG_MANAGER_SAFE_QUIET_FLAGS = new Set(['-s', '--silent', '-q', '--quiet']);

const CARGO_ALLOWED_SUBCOMMANDS = Object.freeze({
  test: { category: 'test', tool: 'cargo-test' },
  check: { category: 'typecheck', tool: 'cargo-check' },
  clippy: { category: 'lint', tool: 'cargo-clippy' },
  build: { category: 'build', tool: 'cargo-build' },
});

const CARGO_FORBIDDEN_LONG_FLAGS = new Set([
  '--config',
  '--fix',
  '--target-dir',
  '--allow-dirty',
  '--allow-staged',
  '--timings',
  '--artifact-dir',
]);

const GO_ALLOWED_SUBCOMMANDS = Object.freeze({
  test: { category: 'test', tool: 'go-test' },
  vet: { category: 'lint', tool: 'go-vet' },
  build: { category: 'build', tool: 'go-build' },
});

const GO_FORBIDDEN_FLAG_NAMES = new Set([
  'exec',
  'toolexec',
  'vettool',
  'o',
  'c',
  'cpuprofile',
  'memprofile',
  'blockprofile',
  'mutexprofile',
  'trace',
  'coverprofile',
  'test.cpuprofile',
  'test.memprofile',
  'test.blockprofile',
  'test.mutexprofile',
  'test.trace',
  'test.coverprofile',
  'gocoverdir',
  'coverdir',
  'outputdir',
  'test.outputdir',
  'overlay',
  'modfile',
  'workfile',
  'pkgdir',
  'ldflags',
  'gcflags',
  'asmflags',
]);

const TSC_FORBIDDEN_LONG_FLAGS = new Set([
  '--watch',
  '--outfile',
  '--outdir',
  '--build',
  '--emitdeclarationonly',
  '--declaration',
  '--declarationdir',
  '--declarationmap',
  '--tsbuildinfofile',
  '--incremental',
  '--composite',
  '--init',
  '--clean',
  '--listfilesonly',
  '--showconfig',
  '--generatetrace',
  '--generatecpuprofile',
  '--sourcemap',
  '--inlinesourcemap',
  '--maproot',
  '--out',
]);

const ESLINT_FORBIDDEN_LONG_FLAGS = new Set([
  '--format',
  '--cache',
  '--cache-location',
  '--cache-file',
  '--cache-strategy',
  '--config',
  '--plugin',
  '--rulesdir',
  '--resolve-plugins-relative-to',
  '--fix',
  '--fix-dry-run',
  '--fix-type',
  '--output-file',
  '--stdin',
  '--stdin-filename',
  '--rule',
  '--parser',
  '--init',
  '--print-config',
  '--env-info',
  '--inspect-config',
]);

const RUFF_FORBIDDEN_LONG_FLAGS = new Set([
  '--add-noqa',
  '--fix',
  '--fix-only',
  '--unsafe-fixes',
  '--config',
  '--cache-dir',
  '--output-file',
  '--watch',
  '--write',
  '--unsafe',
  '--apply',
  '--apply-unsafe',
  '--stdin-filename',
  '--stdin-file-path',
  '--show-files',
  '--show-settings',
  '--explain',
  '--rule',
]);

const BIOME_FORBIDDEN_LONG_FLAGS = new Set([
  '--write',
  '--unsafe',
  '--config-path',
  '--log-path',
  '--config',
  '--fix',
  '--fix-only',
  '--unsafe-fixes',
  '--watch',
  '--apply',
  '--apply-unsafe',
  '--output-file',
  '--stdin-filename',
  '--stdin-file-path',
]);

const MYPY_FORBIDDEN_LONG_FLAGS = new Set([
  '--config-file',
  '--cache-dir',
  '--sqlite-cache',
  '--any-exprs-report',
  '--cobertura-xml-report',
  '--html-report',
  '--junit-xml',
  '--linecount-report',
  '--linecoverage-report',
  '--lineprecision-report',
  '--txt-report',
  '--xslt-html-report',
  '--xslt-txt-report',
  '--xml-report',
  '--shadow-file',
  '--install-types',
  '--python-executable',
  '--custom-typeshed-dir',
  '--plugins',
  '--command',
]);

const UV_SAFE_RUN_BOOL_FLAGS = new Set([
  '--frozen',
  '--offline',
  '--no-sync',
  '--locked',
  '--quiet',
  '-q',
  '--dev',
  '--no-dev',
  '--isolated',
]);

const MAKE_FORBIDDEN_LONG_FLAGS = new Set([
  '--file',
  '--makefile',
  '--directory',
  '--environment-overrides',
  '--dry-run',
  '--just-print',
  '--recon',
  '--include-dir',
  '--eval',
  '--old-file',
  '--assume-old',
  '--what-if',
  '--new-file',
  '--assume-new',
  '--question',
]);

const MAKE_ALLOWED_TARGETS = Object.freeze({
  test: { category: 'test', tool: 'make-test' },
  tests: { category: 'test', tool: 'make-test' },
  check: { category: 'test', tool: 'make-check' },
  lint: { category: 'lint', tool: 'make-lint' },
  typecheck: { category: 'typecheck', tool: 'make-typecheck' },
  'type-check': { category: 'typecheck', tool: 'make-typecheck' },
  build: { category: 'build', tool: 'make-build' },
});

const GIT_SAFE_GLOBAL_FLAGS = new Set([
  '-P',
  '--no-pager',
  '--no-optional-locks',
  '--no-advice',
]);

const GIT_ALLOWED_SUBCOMMANDS = new Set(['status', 'diff', 'log', 'show']);

const GIT_FORBIDDEN_LONG_FLAGS = new Set([
  '--config-env',
  '--exec-path',
  '--git-dir',
  '--work-tree',
  '--ext-diff',
  '--output',
  '--output-file',
  '--no-index',
  '--paginate',
]);

const ALLOWED_META_FLAGS = new Set(['--qid', '--sid', '--cid', '--run-id', '--data-dir', '--shell']);

const WRAPPER_SCRIPT_RE = /(?:^|[\\/])(?:fold-run|sober-run|run-wrapper)\.mjs$/i;

const META_OR_DRY_RUN_CANONICAL_LONG_FLAGS = new Set([
  '--version',
  '--help',
  '--collectonly',
  '--co',
  '--norun',
  '--dryrun',
  '--listtests',
  '--showconfig',
  '--passwithnotests',
  '--printconfig',
  '--justprint',
  '--recon',
  '--fixtures',
  '--markers',
  '--setupplan',
  '--setuponly',
  '--traceconfig',
  '--eval',
  '--print',
]);

const META_OR_DRY_RUN_SINGLE_DASH_FLAGS = new Set([
  '-V',
  '-h',
  '-version',
  '-help',
  '-dry-run',
  '-no-run',
  '-list-tests',
  '-show-config',
  '-fixtures',
  '-markers',
  '-setup-plan',
  '-setup-only',
  '-trace-config',
]);

const SHORT_V_IS_VERSION_CMDS = new Set([
  'node',
  'tsc',
  'jest',
  'vitest',
  'eslint',
  'ruff',
  'mypy',
  'npm',
  'npx',
  'pnpm',
  'yarn',
  'bun',
  'bunx',
  'biome',
  'pyright',
  'basedpyright',
]);

const NON_PATH_PATTERN_VALUE_FLAGS = new Set([
  '-k',
  '-m',
  '-t',
  '-g',
  '-j',
  '-n',
  '-run',
  '--run',
  '-bench',
  '-count',
  '-timeout',
  '-tags',
  '-parallel',
  '-skip',
  '--grep',
  '--test-name-pattern',
  '--test-skip-pattern',
  '--test-concurrency',
  '--test-timeout',
  '--test-shard',
  '--test-reporter',
  '--testnamepattern',
  '--testpathpattern',
  '--filter',
  '--maxfail',
  '--tb',
  '--timeout',
  '--workers',
  '--maxworkers',
  '--shard',
  '--threads',
  '--jobs',
  '--package',
]);

const PATH_VALUE_LONG_FLAGS = new Set([
  '--rootdir',
  '--confcutdir',
  '--config',
  '--config-file',
  '--project',
  '--manifest-path',
  '--directory',
  '--dir',
  '--prefix',
  '--cwd',
  '--root',
]);

const WATCH_MODE_CANONICAL_LONG_FLAGS = new Set([
  '--watch',
  '--watchall',
]);

const CD_COMMANDS = new Set([
  'cd',
  'chdir',
  'set-location',
  'sl',
  'pushd',
  'push-location',
]);

const NON_VERIFICATION_HEADS = new Set([
  'echo',
  'write-host',
  'write-output',
  'write-verbose',
  'write-debug',
  'write-information',
  'printf',
  'rem',
  '::',
  ':',
  'set-location',
  'cd',
  'chdir',
  'sl',
  'push-location',
  'pushd',
  'pop-location',
  'popd',
  'set',
  'export',
  'grep',
  'rg',
  'select-string',
  'findstr',
  'cat',
  'type',
  'get-content',
  'gc',
  'head',
  'tail',
  'true',
  'false',
  'exit',
  'if',
  'try',
  'catch',
  'finally',
  'while',
  'for',
  'foreach',
  'switch',
  'trap',
  'function',
  'filter',
  'start-job',
  'start-process',
  'invoke-expression',
  'iex',
  'powershell',
  'pwsh',
  'cmd',
  'bash',
  'sh',
  'zsh',
]);

const CATEGORY_PRIORITY = Object.freeze({
  test: 5,
  typecheck: 4,
  lint: 3,
  build: 2,
  custom: 1,
});

const SHELL_FLAVOR_MAP = Object.freeze({
  powershell: 'powershell',
  pwsh: 'powershell',
  ps: 'powershell',
  ps5: 'powershell',
  ps7: 'powershell',
  posix: 'posix',
  bash: 'posix',
  zsh: 'posix',
  sh: 'posix',
  dash: 'posix',
  ash: 'posix',
  ksh: 'posix',
  gitbash: 'posix',
  'git-bash': 'posix',
});

function splitFlagToken(tok) {
  const eqIdx = tok.indexOf('=');
  if (eqIdx === -1) {
    return { name: tok, hasValue: false, value: '' };
  }
  return {
    name: tok.slice(0, eqIdx),
    hasValue: true,
    value: tok.slice(eqIdx + 1),
  };
}

function canonicalizeLongFlag(name) {
  if (typeof name !== 'string' || !name.startsWith('--')) return '';
  return `--${name.slice(2).toLowerCase().replace(/[-_]/g, '')}`;
}

function normalizeDeniedPatterns(options) {
  const out = [];
  const sources = [];
  if (Array.isArray(options?.deniedPathPatterns)) {
    sources.push(...options.deniedPathPatterns);
  }
  if (Array.isArray(options?.extraDeniedPatterns)) {
    sources.push(...options.extraDeniedPatterns);
  }
  for (const item of sources) {
    if (item instanceof RegExp) {
      out.push(item);
    } else if (typeof item === 'string' && item.trim().length > 0) {
      out.push(item.trim());
    }
  }
  return out;
}

function matchesDeniedPatterns(stripped, normalized, patterns) {
  for (const pat of patterns) {
    if (pat instanceof RegExp) {
      const flags = pat.flags.replace(/[gy]/g, '');
      const safeRe = flags === pat.flags ? pat : new RegExp(pat.source, flags);
      if (safeRe.test(stripped) || safeRe.test(normalized)) {
        return true;
      }
    } else if (typeof pat === 'string' && pat.length > 0) {
      const needle = pat.replace(/\\/g, '/').toLowerCase();
      if (normalized.includes(needle)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Determine whether a token is a meta, help/version, dry-run, collect-only,
 * list-tests, show-config, or passWithNoTests flag that prevents genuine execution.
 *
 * @param {string} token
 * @param {string} [cmd]
 * @returns {boolean}
 */
export function isMetaOrDryRunFlag(token, cmd = '') {
  if (typeof token !== 'string' || !token.startsWith('-') || token === '-' || token === '--') {
    return false;
  }

  const lowerCmd = typeof cmd === 'string' ? cmd.trim().toLowerCase() : '';
  const { name } = splitFlagToken(token);
  if (token.startsWith('--')) {
    const canonical = canonicalizeLongFlag(name);
    if (META_OR_DRY_RUN_CANONICAL_LONG_FLAGS.has(canonical)) {
      return true;
    }
    if (lowerCmd === 'tsc') {
      if (
        canonical === '--all' ||
        canonical === '--listfilesonly' ||
        canonical === '--init' ||
        canonical === '--clean' ||
        canonical === '--showconfig' ||
        canonical === '--generatecpuprofile'
      ) {
        return true;
      }
    }
    if (lowerCmd === 'eslint') {
      if (
        canonical === '--envinfo' ||
        canonical === '--inspectconfig' ||
        canonical === '--printconfig' ||
        canonical === '--init'
      ) {
        return true;
      }
    }
    if (lowerCmd === 'ruff') {
      if (
        canonical === '--showfiles' ||
        canonical === '--showsettings' ||
        canonical === '--explain' ||
        canonical === '--rule'
      ) {
        return true;
      }
    }
    if (lowerCmd === 'pytest') {
      if (
        canonical === '--fixturespertest' ||
        canonical === '--cacheshow' ||
        canonical === '--setupshow' ||
        canonical === '--setupplan' ||
        canonical === '--setuponly' ||
        canonical === '--markers' ||
        canonical === '--fixtures' ||
        canonical === '--traceconfig'
      ) {
        return true;
      }
    }
    if (lowerCmd === 'jest' || lowerCmd === 'vitest') {
      if (canonical === '--clearcache' || canonical === '--debug') {
        return true;
      }
    }
    if (lowerCmd === 'node') {
      if (
        canonical === '--check' ||
        canonical === '--v8options' ||
        canonical === '--printbytecode' ||
        canonical === '--require' ||
        canonical === '--import' ||
        canonical === '--loader' ||
        canonical === '--experimentalloader'
      ) {
        return true;
      }
    }
    return false;
  }

  if (META_OR_DRY_RUN_SINGLE_DASH_FLAGS.has(name)) {
    return true;
  }

  if (name === '-?') {
    return true;
  }

  // Case-insensitive match for single-dash long variants like `-Version` or `-Help`
  const lower = name.toLowerCase();
  if (
    lower === '-version' ||
    lower === '-help' ||
    lower === '-dry-run' ||
    lower === '-no-run' ||
    lower === '-list-tests' ||
    lower === '-show-config' ||
    lower === '-fixtures' ||
    lower === '-markers' ||
    lower === '-setup-plan' ||
    lower === '-setup-only' ||
    lower === '-trace-config'
  ) {
    return true;
  }

  if (name === '-e') {
    return true;
  }

  if (lowerCmd === 'node') {
    if (
      name === '-v' ||
      name === '-e' ||
      name === '-p' ||
      name === '-c' ||
      name === '-r' ||
      /^-[epcvr]/.test(name)
    ) {
      return true;
    }
    if (/^-[A-Za-z]{2,}$/.test(name) && /[vVhepcr]/.test(name.slice(1))) {
      return true;
    }
  }

  if (SHORT_V_IS_VERSION_CMDS.has(lowerCmd)) {
    if (name === '-v') {
      return true;
    }
    if (/^-[A-Za-z]{2,}$/.test(name) && name.slice(1).includes('v')) {
      return true;
    }
  }

  if (lowerCmd !== 'go' && /^-[A-Za-z]{2,}$/.test(name)) {
    const isPytestExprFlag = lowerCmd === 'pytest' && (name.startsWith('-k') || name.startsWith('-m'));
    if (!isPytestExprFlag) {
      const letters = name.slice(1);
      if (letters.includes('V') || letters.includes('h')) {
        return true;
      }
    }
  }

  return false;
}

function stripWindowsTrailingDotsSpaces(normalized) {
  // NTFS strips trailing dots and spaces per path segment; normalize while preserving '.', '..', '...'.
  const segCleaned = normalized
    .split('/')
    .map((seg) => {
      if (seg === '.' || seg === '..' || seg === '...') return seg;
      return seg.replace(/[. ]+$/, '');
    })
    .join('/');
  return segCleaned.replace(/([^\s./'"`,;:=)}\]])\.+(?=$|[\s'"`,;:=)}\]/])/g, '$1');
}

/**
 * Detect any sensitive credential path, database/key file, `.git/hooks`, or custom denied pattern.
 * Strips zero-width/BiDi/soft-hyphen characters and Windows NTFS trailing dots/spaces
 * before matching to defeat obfuscation.
 *
 * @param {string} text
 * @param {{ deniedPathPatterns?: Array<string | RegExp>, extraDeniedPatterns?: Array<string | RegExp> }} [options]
 * @returns {boolean}
 */
export function containsSensitiveOrProtectedToken(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return false;
  }

  const stripped = text.replace(ZERO_WIDTH_BIDI_RE, '');
  const normalized = stripped
    .replace(/\\/g, '/')
    .replace(/\/{2,}/g, '/')
    .toLowerCase();
  const winNormalized = stripWindowsTrailingDotsSpaces(normalized);

  for (const needle of SENSITIVE_SUBSTRINGS) {
    if (normalized.includes(needle) || winNormalized.includes(needle)) {
      return true;
    }
  }

  for (const re of SENSITIVE_REGEXES) {
    if (re.test(normalized) || re.test(winNormalized)) {
      return true;
    }
  }

  const customDenied = normalizeDeniedPatterns(options);
  if (
    customDenied.length > 0 &&
    (matchesDeniedPatterns(stripped, normalized, customDenied) ||
      matchesDeniedPatterns(stripped, winNormalized, customDenied))
  ) {
    return true;
  }

  return false;
}

/**
 * Determine whether a path/value points to a UNC/device namespace (`\\?\`, `\\.\`, `\\server\share`),
 * `file:` protocol, parent traversal (`..`), dangerous Unicode/control chars, sensitive/protected paths,
 * or custom `options.deniedPathPatterns`.
 * Normal Windows `C:\...` and WSL `/mnt/c/...` or `/c/...` project paths are permitted.
 *
 * @param {string} value
 * @param {{ deniedPathPatterns?: Array<string | RegExp>, extraDeniedPatterns?: Array<string | RegExp> }} [options]
 * @returns {boolean}
 */
export function isUnsafePathValue(value, options = {}) {
  if (typeof value !== 'string') return true;
  if (value.includes('\r') || value.includes('\n') || value.includes('\0')) return true;
  if (CONTROL_CHAR_RE.test(value) || DANGEROUS_UNICODE_RE.test(value)) return true;

  const cleaned = value.trim().replace(/^['"]|['"]$/g, '');
  if (!cleaned) return true;

  const stripped = cleaned.replace(ZERO_WIDTH_BIDI_RE, '');
  if (!stripped) return true;

  if (containsSensitiveOrProtectedToken(stripped, options)) return true;
  if (UNC_OR_DEVICE_PATH_RE.test(stripped)) return true;
  if (FILE_PROTOCOL_RE.test(stripped)) return true;
  if (PATH_TRAVERSAL_SEG_RE.test(stripped)) return true;

  return false;
}

function extractCommandBasename(rawHead) {
  if (typeof rawHead !== 'string') return '';
  const trimmed = rawHead.trim();
  if (!trimmed) return '';
  const parts = trimmed.split(/[\\/]/);
  const last = parts[parts.length - 1] || '';
  const lower = last.toLowerCase();
  return lower.replace(/\.(?:exe|cmd|bat)$/, '');
}

function hasPathTraversalInHead(rawHead) {
  if (typeof rawHead !== 'string' || !rawHead.trim()) return true;
  if (rawHead.includes('..')) return true;
  if (UNC_OR_DEVICE_PATH_RE.test(rawHead)) return true;
  if (FILE_PROTOCOL_RE.test(rawHead)) return true;
  // Reject drive-relative executable paths like `C:node.exe`
  if (/^[A-Za-z]:(?![\\/])/.test(rawHead)) return true;
  return false;
}

function formatNormalizedCommand(tokens) {
  return tokens
    .map((tok) => {
      if (tok === '' || /[\s'"]/.test(tok)) {
        return JSON.stringify(tok);
      }
      return tok;
    })
    .join(' ');
}

function extractFlagValue(args, idx, longName, shortName = '') {
  const tok = args[idx];
  const { name, hasValue, value } = splitFlagToken(tok);
  const lowerName = name.toLowerCase();
  if (longName && lowerName === longName) {
    if (hasValue) return { matched: true, value, consumedNext: false };
    if (idx + 1 < args.length) return { matched: true, value: args[idx + 1], consumedNext: true };
    return { matched: true, value: '', consumedNext: false };
  }
  if (shortName && name === shortName) {
    if (hasValue) return { matched: true, value, consumedNext: false };
    if (idx + 1 < args.length) return { matched: true, value: args[idx + 1], consumedNext: true };
    return { matched: true, value: '', consumedNext: false };
  }
  if (shortName && shortName.length === 2 && tok.startsWith(shortName) && tok.length > 2 && !tok.startsWith('--')) {
    return { matched: true, value: tok.slice(2), consumedNext: false };
  }
  return { matched: false, value: '', consumedNext: false };
}

function classifyPackageScriptName(rawScript) {
  if (typeof rawScript !== 'string') return null;
  const script = rawScript.trim().toLowerCase();
  if (!script || !/^[a-z0-9][a-z0-9:_-]{0,63}$/.test(script)) return null;
  if (/(?:^|[:_-])(?:watch|dev|serve|start|fix|write|format)$/.test(script)) {
    return null;
  }
  if (script === 'test' || script === 'tests' || script.startsWith('test:') || script.startsWith('test-')) {
    return { category: 'test', scriptKind: 'test' };
  }
  if (
    script === 'typecheck' ||
    script === 'type-check' ||
    script === 'check-types' ||
    script === 'types' ||
    script === 'tsc' ||
    script.startsWith('typecheck:') ||
    script.startsWith('type-check:')
  ) {
    return { category: 'typecheck', scriptKind: 'typecheck' };
  }
  if (script === 'lint' || script.startsWith('lint:') || script.startsWith('lint-')) {
    return { category: 'lint', scriptKind: 'lint' };
  }
  if (script === 'build' || script.startsWith('build:') || script.startsWith('build-')) {
    return { category: 'build', scriptKind: 'build' };
  }
  if (script === 'check' || script === 'verify') {
    return { category: 'test', scriptKind: script };
  }
  return null;
}

/**
 * Strict single-command tokenizer for allowlist gating.
 * Rejects multiline/NUL input, control chars, dangerous Unicode chars, unquoted shell metacharacters,
 * double-quoted `$` / backtick expansions, unclosed quotes, trailing escapes, and leading env assignments.
 * Permits `%` inside single or double quotes (e.g., `git log --format="%h %s"`).
 *
 * @param {string} commandLine
 * @returns {{ ok: true, tokens: string[] } | { ok: false, reason: string }}
 */
export function tokenizeSingleCommand(commandLine) {
  if (typeof commandLine !== 'string') {
    return { ok: false, reason: 'command must be a string' };
  }
  if (commandLine.includes('\r') || commandLine.includes('\n') || commandLine.includes('\0')) {
    return { ok: false, reason: 'multiline commands and NUL bytes are not allowed' };
  }
  if (CONTROL_CHAR_RE.test(commandLine)) {
    return { ok: false, reason: 'control characters are not allowed' };
  }
  if (DANGEROUS_UNICODE_RE.test(commandLine)) {
    return {
      ok: false,
      reason: 'dangerous Unicode characters (smart quotes, Unicode dashes, zero-width/BiDi, or non-ASCII whitespace) are not allowed',
    };
  }
  if (commandLine.trim().length === 0) {
    return { ok: false, reason: 'command is empty' };
  }

  const tokens = [];
  let current = '';
  let inToken = false;
  let quote = null; // null | "'" | '"'
  let justClosedQuote = false;
  const len = commandLine.length;

  for (let i = 0; i < len; i += 1) {
    const ch = commandLine[i];

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
        justClosedQuote = true;
      } else {
        current += ch;
      }
      continue;
    }

    if (quote === '"') {
      if (DOUBLE_QUOTED_FORBIDDEN_CHARS.has(ch)) {
        return { ok: false, reason: `forbidden expansion character "${ch}" inside double quotes` };
      }
      if (ch === '\\') {
        if (i + 1 >= len) {
          return { ok: false, reason: 'unclosed double quote with trailing backslash' };
        }
        const next = commandLine[i + 1];
        if (next === '"') {
          return { ok: false, reason: 'escaped quote inside double quotes is not allowed' };
        }
        current += ch;
        continue;
      }
      if (ch === '"') {
        quote = null;
        justClosedQuote = true;
      } else {
        current += ch;
      }
      continue;
    }

    // Outside quotes
    if (ch === ' ' || ch === '\t') {
      if (inToken) {
        tokens.push(current);
        current = '';
        inToken = false;
      }
      justClosedQuote = false;
      continue;
    }

    if (justClosedQuote && (ch === "'" || ch === '"')) {
      return { ok: false, reason: 'adjacent quote sequences are not allowed' };
    }
    justClosedQuote = false;

    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }

    if (UNQUOTED_FORBIDDEN_CHARS.has(ch)) {
      return { ok: false, reason: `forbidden shell metacharacter "${ch}" outside quotes` };
    }

    if (ch === '#' && !inToken) {
      return { ok: false, reason: 'shell comment character "#" is not allowed' };
    }

    if (ch === '\\') {
      if (i + 1 >= len) {
        return { ok: false, reason: 'trailing lone backslash escape is not allowed' };
      }
      const next = commandLine[i + 1];
      if (next === ' ' || next === '\t') {
        return { ok: false, reason: 'backslash whitespace escape is not allowed' };
      }
      if (UNQUOTED_FORBIDDEN_CHARS.has(next) || next === '"' || next === "'") {
        return { ok: false, reason: `escaped metacharacter "\\${next}" is not allowed` };
      }
      current += ch;
      inToken = true;
      continue;
    }

    current += ch;
    inToken = true;
  }

  if (quote !== null) {
    return { ok: false, reason: `unclosed ${quote === "'" ? 'single' : 'double'} quote` };
  }

  if (inToken) {
    tokens.push(current);
  }

  if (tokens.length === 0) {
    return { ok: false, reason: 'command is empty' };
  }

  if (LEADING_ENV_ASSIGN_RE.test(tokens[0]) || tokens[0].includes('=')) {
    return { ok: false, reason: 'leading environment variable assignment is not allowed' };
  }

  return { ok: true, tokens };
}

function checkGlobalForbiddenArgs(tokens, cmd, options = {}) {
  const allowShortP = cmd === 'git' || cmd === 'cargo' || cmd === 'tsc';

  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === '-' || tok === '--') continue;

    if (!tok.startsWith('-')) {
      if (isUnsafePathValue(tok, options)) {
        return `unsafe path argument "${tok}" is not allowed`;
      }
      continue;
    }

    const { name, hasValue, value } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (hasValue && value.trim().length > 0 && isUnsafePathValue(value, options)) {
      return `unsafe path value in flag "${name}" is not allowed`;
    }

    if (tok.startsWith('--')) {
      if (GLOBAL_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
        return `forbidden flag "${name}"`;
      }
      continue;
    }

    if (GLOBAL_FORBIDDEN_SHORT_FLAGS.has(name)) {
      return `forbidden flag "${name}"`;
    }
    if (name === '-p' && !allowShortP) {
      return 'forbidden flag "-p"';
    }
    if (tok.startsWith('-o') && cmd !== 'go') {
      return `forbidden output/override flag "${tok}"`;
    }
    if (cmd !== 'go' && /^-[A-Za-z]{2,}$/.test(name)) {
      const isPytestExprFlag = cmd === 'pytest' && (name.startsWith('-k') || name.startsWith('-m'));
      if (!isPytestExprFlag) {
        const letters = name.slice(1);
        if (letters.includes('w') || letters.includes('o') || letters.includes('e')) {
          return `forbidden combined short flag "${name}"`;
        }
        if (!allowShortP && letters.includes('p')) {
          return `forbidden combined short flag "${name}"`;
        }
      }
    }
  }

  return null;
}

function validateNodeCommand(tokens, options = {}) {
  const args = tokens.slice(1);
  let hasTestFlagBeforePositional = false;
  let seenPositionalOrSeparator = false;
  let afterDoubleDash = false;

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];

    if (afterDoubleDash) {
      if (tok.startsWith('-')) {
        return { allowed: false, reason: `node flag "${tok}" after "--" is not allowed` };
      }
      if (isUnsafePathValue(tok, options)) {
        return { allowed: false, reason: `node test path "${tok}" is unsafe` };
      }
      continue;
    }

    if (tok === '--') {
      seenPositionalOrSeparator = true;
      afterDoubleDash = true;
      continue;
    }

    if (tok.startsWith('-')) {
      if (!tok.startsWith('--')) {
        return { allowed: false, reason: `node short flag "${tok}" is not allowed` };
      }

      const { name, hasValue, value } = splitFlagToken(tok);
      const normalizedName = name.replace(/_/g, '-');

      if (NODE_ALLOWED_BOOL_FLAGS.has(normalizedName)) {
        if (hasValue) {
          return { allowed: false, reason: `node boolean flag "${name}" must not take a value` };
        }
        if (normalizedName === '--test' && !seenPositionalOrSeparator) {
          hasTestFlagBeforePositional = true;
        }
        continue;
      }

      if (NODE_ALLOWED_VALUE_FLAGS.has(normalizedName)) {
        let flagVal = value;
        if (!hasValue) {
          if (i + 1 >= args.length) {
            return { allowed: false, reason: `node flag "${name}" requires a value` };
          }
          flagVal = args[i + 1];
          if (!flagVal || flagVal.startsWith('-')) {
            return { allowed: false, reason: `node flag "${name}" value "${flagVal}" is invalid` };
          }
          i += 1;
        } else if (!flagVal) {
          return { allowed: false, reason: `node flag "${name}" requires a non-empty value` };
        }

        if (normalizedName === '--test-reporter') {
          if (!NODE_ALLOWED_TEST_REPORTERS.has(flagVal)) {
            return {
              allowed: false,
              reason: `node --test-reporter only allows built-in read-only reporters (spec, tap, dot), got "${flagVal}"`,
            };
          }
        } else if (normalizedName === '--test-concurrency') {
          if (!/^[1-9]\d{0,4}$/.test(flagVal)) {
            return { allowed: false, reason: `node --test-concurrency must be a positive integer, got "${flagVal}"` };
          }
        } else if (normalizedName === '--test-timeout') {
          if (!/^[1-9]\d{0,8}$/.test(flagVal)) {
            return { allowed: false, reason: `node --test-timeout must be a positive integer, got "${flagVal}"` };
          }
        } else if (normalizedName === '--test-shard') {
          const m = /^([1-9]\d*)\/([1-9]\d*)$/.exec(flagVal);
          if (!m || Number(m[1]) > Number(m[2])) {
            return {
              allowed: false,
              reason: `node --test-shard must be "<index>/<total>" with index <= total, got "${flagVal}"`,
            };
          }
        } else if (isUnsafePathValue(flagVal, options)) {
          return { allowed: false, reason: `node flag "${name}" value is unsafe` };
        }
        continue;
      }

      return { allowed: false, reason: `node flag "${name}" is not in the read-only test flag allowlist` };
    }

    if (isUnsafePathValue(tok, options)) {
      return { allowed: false, reason: `node test path "${tok}" is unsafe` };
    }
    seenPositionalOrSeparator = true;
  }

  if (!hasTestFlagBeforePositional) {
    return { allowed: false, reason: 'node command must include --test before script/test paths' };
  }

  return { allowed: true, category: 'test', tool: 'node-test' };
}

function validatePytestCommand(tokens) {
  const args = tokens.slice(1);

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok.startsWith('@') && tok.length > 1) {
      return { allowed: false, reason: 'pytest response file arguments are not allowed' };
    }
    if (!tok.startsWith('-') || tok === '-' || tok === '--') {
      continue;
    }

    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (tok.startsWith('--')) {
      if (PYTEST_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
        return { allowed: false, reason: `pytest flag "${name}" is not allowed` };
      }
      continue;
    }

    if (name === '-p' || tok.startsWith('-p')) {
      return { allowed: false, reason: 'pytest "-p" plugin flag is not allowed' };
    }
    if (name === '-o' || tok.startsWith('-o')) {
      return { allowed: false, reason: 'pytest "-o" override-ini flag is not allowed' };
    }
    if (name === '-c' || tok.startsWith('-c')) {
      return { allowed: false, reason: 'pytest "-c" config flag is not allowed' };
    }
    if (/^-[A-Za-z]{2,}$/.test(name) && !name.startsWith('-k') && !name.startsWith('-m')) {
      const letters = name.slice(1);
      if (letters.includes('c') || letters.includes('o') || letters.includes('p')) {
        return { allowed: false, reason: `pytest combined short flag "${name}" is not allowed` };
      }
    }
  }

  return { allowed: true, category: 'test', tool: 'pytest' };
}

function validateUnittestCommand(tokens, options = {}) {
  const args = tokens.slice(1);
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '--' || tok === '-') continue;
    if (!tok.startsWith('-')) {
      if (isUnsafePathValue(tok, options)) {
        return { allowed: false, reason: `unittest argument "${tok}" is unsafe` };
      }
      continue;
    }
    const { name, hasValue, value } = splitFlagToken(tok);
    if (hasValue && value && isUnsafePathValue(value, options)) {
      return { allowed: false, reason: `unittest flag "${name}" value is unsafe` };
    }
  }
  return { allowed: true, category: 'test', tool: 'python-unittest' };
}

function validatePythonCommand(tokens, options = {}) {
  if (tokens.length < 3 || tokens[1] !== '-m') {
    return { allowed: false, reason: 'python only allows "-m <pytest|unittest|mypy|ruff>"' };
  }
  const mod = tokens[2].toLowerCase();
  const inner = tokens.slice(2);
  if (mod === 'pytest') {
    return validatePytestCommand(inner);
  }
  if (mod === 'unittest') {
    return validateUnittestCommand(inner, options);
  }
  if (mod === 'mypy') {
    return validateMypyCommand(inner);
  }
  if (mod === 'ruff') {
    return validateRuffCommand(inner);
  }
  return { allowed: false, reason: `python -m module "${tokens[2]}" is not in the allowlist` };
}

function validateUvOrPoetryCommand(tokens, runner, options = {}) {
  if (tokens.length < 3 || tokens[1] !== 'run') {
    return { allowed: false, reason: `${runner} only allows the "run" subcommand` };
  }

  let idx = 2;
  if (runner === 'uv') {
    while (idx < tokens.length && tokens[idx].startsWith('-')) {
      const tok = tokens[idx];
      if (!UV_SAFE_RUN_BOOL_FLAGS.has(tok)) {
        return { allowed: false, reason: `uv run flag "${tok}" is not in the allowlist` };
      }
      idx += 1;
    }
  }

  if (idx >= tokens.length) {
    return { allowed: false, reason: `${runner} run requires an allowlisted target command` };
  }

  const innerTokens = tokens.slice(idx);
  const innerCmd = extractCommandBasename(innerTokens[0]);
  if (innerCmd === 'pytest') {
    return validatePytestCommand(innerTokens);
  }
  if (innerCmd === 'mypy') {
    return validateMypyCommand(innerTokens);
  }
  if (innerCmd === 'ruff') {
    return validateRuffCommand(innerTokens);
  }
  if (PYTHON_BIN_RE.test(innerCmd)) {
    return validatePythonCommand(innerTokens, options);
  }

  return { allowed: false, reason: `${runner} run target "${innerCmd}" is not in the allowlist` };
}

function validateMakeCommand(tokens) {
  const args = tokens.slice(1);
  const targets = [];

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '--') {
      return { allowed: false, reason: 'make "--" separator is not allowed' };
    }
    if (tok.startsWith('-')) {
      const { name } = splitFlagToken(tok);
      const lowerName = name.toLowerCase();
      if (tok.startsWith('--')) {
        if (MAKE_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
          return { allowed: false, reason: `make flag "${name}" is not allowed` };
        }
        continue;
      }
      if (
        name === '-f' ||
        tok.startsWith('-f') ||
        name === '-C' ||
        tok.startsWith('-C') ||
        name === '-e' ||
        name === '-n' ||
        name === '-q' ||
        name === '-I' ||
        tok.startsWith('-I') ||
        name === '-E' ||
        tok.startsWith('-E') ||
        name === '-o' ||
        tok.startsWith('-o') ||
        name === '-W' ||
        tok.startsWith('-W')
      ) {
        return { allowed: false, reason: `make flag "${name}" is not allowed` };
      }
      if (name === '-j' && i + 1 < args.length && /^\d+$/.test(args[i + 1])) {
        i += 1;
      }
      continue;
    }

    if (tok.includes('=')) {
      return { allowed: false, reason: 'make variable override arguments are not allowed' };
    }
    targets.push(tok);
  }

  if (targets.length === 0) {
    return { allowed: false, reason: 'make requires an explicit allowlisted target (e.g., test, check, lint, typecheck)' };
  }

  let best = null;
  for (const target of targets) {
    const meta = MAKE_ALLOWED_TARGETS[target.toLowerCase()];
    if (!meta) {
      return { allowed: false, reason: `make target "${target}" is not in the allowlist` };
    }
    if (!best || (CATEGORY_PRIORITY[meta.category] || 0) > (CATEGORY_PRIORITY[best.category] || 0)) {
      best = meta;
    }
  }

  return { allowed: true, category: best.category, tool: best.tool };
}

function validateVitestOrJestCommand(tokens, cmd) {
  const args = tokens.slice(1);
  let hasVitestRun = false;
  let seenDoubleDash = false;

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '--') {
      seenDoubleDash = true;
      continue;
    }

    if (!seenDoubleDash && VITEST_JEST_DISALLOWED_SUBCOMMANDS.has(tok.toLowerCase())) {
      return { allowed: false, reason: `${cmd} subcommand "${tok}" is not allowed` };
    }

    const { name, hasValue, value } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (tok.startsWith('--')) {
      const canonical = canonicalizeLongFlag(name);
      if (VITEST_JEST_FORBIDDEN_CANONICAL_FLAGS.has(canonical)) {
        return { allowed: false, reason: `${cmd} flag "${name}" is not allowed` };
      }
    } else if (tok.startsWith('-') && tok.length > 1) {
      if (name === '-u' || tok.startsWith('-u')) {
        return { allowed: false, reason: `${cmd} flag "${name}" is not allowed` };
      }
      if (name === '-c' || tok.startsWith('-c')) {
        return { allowed: false, reason: `${cmd} flag "${name}" is not allowed` };
      }
      if (/^-[A-Za-z]{2,}$/.test(name)) {
        const letters = name.slice(1);
        if (letters.includes('c') || letters.includes('u')) {
          return { allowed: false, reason: `${cmd} combined short flag "${name}" is not allowed` };
        }
      }
    }

    if (cmd === 'vitest') {
      if (lowerName === '--no-run' || (lowerName === '--run' && hasValue && value.toLowerCase() === 'false')) {
        return { allowed: false, reason: 'vitest must run in non-watch mode' };
      }
      if (!seenDoubleDash && tok === 'run') {
        hasVitestRun = true;
      } else if (lowerName === '--run') {
        if (!hasValue && args[i + 1]?.toLowerCase() === 'false') {
          return { allowed: false, reason: 'vitest --run cannot be false' };
        }
        hasVitestRun = true;
      }
    }
  }

  if (cmd === 'vitest' && !hasVitestRun) {
    return { allowed: false, reason: 'vitest requires explicit "run" or "--run" to avoid interactive watch mode' };
  }

  return { allowed: true, category: 'test', tool: cmd };
}

function validatePkgManagerCommand(tokens, cmd, options = {}) {
  let idx = 1;
  while (idx < tokens.length && PKG_MANAGER_SAFE_QUIET_FLAGS.has(tokens[idx])) {
    idx += 1;
  }

  if (idx >= tokens.length) {
    return { allowed: false, reason: `${cmd} requires an allowlisted script or "test"` };
  }

  let category = null;
  let tool = null;
  let argStart = idx + 1;

  const sub = tokens[idx];
  if (sub === 'test' || (cmd === 'npm' && sub === 't')) {
    category = 'test';
    tool = `${cmd}-test`;
  } else if (sub === 'run') {
    if (idx + 1 >= tokens.length) {
      return { allowed: false, reason: `${cmd} run requires an allowlisted script name` };
    }
    const scriptMeta = classifyPackageScriptName(tokens[idx + 1]);
    if (!scriptMeta) {
      return { allowed: false, reason: `${cmd} run script "${tokens[idx + 1]}" is not in the allowlist` };
    }
    category = scriptMeta.category;
    tool = `${cmd}-${scriptMeta.scriptKind}`;
    argStart = idx + 2;
  } else if (cmd === 'pnpm' || cmd === 'yarn') {
    const scriptMeta = classifyPackageScriptName(sub);
    if (!scriptMeta) {
      return { allowed: false, reason: `${cmd} subcommand "${sub}" is not in the allowlist` };
    }
    category = scriptMeta.category;
    tool = `${cmd}-${scriptMeta.scriptKind}`;
  } else {
    return { allowed: false, reason: `${cmd} subcommand "${sub}" is not allowed` };
  }

  const args = tokens.slice(argStart);
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '--') {
      return { allowed: false, reason: `${cmd} does not allow "--" argument passthrough in auto-rewrite mode` };
    }

    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (PKG_MANAGER_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
      return { allowed: false, reason: `${cmd} flag "${name}" is not allowed` };
    }
    if (
      !tok.startsWith('--') &&
      (name === '-C' ||
        tok.startsWith('-C') ||
        name === '-c' ||
        tok.startsWith('-c') ||
        name === '-u' ||
        name === '-r' ||
        tok.startsWith('-r'))
    ) {
      return { allowed: false, reason: `${cmd} flag "${name}" is not allowed` };
    }

    const ws = extractFlagValue(args, i, '--workspace');
    if (ws.matched) {
      if (isUnsafePathValue(ws.value, options)) {
        return { allowed: false, reason: `${cmd} --workspace path is unsafe` };
      }
      if (ws.consumedNext) i += 1;
      continue;
    }
  }

  return { allowed: true, category, tool };
}

function validateCargoCommand(tokens, options = {}) {
  if (tokens.length < 2) {
    return { allowed: false, reason: 'cargo requires subcommand: test, check, clippy, or build' };
  }
  const sub = tokens[1];
  const meta = CARGO_ALLOWED_SUBCOMMANDS[sub];
  if (!meta) {
    return { allowed: false, reason: `cargo subcommand "${sub}" is not allowed` };
  }

  const args = tokens.slice(2);
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (CARGO_FORBIDDEN_LONG_FLAGS.has(lowerName) || (!tok.startsWith('--') && (name === '-Z' || tok.startsWith('-Z')))) {
      return { allowed: false, reason: `cargo flag "${name}" is not allowed` };
    }

    const manifest = extractFlagValue(args, i, '--manifest-path');
    if (manifest.matched) {
      if (isUnsafePathValue(manifest.value, options)) {
        return { allowed: false, reason: 'cargo --manifest-path must not point to a UNC/device path, traversal, or sensitive path' };
      }
      if (manifest.consumedNext) i += 1;
      continue;
    }
  }

  return { allowed: true, category: meta.category, tool: meta.tool };
}

function validateGoCommand(tokens) {
  if (tokens.length < 2) {
    return { allowed: false, reason: 'go requires subcommand: test, vet, or build' };
  }
  const sub = tokens[1];
  const meta = GO_ALLOWED_SUBCOMMANDS[sub];
  if (!meta) {
    return { allowed: false, reason: `go subcommand "${sub}" is not allowed` };
  }

  const args = tokens.slice(2);
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (!tok.startsWith('-') || tok === '-' || tok === '--') continue;

    const { name, hasValue, value } = splitFlagToken(tok);
    const stripped = name.replace(/^--?/, '').toLowerCase();

    if (
      GO_FORBIDDEN_FLAG_NAMES.has(stripped) ||
      stripped.includes('profile') ||
      /^test\.(?:trace|outputdir|gocoverdir|coverdir)$/.test(stripped)
    ) {
      return { allowed: false, reason: `go flag "${name}" is not allowed` };
    }

    if (stripped === 'mod') {
      const modVal = hasValue ? value : args[i + 1] ?? '';
      if (modVal.toLowerCase() !== 'readonly') {
        return { allowed: false, reason: `go -mod only allows "readonly", got "${modVal}"` };
      }
      if (!hasValue && i + 1 < args.length) i += 1;
    }
  }

  return { allowed: true, category: meta.category, tool: meta.tool };
}

function validateTscCommand(tokens, options = {}) {
  const args = tokens.slice(1);
  let hasNoEmit = false;

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok.startsWith('@') && tok.length > 1) {
      return { allowed: false, reason: 'tsc response files (@file) are not allowed' };
    }

    const { name, hasValue, value } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();
    const canonicalName = tok.startsWith('--') ? canonicalizeLongFlag(name) : '';

    if (
      TSC_FORBIDDEN_LONG_FLAGS.has(lowerName) ||
      (canonicalName && TSC_FORBIDDEN_LONG_FLAGS.has(canonicalName)) ||
      name === '-?' ||
      (!tok.startsWith('--') &&
        (name === '-b' ||
          name === '-d' ||
          name === '-w' ||
          name === '-i' ||
          (/^-[A-Za-z]{2,}$/.test(name) && /[bdwi]/.test(name.slice(1)))))
    ) {
      return { allowed: false, reason: `tsc flag "${name}" is not allowed` };
    }

    if (lowerName === '--noemit') {
      if (hasValue) {
        if (value.toLowerCase() !== 'true') {
          return { allowed: false, reason: 'tsc --noEmit must be true' };
        }
        hasNoEmit = true;
      } else if (args[i + 1]?.toLowerCase() === 'false') {
        return { allowed: false, reason: 'tsc --noEmit cannot be false' };
      } else {
        hasNoEmit = true;
      }
      continue;
    }

    const proj = extractFlagValue(args, i, '--project', '-p');
    if (proj.matched) {
      if (isUnsafePathValue(proj.value, options)) {
        return { allowed: false, reason: 'tsc project path must not point to a UNC/device path, traversal, or sensitive path' };
      }
      if (proj.consumedNext) i += 1;
      continue;
    }
  }

  if (!hasNoEmit) {
    return { allowed: false, reason: 'tsc must explicitly include --noEmit' };
  }

  return { allowed: true, category: 'typecheck', tool: 'tsc' };
}

function validateEslintCommand(tokens) {
  const args = tokens.slice(1);

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (!tok.startsWith('-') || tok === '-' || tok === '--') continue;

    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (tok.startsWith('--')) {
      if (ESLINT_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
        return { allowed: false, reason: `eslint flag "${name}" is not allowed` };
      }
      continue;
    }

    if (name === '-f' || tok.startsWith('-f') || name === '-c' || tok.startsWith('-c')) {
      return { allowed: false, reason: `eslint flag "${name}" is not allowed` };
    }
    if (/^-[A-Za-z]{2,}$/.test(name)) {
      const letters = name.slice(1);
      if (letters.includes('f') || letters.includes('c')) {
        return { allowed: false, reason: `eslint combined short flag "${name}" is not allowed` };
      }
    }
  }

  return { allowed: true, category: 'lint', tool: 'eslint' };
}

function validateRuffCommand(tokens) {
  if (tokens.length < 2 || tokens[1] !== 'check') {
    return { allowed: false, reason: 'ruff only allows the "check" subcommand' };
  }

  const args = tokens.slice(2);
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok.startsWith('@') && tok.length > 1) {
      return { allowed: false, reason: 'ruff response files (@file) are not allowed' };
    }
    if (!tok.startsWith('-') || tok === '-' || tok === '--') continue;

    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (tok.startsWith('--')) {
      if (RUFF_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
        return { allowed: false, reason: `ruff flag "${name}" is not allowed` };
      }
      continue;
    }

    if (name === '-c' || tok.startsWith('-c')) {
      return { allowed: false, reason: `ruff flag "${name}" is not allowed` };
    }
    if (/^-[A-Za-z]{2,}$/.test(name) && name.slice(1).includes('c')) {
      return { allowed: false, reason: `ruff combined short flag "${name}" is not allowed` };
    }
  }

  return { allowed: true, category: 'lint', tool: 'ruff' };
}

function validateBiomeCommand(tokens) {
  if (tokens.length < 2 || tokens[1] !== 'check') {
    return { allowed: false, reason: 'biome only allows the "check" subcommand' };
  }

  const args = tokens.slice(2);
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (!tok.startsWith('-') || tok === '-' || tok === '--') continue;

    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (tok.startsWith('--')) {
      if (BIOME_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
        return { allowed: false, reason: `biome flag "${name}" is not allowed` };
      }
      continue;
    }

    if (name === '-c' || tok.startsWith('-c')) {
      return { allowed: false, reason: `biome flag "${name}" is not allowed` };
    }
  }

  return { allowed: true, category: 'lint', tool: 'biome' };
}

function validateMypyCommand(tokens) {
  const args = tokens.slice(1);

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok.startsWith('@') && tok.length > 1) {
      return { allowed: false, reason: 'mypy response files (@file) are not allowed' };
    }
    if (!tok.startsWith('-') || tok === '-' || tok === '--') continue;

    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();

    if (tok.startsWith('--')) {
      if (MYPY_FORBIDDEN_LONG_FLAGS.has(lowerName)) {
        return { allowed: false, reason: `mypy flag "${name}" is not allowed` };
      }
      continue;
    }

    if (name === '-c' || tok.startsWith('-c')) {
      return { allowed: false, reason: `mypy flag "${name}" is not allowed` };
    }
    if (/^-[A-Za-z]{2,}$/.test(name) && name.slice(1).includes('c')) {
      return { allowed: false, reason: `mypy combined short flag "${name}" is not allowed` };
    }
  }

  return { allowed: true, category: 'typecheck', tool: 'mypy' };
}

function validateGitCommand(tokens, options = {}) {
  let idx = 1;

  while (idx < tokens.length && tokens[idx].startsWith('-')) {
    const tok = tokens[idx];
    if (GIT_SAFE_GLOBAL_FLAGS.has(tok)) {
      idx += 1;
      continue;
    }
    if (tok === '-C') {
      if (idx + 1 >= tokens.length) {
        return { allowed: false, reason: 'git -C requires a path argument' };
      }
      const targetDir = tokens[idx + 1];
      if (!targetDir || targetDir.startsWith('-') || isUnsafePathValue(targetDir, options)) {
        return { allowed: false, reason: 'git -C path must not point to a UNC/device path, traversal, or sensitive path' };
      }
      idx += 2;
      continue;
    }
    if (tok.startsWith('-C') && tok.length > 2) {
      const targetDir = tok.slice(2);
      if (targetDir.startsWith('=') || isUnsafePathValue(targetDir, options)) {
        return { allowed: false, reason: 'git -C path must not point to a UNC/device path, traversal, or sensitive path' };
      }
      idx += 1;
      continue;
    }
    return { allowed: false, reason: `git global flag "${tok}" is not allowed` };
  }

  if (idx >= tokens.length) {
    return { allowed: false, reason: 'git requires a read-only subcommand (status, diff, log, show)' };
  }

  const sub = tokens[idx];
  if (!GIT_ALLOWED_SUBCOMMANDS.has(sub)) {
    return { allowed: false, reason: `git subcommand "${sub}" is not allowed` };
  }

  let afterDoubleDash = false;
  for (let i = idx + 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (!afterDoubleDash && tok === '--') {
      afterDoubleDash = true;
      continue;
    }

    if (afterDoubleDash || !tok.startsWith('-')) {
      if (isUnsafePathValue(tok, options)) {
        return { allowed: false, reason: `git argument "${tok}" is unsafe` };
      }
      continue;
    }

    const { name } = splitFlagToken(tok);
    const lowerName = name.toLowerCase();
    if (
      GIT_FORBIDDEN_LONG_FLAGS.has(lowerName) ||
      (!tok.startsWith('--') && (name === '-c' || tok.startsWith('-c') || name === '-o' || tok.startsWith('-o')))
    ) {
      return { allowed: false, reason: `git flag "${name}" is not allowed` };
    }
  }

  return { allowed: true, category: 'git', tool: `git-${sub}` };
}

/**
 * Evaluate whether a pre-split token array satisfies SoberLoop's command folding allowlist.
 *
 * @param {string[]} tokens
 * @param {object} [options]
 * @returns {{ allowed: true, category: string, tool: string, tokens: string[], normalizedCommand: string } | { allowed: false, reason: string }}
 */
export function evaluateTokensAllowlist(tokens, options = {}) {
  if (!Array.isArray(tokens) || tokens.length === 0) {
    return { allowed: false, reason: 'command tokens must be a non-empty array' };
  }

  const cleanTokens = tokens.slice();

  for (const tok of cleanTokens) {
    if (typeof tok !== 'string') {
      return { allowed: false, reason: 'all command tokens must be strings' };
    }
    if (tok.includes('\r') || tok.includes('\n') || tok.includes('\0')) {
      return { allowed: false, reason: 'multiline tokens and NUL bytes are not allowed' };
    }
    if (CONTROL_CHAR_RE.test(tok)) {
      return { allowed: false, reason: 'control characters are not allowed in command tokens' };
    }
    if (DANGEROUS_UNICODE_RE.test(tok)) {
      return {
        allowed: false,
        reason: 'dangerous Unicode characters (smart quotes, Unicode dashes, zero-width/BiDi, or non-ASCII whitespace) are not allowed',
      };
    }
  }

  const rawHead = cleanTokens[0];
  if (!rawHead.trim()) {
    return { allowed: false, reason: 'empty command executable name' };
  }
  if (LEADING_ENV_ASSIGN_RE.test(rawHead) || rawHead.includes('=')) {
    return { allowed: false, reason: 'leading environment variable assignment is not allowed' };
  }

  if (typeof options?.rawCommandLine === 'string' && containsSensitiveOrProtectedToken(options.rawCommandLine, options)) {
    return { allowed: false, reason: 'command references a sensitive or protected path/token' };
  }

  for (const tok of cleanTokens) {
    if (containsSensitiveOrProtectedToken(tok, options)) {
      return { allowed: false, reason: 'command token references a sensitive or protected path/token' };
    }
  }

  const joined = cleanTokens.join(' ');
  if (containsSensitiveOrProtectedToken(joined, options)) {
    return { allowed: false, reason: 'command references a sensitive or protected path/token' };
  }

  if (hasPathTraversalInHead(rawHead)) {
    return { allowed: false, reason: 'command head must not contain path traversal, UNC path, or drive-relative executable' };
  }

  const cmd = extractCommandBasename(rawHead);
  if (!cmd) {
    return { allowed: false, reason: 'empty command executable name' };
  }

  const globalErr = checkGlobalForbiddenArgs(cleanTokens, cmd, options);
  if (globalErr) {
    return { allowed: false, reason: globalErr };
  }

  let verdict;
  if (PYTHON_BIN_RE.test(cmd)) {
    verdict = validatePythonCommand(cleanTokens, options);
  } else {
    switch (cmd) {
      case 'node':
        verdict = validateNodeCommand(cleanTokens, options);
        break;
      case 'pytest':
        verdict = validatePytestCommand(cleanTokens);
        break;
      case 'vitest':
      case 'jest':
        verdict = validateVitestOrJestCommand(cleanTokens, cmd);
        break;
      case 'npm':
      case 'pnpm':
      case 'yarn':
      case 'bun':
        verdict = validatePkgManagerCommand(cleanTokens, cmd, options);
        break;
      case 'uv':
      case 'poetry':
        verdict = validateUvOrPoetryCommand(cleanTokens, cmd, options);
        break;
      case 'make':
        verdict = validateMakeCommand(cleanTokens);
        break;
      case 'cargo':
        verdict = validateCargoCommand(cleanTokens, options);
        break;
      case 'go':
        verdict = validateGoCommand(cleanTokens);
        break;
      case 'tsc':
        verdict = validateTscCommand(cleanTokens, options);
        break;
      case 'eslint':
        verdict = validateEslintCommand(cleanTokens);
        break;
      case 'ruff':
        verdict = validateRuffCommand(cleanTokens);
        break;
      case 'biome':
        verdict = validateBiomeCommand(cleanTokens);
        break;
      case 'mypy':
        verdict = validateMypyCommand(cleanTokens);
        break;
      case 'git':
        verdict = validateGitCommand(cleanTokens, options);
        break;
      default:
        return { allowed: false, reason: `command "${cmd}" is not in the allowlist` };
    }
  }

  if (!verdict.allowed) {
    return verdict;
  }

  return {
    allowed: true,
    category: verdict.category,
    tool: verdict.tool,
    tokens: cleanTokens,
    normalizedCommand: formatNormalizedCommand(cleanTokens),
  };
}

/**
 * Evaluate whether a single shell command satisfies SoberLoop's command folding allowlist.
 *
 * @param {string} commandLine
 * @param {object} [options]
 * @returns {{ allowed: true, category: string, tool: string, tokens: string[], normalizedCommand: string } | { allowed: false, reason: string }}
 */
export function evaluateCommandAllowlist(commandLine, options = {}) {
  const tokenized = tokenizeSingleCommand(commandLine);
  if (!tokenized.ok) {
    return { allowed: false, reason: tokenized.reason };
  }

  return evaluateTokensAllowlist(tokenized.tokens, {
    ...options,
    rawCommandLine: commandLine,
  });
}

/**
 * Check whether tokens can be safely rewritten and passed through Windows PowerShell 5.1
 * native command argument parsing without silent corruption or quote breakout.
 * Rejects empty tokens, embedded double quotes `"`, trailing backslashes `\`,
 * control characters, newlines, NUL bytes, and dangerous Unicode characters.
 *
 * @param {string[]} tokens
 * @returns {boolean}
 */
export function isPowerShellRewriteSafeTokens(tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) {
    return false;
  }

  for (const tok of tokens) {
    if (typeof tok !== 'string' || tok.length === 0) {
      return false;
    }
    if (tok.includes('\r') || tok.includes('\n') || tok.includes('\0') || CONTROL_CHAR_RE.test(tok)) {
      return false;
    }
    if (DANGEROUS_UNICODE_RE.test(tok)) {
      return false;
    }
    if (tok.includes('"')) {
      return false;
    }
    if (tok.endsWith('\\')) {
      return false;
    }
  }

  return true;
}

/**
 * Check whether tokens can be safely rewritten for POSIX shells (bash/zsh/sh) using
 * single-quote literal escaping (`'...'` with internal `'` replaced by `'\''`).
 * Double quotes `"` and trailing backslashes `\` are completely literal and safe in POSIX
 * single-quoted strings; only NUL bytes, newlines, control chars, and dangerous Unicode are rejected.
 *
 * @param {string[]} tokens
 * @returns {boolean}
 */
export function isPosixRewriteSafeTokens(tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) {
    return false;
  }

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (typeof tok !== 'string') {
      return false;
    }
    if (i === 0 && tok.trim().length === 0) {
      return false;
    }
    if (tok.includes('\r') || tok.includes('\n') || tok.includes('\0') || CONTROL_CHAR_RE.test(tok)) {
      return false;
    }
    if (DANGEROUS_UNICODE_RE.test(tok)) {
      return false;
    }
  }

  return true;
}

/**
 * Quote a literal string for PowerShell single-quoted argument safety.
 * Rejects control characters, newlines, NUL bytes, and dangerous Unicode characters fail-closed.
 *
 * @param {string} value
 * @returns {string}
 */
export function psQuote(value) {
  const str = String(value ?? '');
  if (str.includes('\r') || str.includes('\n') || str.includes('\0') || CONTROL_CHAR_RE.test(str)) {
    throw new Error('PowerShell literal argument must not contain control characters, newlines, or NUL bytes');
  }
  if (DANGEROUS_UNICODE_RE.test(str)) {
    throw new Error('PowerShell literal argument must not contain dangerous Unicode characters');
  }
  return `'${str.replace(/'/g, "''")}'`;
}

/**
 * Quote a literal string for POSIX shells (bash/zsh/sh) using standard single-quote escaping:
 * wraps in `'...'` and replaces each internal `'` with `'\''`.
 * Rejects control characters, newlines, NUL bytes, and dangerous Unicode characters fail-closed.
 *
 * @param {string} value
 * @returns {string}
 */
export function shQuote(value) {
  const str = String(value ?? '');
  if (str.includes('\r') || str.includes('\n') || str.includes('\0') || CONTROL_CHAR_RE.test(str)) {
    throw new Error('POSIX literal argument must not contain control characters, newlines, or NUL bytes');
  }
  if (DANGEROUS_UNICODE_RE.test(str)) {
    throw new Error('POSIX literal argument must not contain dangerous Unicode characters');
  }
  return `'${str.replace(/'/g, "'\\''")}'`;
}

function isStrictAbsoluteWrapperPath(wrapperAbsPath, allowQuotesAndTrailingSlash = false) {
  if (typeof wrapperAbsPath !== 'string' || !wrapperAbsPath.trim()) return false;
  if (CONTROL_CHAR_RE.test(wrapperAbsPath) || /[\r\n\0$`%]/.test(wrapperAbsPath)) return false;
  if (!allowQuotesAndTrailingSlash && (wrapperAbsPath.includes('"') || wrapperAbsPath.endsWith('\\'))) return false;
  if (DANGEROUS_UNICODE_RE.test(wrapperAbsPath)) return false;
  if (UNC_OR_DEVICE_PATH_RE.test(wrapperAbsPath)) return false;
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(wrapperAbsPath)) return false;
  const winDriveAbs = /^[A-Za-z]:[\\/]/.test(wrapperAbsPath);
  const posixAbs = wrapperAbsPath.startsWith('/');
  return winDriveAbs || (posixAbs && isAbsolute(wrapperAbsPath));
}

function formatMetaArgs(metaArgs, quoteFn, enforcePowerShellValueRules) {
  if (!Array.isArray(metaArgs)) {
    throw new Error('metaArgs must be an array');
  }

  const formattedMeta = [];
  for (let i = 0; i < metaArgs.length; i += 1) {
    const raw = metaArgs[i];
    if (typeof raw !== 'string' || !raw) {
      throw new Error('metaArgs entries must be non-empty strings');
    }
    if (raw.includes('\r') || raw.includes('\n') || raw.includes('\0') || CONTROL_CHAR_RE.test(raw) || DANGEROUS_UNICODE_RE.test(raw)) {
      throw new Error('metaArgs entries must not contain control or dangerous Unicode characters');
    }

    const eqIdx = raw.indexOf('=');
    if (eqIdx !== -1) {
      const flag = raw.slice(0, eqIdx);
      const val = raw.slice(eqIdx + 1);
      if (!ALLOWED_META_FLAGS.has(flag)) {
        throw new Error(`forbidden meta flag "${flag}"`);
      }
      if (!val || (enforcePowerShellValueRules && (val.includes('"') || val.endsWith('\\')))) {
        throw new Error(`meta flag "${flag}" value is not rewrite-safe`);
      }
      formattedMeta.push(flag, quoteFn(val));
      continue;
    }

    if (!ALLOWED_META_FLAGS.has(raw)) {
      throw new Error(`forbidden meta flag "${raw}"`);
    }
    if (i + 1 >= metaArgs.length || typeof metaArgs[i + 1] !== 'string') {
      throw new Error(`meta flag "${raw}" requires a string value`);
    }
    const nextVal = metaArgs[i + 1];
    if (!nextVal || (enforcePowerShellValueRules && (nextVal.includes('"') || nextVal.endsWith('\\')))) {
      throw new Error(`meta flag "${raw}" value is not rewrite-safe`);
    }
    formattedMeta.push(raw, quoteFn(nextVal));
    i += 1;
  }

  return formattedMeta;
}

/**
 * Format a safe PowerShell command invoking the SoberLoop wrapper with strict literal quoting.
 *
 * Output shape:
 *   node '<wrapperAbsPath>' [--cid '<id>'] [--data-dir '<dir>'] -- '<tok0>' '<tok1>' ...
 *
 * @param {string} wrapperAbsPath
 * @param {string[]} [metaArgs]
 * @param {string[]} [originalTokens]
 * @returns {string}
 */
export function formatPowerShellRewrittenCommand(wrapperAbsPath, metaArgs = [], originalTokens = []) {
  if (!isStrictAbsoluteWrapperPath(wrapperAbsPath, false)) {
    throw new Error('wrapperAbsPath must be a clean absolute path without variables, traversal, dangerous Unicode, or control chars');
  }
  if (!Array.isArray(originalTokens) || originalTokens.length === 0) {
    throw new Error('originalTokens must be a non-empty array');
  }
  if (!isPowerShellRewriteSafeTokens(originalTokens)) {
    throw new Error('originalTokens contain PowerShell-unsafe characters (double quotes, trailing backslash, control chars, or dangerous Unicode)');
  }

  const formattedMeta = formatMetaArgs(metaArgs, psQuote, true);
  const quotedTokens = originalTokens.map((tok) => psQuote(tok));
  return ['node', psQuote(wrapperAbsPath), ...formattedMeta, '--', ...quotedTokens].join(' ');
}

/**
 * Format a safe POSIX shell command (bash/zsh/sh) invoking the SoberLoop wrapper with standard
 * single-quote escaping (`'\''` for internal single quotes).
 *
 * @param {string} wrapperAbsPath
 * @param {string[]} [metaArgs]
 * @param {string[]} [originalTokens]
 * @returns {string}
 */
export function formatPosixRewrittenCommand(wrapperAbsPath, metaArgs = [], originalTokens = []) {
  if (!isStrictAbsoluteWrapperPath(wrapperAbsPath, false)) {
    throw new Error('wrapperAbsPath must be a clean absolute path without variables, traversal, dangerous Unicode, or control chars');
  }
  if (!Array.isArray(originalTokens) || originalTokens.length === 0) {
    throw new Error('originalTokens must be a non-empty array');
  }
  if (!isPosixRewriteSafeTokens(originalTokens)) {
    throw new Error('originalTokens contain POSIX-unsafe characters (control chars, newlines, NUL bytes, or dangerous Unicode)');
  }

  const formattedMeta = formatMetaArgs(metaArgs, shQuote, false);
  const quotedTokens = originalTokens.map((tok) => shQuote(tok));
  return ['node', shQuote(wrapperAbsPath), ...formattedMeta, '--', ...quotedTokens].join(' ');
}

/**
 * Shell-aware safe command rewriter dispatcher.
 * Supports `powershell` (pwsh/ps5/ps7) and `posix` (bash/zsh/sh/dash/ksh/git-bash).
 * Returns `{ ok: false, reason: 'unsupported-shell' }` for `cmd` or any unknown shell
 * so callers pass the command through untouched.
 *
 * @param {string} shellFlavor
 * @param {string} wrapperAbsPath
 * @param {string[]} [metaArgs]
 * @param {string[]} [originalTokens]
 * @returns {{ ok: true, shell: 'powershell' | 'posix', command: string } | { ok: false, reason: string }}
 */
export function formatRewrittenCommand(shellFlavor, wrapperAbsPath, metaArgs = [], originalTokens = []) {
  const normalizedFlavor =
    typeof shellFlavor === 'string'
      ? SHELL_FLAVOR_MAP[shellFlavor.trim().toLowerCase()] || null
      : null;

  if (!normalizedFlavor) {
    return { ok: false, reason: 'unsupported-shell' };
  }

  try {
    if (normalizedFlavor === 'powershell') {
      const command = formatPowerShellRewrittenCommand(wrapperAbsPath, metaArgs, originalTokens);
      return { ok: true, shell: 'powershell', command };
    }
    const command = formatPosixRewrittenCommand(wrapperAbsPath, metaArgs, originalTokens);
    return { ok: true, shell: 'posix', command };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

function parseVerificationSegments(commandLine) {
  const clauses = [];
  const operators = [];
  let current = '';
  let quote = null;
  let sawNewlineAfterClause = false;
  const len = commandLine.length;

  const flushCurrent = () => {
    const trimmed = current.trim();
    current = '';
    return trimmed;
  };

  for (let i = 0; i < len; i += 1) {
    const ch = commandLine[i];

    if (quote === "'") {
      current += ch;
      if (ch === "'") {
        if (i + 1 < len && commandLine[i + 1] === "'") {
          current += commandLine[i + 1];
          i += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }

    if (quote === '"') {
      current += ch;
      if (ch === '\\' && i + 1 < len && commandLine[i + 1] === '"') {
        current += commandLine[i + 1];
        i += 1;
      } else if (ch === '"') {
        quote = null;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      if (sawNewlineAfterClause) {
        return { ok: false, reason: 'exit-code-masking: newline command separator is not allowed; use "&&"' };
      }
      quote = ch;
      current += ch;
      continue;
    }

    // Unquoted shell/PowerShell comment (# at start or after whitespace)
    if (ch === '#' && (i === 0 || /\s/.test(commandLine[i - 1]))) {
      while (i < len && commandLine[i] !== '\n' && commandLine[i] !== '\r') {
        i += 1;
      }
      if (i < len) {
        i -= 1;
      }
      continue;
    }

    // Reject logical OR `||` (masks failure exit code)
    if (ch === '|' && commandLine[i + 1] === '|') {
      return { ok: false, reason: 'exit-code-masking: logical-or operator "||" is not allowed' };
    }

    // Reject pipeline `|` (masks upstream exit code)
    if (ch === '|') {
      return { ok: false, reason: 'exit-code-masking: pipeline operator "|" is not allowed' };
    }

    // Output redirection: strictly forbid all redirections except standalone `2>&1`
    if (ch === '>') {
      const prevChar = i > 0 ? commandLine[i - 1] : '';
      const beforePrev = i > 1 ? commandLine[i - 2] : '';
      const isPure2To1 =
        prevChar === '2' &&
        (i === 1 || /\s/.test(beforePrev)) &&
        commandLine[i + 1] === '&' &&
        commandLine[i + 2] === '1' &&
        (i + 3 >= len || /[\s&]/.test(commandLine[i + 3]));
      if (!isPure2To1) {
        return {
          ok: false,
          reason: 'output-redirection-not-allowed: stdout/stderr redirection is forbidden (only "2>&1" is permitted)',
        };
      }
      current += '>&1';
      i += 2;
      continue;
    }

    // Semicolon `;` is parsed here and restricted in `isVerificationCommandLine` strictly
    // to preceding safe env-setup or same-project `cd`/`Set-Location` clauses (Windows PowerShell).
    if (ch === ';') {
      if (sawNewlineAfterClause) {
        return { ok: false, reason: 'exit-code-masking: newline command separator is not allowed; use "&&"' };
      }
      const seg = flushCurrent();
      if (!seg) {
        return { ok: false, reason: 'empty clause before ";"' };
      }
      clauses.push(seg);
      operators.push(';');
      continue;
    }

    // Logical AND `&&`
    if (ch === '&' && commandLine[i + 1] === '&') {
      if (sawNewlineAfterClause) {
        return { ok: false, reason: 'exit-code-masking: newline command separator is not allowed; use "&&"' };
      }
      const seg = flushCurrent();
      if (!seg) {
        return { ok: false, reason: 'empty clause before "&&"' };
      }
      clauses.push(seg);
      operators.push('&&');
      i += 1;
      continue;
    }

    // Single `&`: allow only PowerShell leading call operator (`& cmd`)
    if (ch === '&') {
      const isLeadingCallOp = current.trim().length === 0;
      if (!isLeadingCallOp) {
        return { ok: false, reason: 'exit-code-masking: background/unconditional "&" operator is not allowed' };
      }
      if (sawNewlineAfterClause) {
        return { ok: false, reason: 'exit-code-masking: newline command separator is not allowed; use "&&"' };
      }
      current += ch;
      continue;
    }

    // Newline separators: forbid chaining multiple commands across lines (acts like `;`)
    if (ch === '\n' || ch === '\r') {
      const seg = flushCurrent();
      if (seg) {
        clauses.push(seg);
        sawNewlineAfterClause = true;
      }
      continue;
    }

    if (sawNewlineAfterClause && ch !== ' ' && ch !== '\t') {
      return { ok: false, reason: 'exit-code-masking: newline command separator is not allowed; use "&&"' };
    }

    current += ch;
  }

  if (quote !== null) {
    return { ok: false, reason: 'unclosed quote' };
  }

  const tail = flushCurrent();
  if (tail) {
    if (sawNewlineAfterClause) {
      return { ok: false, reason: 'exit-code-masking: newline command separator is not allowed; use "&&"' };
    }
    clauses.push(tail);
  } else if (operators.length > 0 && (operators[operators.length - 1] === '&&' || operators[operators.length - 1] === ';')) {
    return { ok: false, reason: `trailing "${operators[operators.length - 1]}" without command` };
  }

  while (operators.length >= clauses.length && operators.length > 0) {
    operators.pop();
  }

  if (clauses.length === 0) {
    return { ok: false, reason: 'no substantive clauses' };
  }

  return { ok: true, clauses, operators };
}

function looseTokenizeClause(clause) {
  const tokens = [];
  let current = '';
  let inToken = false;
  let quote = null;

  for (let i = 0; i < clause.length; i += 1) {
    const ch = clause[i];
    if (quote === "'") {
      if (ch === "'") {
        if (clause[i + 1] === "'") {
          current += "'";
          i += 1;
        } else {
          quote = null;
        }
      } else {
        current += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && clause[i + 1] === '"') {
        current += '"';
        i += 1;
      } else if (ch === '"') {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      if (inToken) {
        tokens.push(current);
        current = '';
        inToken = false;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }
    current += ch;
    inToken = true;
  }

  if (inToken) {
    tokens.push(current);
  }
  return tokens;
}

const FORBIDDEN_CD_TARGET_RE = /[$%`*?[\](){};|&<>]/;
const VALID_WINDOWS_DRIVE_ROOT_RE = /^[A-Za-z]:[\\/][^:]*$/;
const FORBIDDEN_ENV_VALUE_RE = /[()[\]{}$`;|&<>\r\n\0]|::/;

function isSafeLiteralEnvValue(val) {
  if (typeof val !== 'string') return false;
  return !FORBIDDEN_ENV_VALUE_RE.test(val);
}

function tryCanonicalRealDir(dirPath) {
  if (typeof dirPath !== 'string' || !dirPath.trim()) return '';
  const nearest = resolveNearestRealPath(dirPath.trim());
  const resolved = nearest.ok && nearest.realPath ? nearest.realPath : resolve(dirPath.trim());
  const posix = resolved.replace(/\\/g, '/').replace(/\/+$/, '');
  return process.platform === 'win32' ? posix.toLowerCase() : posix;
}

/**
 * Strictly parse a `cd`/`Set-Location`/`sl`/`chdir`/`pushd` clause.
 * Returns `{ isCd: false }` for non-cd commands.
 * For cd commands, allows ONLY a single clean path target (optionally preceded by
 * `-Path` / `-LiteralPath` / `--`, including `-Path:<val>` / `-LiteralPath:<val>`),
 * rejecting any unknown flag, extra argument, empty target, `-`, provider prefix (`::`),
 * UNC/device path, tilde, drive-relative path, or shell metacharacters.
 */
function parseStrictCdClause(tokens, options = {}) {
  if (!Array.isArray(tokens) || tokens.length === 0) {
    return { isCd: false, allowed: false, resolvedDir: '' };
  }
  const startIdx = tokens[0] === '&' && tokens.length > 1 ? 1 : 0;
  const head = extractCommandBasename(tokens[startIdx]);
  if (!CD_COMMANDS.has(head)) {
    return { isCd: false, allowed: false, resolvedDir: '' };
  }

  const rest = tokens.slice(startIdx + 1);
  if (rest.length === 0) {
    return { isCd: true, allowed: false, resolvedDir: '' };
  }

  let target = '';
  let idx = 0;
  const first = rest[0];
  const lowerFirst = first.toLowerCase();

  if (first === '--') {
    if (rest.length !== 2) return { isCd: true, allowed: false, resolvedDir: '' };
    target = rest[1];
  } else if (lowerFirst === '-path' || lowerFirst === '-literalpath') {
    if (rest.length !== 2) return { isCd: true, allowed: false, resolvedDir: '' };
    target = rest[1];
  } else if (lowerFirst.startsWith('-path:') || lowerFirst.startsWith('-literalpath:')) {
    if (rest.length !== 1) return { isCd: true, allowed: false, resolvedDir: '' };
    const colonIdx = first.indexOf(':');
    target = first.slice(colonIdx + 1);
  } else if (first.startsWith('-')) {
    // Reject all other flags (e.g. `-P`, `-L`, `-ErrorAction`, `-Lit:`, bare `-`)
    return { isCd: true, allowed: false, resolvedDir: '' };
  } else {
    if (rest.length !== 1) return { isCd: true, allowed: false, resolvedDir: '' };
    target = first;
  }

  const cleaned = typeof target === 'string' ? target.trim() : '';
  if (!cleaned || cleaned === '-') {
    return { isCd: true, allowed: false, resolvedDir: '' };
  }
  if (
    cleaned.startsWith('~') ||
    UNC_OR_DEVICE_PATH_RE.test(cleaned) ||
    (cleaned.includes(':') && !VALID_WINDOWS_DRIVE_ROOT_RE.test(cleaned)) ||
    FORBIDDEN_CD_TARGET_RE.test(cleaned)
  ) {
    return { isCd: true, allowed: false, resolvedDir: '' };
  }

  const baseCwd =
    typeof options?.cwd === 'string' && options.cwd.trim()
      ? options.cwd.trim()
      : typeof options?.projectRoot === 'string' && options.projectRoot.trim()
        ? options.projectRoot.trim()
        : '';

  if (cleaned === '.' || cleaned === './' || cleaned === '.\\') {
    return { isCd: true, allowed: true, resolvedDir: baseCwd };
  }

  const projectRoot = typeof options?.projectRoot === 'string' ? options.projectRoot.trim() : '';
  if (!projectRoot) {
    return { isCd: true, allowed: false, resolvedDir: '' };
  }

  const candidateAbs = isAbsolute(cleaned)
    ? resolve(cleaned)
    : resolve(baseCwd || projectRoot, cleaned);
  const canonRoot = tryCanonicalRealDir(projectRoot);
  const canonTarget = tryCanonicalRealDir(candidateAbs);
  if (!canonRoot || !canonTarget) {
    return { isCd: true, allowed: false, resolvedDir: '' };
  }
  if (canonTarget === canonRoot || canonTarget.startsWith(`${canonRoot}/`)) {
    return { isCd: true, allowed: true, resolvedDir: candidateAbs };
  }
  return { isCd: true, allowed: false, resolvedDir: '' };
}

function isCrossDirChangeClause(tokens, options = {}) {
  const parsed = parseStrictCdClause(tokens, options);
  return parsed.isCd && !parsed.allowed;
}

function isNoOpSameDirCdClause(tokens, options = {}) {
  const parsed = parseStrictCdClause(tokens, options);
  return parsed.isCd && parsed.allowed;
}

function isSafeVerificationEnvVarName(rawName) {
  if (typeof rawName !== 'string' || !rawName) return false;
  const upper = rawName.toUpperCase();
  if (SAFE_VERIFICATION_ENV_VARS.has(upper)) return true;
  if (/^LC_[A-Z0-9_]+$/.test(upper)) return true;
  return false;
}

function inspectLeadingEnvAssignments(rawTokens) {
  if (!Array.isArray(rawTokens)) return null;
  for (let i = 0; i < rawTokens.length; i += 1) {
    const tok = rawTokens[i];
    if (tok === '2>&1' || tok === '&') {
      continue;
    }
    const psEnvMatch = /^\$env:([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$/i.exec(tok);
    if (psEnvMatch) {
      if (!isSafeVerificationEnvVarName(psEnvMatch[1])) {
        return 'unsafe-env-override';
      }
      if (psEnvMatch[2] !== undefined && !isSafeLiteralEnvValue(psEnvMatch[2])) {
        return 'unsafe-env-override';
      }
      continue;
    }
    const assignMatch = /^(?:env:)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/i.exec(tok);
    if (assignMatch) {
      if (!isSafeVerificationEnvVarName(assignMatch[1]) || !isSafeLiteralEnvValue(assignMatch[2])) {
        return 'unsafe-env-override';
      }
      continue;
    }
    if (/^\$env:/i.test(tok) || LEADING_ENV_ASSIGN_RE.test(tok)) {
      return 'unsafe-env-override';
    }
    break;
  }
  return null;
}

function classifyLeadingEnvSetupClause(tokens, options = {}) {
  if (!Array.isArray(tokens) || tokens.length === 0) return 'not-env';

  if (tokens.length === 1) {
    const psSingle = /^\$env:([A-Za-z_][A-Za-z0-9_]*)=(.*)$/i.exec(tokens[0]);
    if (psSingle) {
      if (!isSafeVerificationEnvVarName(psSingle[1]) || !isSafeLiteralEnvValue(psSingle[2])) {
        return 'unsafe';
      }
      return 'allowed';
    }
    const assignSingle = /^(?:env:)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/i.exec(tokens[0]);
    if (assignSingle) {
      if (!isSafeVerificationEnvVarName(assignSingle[1]) || !isSafeLiteralEnvValue(assignSingle[2])) {
        return 'unsafe';
      }
      return 'allowed';
    }
  }
  if (tokens.length === 2) {
    const psAsymRight = /^\$env:([A-Za-z_][A-Za-z0-9_]*)=$/i.exec(tokens[0]);
    if (psAsymRight) {
      if (!isSafeVerificationEnvVarName(psAsymRight[1]) || !isSafeLiteralEnvValue(tokens[1])) {
        return 'unsafe';
      }
      return 'allowed';
    }
    const psAsymLeft = /^\$env:([A-Za-z_][A-Za-z0-9_]*)$/i.exec(tokens[0]);
    if (psAsymLeft && tokens[1].startsWith('=')) {
      if (!isSafeVerificationEnvVarName(psAsymLeft[1]) || !isSafeLiteralEnvValue(tokens[1].slice(1))) {
        return 'unsafe';
      }
      return 'allowed';
    }
  }
  if (tokens.length === 3 && tokens[1] === '=') {
    const psName = /^\$env:([A-Za-z_][A-Za-z0-9_]*)$/i.exec(tokens[0]);
    if (psName) {
      if (!isSafeVerificationEnvVarName(psName[1]) || !isSafeLiteralEnvValue(tokens[2])) {
        return 'unsafe';
      }
      return 'allowed';
    }
  }

  const startIdx = tokens[0] === '&' && tokens[1] ? 1 : 0;
  const head = extractCommandBasename(tokens[startIdx]);
  if ((head === 'export' || head === 'set') && tokens.length >= startIdx + 2) {
    const args = tokens.slice(startIdx + 1);
    let sawAssign = false;
    for (const arg of args) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(arg);
      if (!m) {
        return 'not-env';
      }
      sawAssign = true;
      if (!isSafeVerificationEnvVarName(m[1]) || !isSafeLiteralEnvValue(m[2])) {
        return 'unsafe';
      }
    }
    if (sawAssign) {
      return 'allowed';
    }
  }

  if (isNoOpSameDirCdClause(tokens, options)) {
    return 'allowed';
  }

  return 'not-env';
}

const VITEST_JEST_VALUE_FLAGS = new Set([
  '-t',
  '--testnamepattern',
  '--testpathpattern',
  '--filter',
  '--reporter',
  '--reporters',
  '--environment',
  '--pool',
  '--root',
  '--dir',
  '--config',
  '--timeout',
  '--maxworkers',
  '--workers',
  '--shard',
]);

function findDisallowedVitestJestSubcommand(tokens) {
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === '--') break;
    if (tok.startsWith('-') && tok !== '-') {
      const { name, hasValue } = splitFlagToken(tok);
      const lookup = tok.startsWith('--') ? canonicalizeLongFlag(name) : name;
      if (!hasValue && VITEST_JEST_VALUE_FLAGS.has(lookup)) {
        if (i + 1 < tokens.length) i += 1;
      }
      continue;
    }
    const lowerTok = tok.toLowerCase();
    if (VITEST_JEST_DISALLOWED_SUBCOMMANDS.has(lowerTok)) {
      return tok;
    }
  }
  return null;
}

function findDisallowedVerificationFlag(tokens, cmd) {
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (isMetaOrDryRunFlag(tok, cmd)) {
      return `meta-or-dry-run-flag: ${tok}`;
    }

    if (tok.startsWith('--')) {
      const { name } = splitFlagToken(tok);
      const canonical = canonicalizeLongFlag(name);
      if (WATCH_MODE_CANONICAL_LONG_FLAGS.has(canonical)) {
        return `interactive-watch-mode-not-allowed: ${tok}`;
      }
    } else if (tok === '-w') {
      return 'interactive-watch-mode-not-allowed: -w';
    }
  }

  if (cmd === 'cargo') {
    const ddIdx = tokens.indexOf('--');
    if (ddIdx !== -1) {
      for (let i = ddIdx + 1; i < tokens.length; i += 1) {
        if (tokens[i] === '--list') {
          return 'meta-or-dry-run-flag: --list';
        }
      }
    }
  }

  if (cmd === 'go' && tokens[1] === 'test') {
    for (let i = 2; i < tokens.length; i += 1) {
      const tok = tokens[i];
      const { name } = splitFlagToken(tok);
      const stripped = name.replace(/^--?/, '').toLowerCase();
      if (stripped === 'list' || stripped === 'c') {
        return `meta-or-dry-run-flag: ${tok}`;
      }
    }
  }

  if (cmd === 'make') {
    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === '-n' || tok === '-q' || tok === '--question') {
        return `meta-or-dry-run-flag: ${tok}`;
      }
    }
  }

  return null;
}

function isOutsideDirValue(val) {
  if (!val) return false;
  const cleaned = val.trim();
  if (!cleaned || cleaned === '.' || cleaned === './' || cleaned === '.\\') return false;
  return true;
}

function hasCrossDirToolFlag(tokens, cmd) {
  if (
    cmd === 'make' ||
    cmd === 'pnpm' ||
    cmd === 'npm' ||
    cmd === 'yarn' ||
    cmd === 'bun' ||
    cmd === 'uv' ||
    cmd === 'poetry'
  ) {
    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === '--') break;
      const checkC = extractFlagValue(tokens, i, '--directory', '-C');
      if (checkC.matched && isOutsideDirValue(checkC.value)) return true;
      const checkDir = extractFlagValue(tokens, i, '--dir');
      if (checkDir.matched && isOutsideDirValue(checkDir.value)) return true;
      const checkPrefix = extractFlagValue(tokens, i, '--prefix');
      if (checkPrefix.matched && isOutsideDirValue(checkPrefix.value)) return true;
      const checkCwd = extractFlagValue(tokens, i, '--cwd');
      if (checkCwd.matched && isOutsideDirValue(checkCwd.value)) return true;
      if (cmd === 'uv') {
        const checkProj = extractFlagValue(tokens, i, '--project');
        if (checkProj.matched && isOutsideDirValue(checkProj.value)) return true;
      }
    }
  }

  return false;
}

function normalizePathForContainment(rawPath) {
  const cleaned = String(rawPath || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/\/{2,}/g, '/')
    .replace(/\/+$/, '');
  const isWinLike = process.platform === 'win32' || /^[A-Za-z]:(?:\/|$)/.test(cleaned);
  return isWinLike ? cleaned.toLowerCase() : cleaned;
}

function isPositionalPathOutsideRepo(rawToken, repoRoot = '') {
  if (typeof rawToken !== 'string') return false;
  const trimmed = rawToken.trim();
  if (!trimmed || trimmed === '.' || trimmed === './' || trimmed === '.\\') return false;

  // Strip pytest nodeid suffix (`path/to/test.py::TestCls::test_fn`) before path checks
  const filePart = trimmed.includes('::') ? trimmed.split('::')[0] : trimmed;
  if (!filePart) return false;

  if (PATH_TRAVERSAL_SEG_RE.test(filePart)) return true;
  if (UNC_OR_DEVICE_PATH_RE.test(filePart)) return true;
  if (FILE_PROTOCOL_RE.test(filePart)) return true;
  if (/^[A-Za-z]:(?![\\/])/.test(filePart)) return true;
  if (filePart === '~' || filePart.startsWith('~/') || filePart.startsWith('~\\')) return true;

  const isAbsPath =
    filePart.startsWith('/') || filePart.startsWith('\\') || /^[A-Za-z]:[\\/]/.test(filePart);
  if (!isAbsPath) return false;

  if (typeof repoRoot !== 'string' || !repoRoot.trim()) {
    return true;
  }

  const normRoot = normalizePathForContainment(repoRoot);
  const normTarget = normalizePathForContainment(filePart);
  if (!normRoot) return true;
  if (normTarget === normRoot || normTarget.startsWith(`${normRoot}/`)) {
    return false;
  }
  return true;
}

function findCrossDirPositionalOrFlagPath(tokens, cmd, options = {}) {
  const repoRoot =
    typeof options?.projectRoot === 'string' && options.projectRoot.trim()
      ? options.projectRoot.trim()
      : typeof options?.cwd === 'string' && options.cwd.trim()
        ? options.cwd.trim()
        : '';

  let afterDoubleDash = false;
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (!afterDoubleDash && tok === '--') {
      afterDoubleDash = true;
      continue;
    }

    if (!afterDoubleDash && tok.startsWith('-') && tok !== '-') {
      const { name, hasValue, value } = splitFlagToken(tok);
      const lowerName = name.toLowerCase();

      if (hasValue) {
        if (
          PATH_VALUE_LONG_FLAGS.has(lowerName) ||
          (cmd === 'tsc' && name === '-p') ||
          name === '-c' ||
          name === '-C'
        ) {
          if (isPositionalPathOutsideRepo(value, repoRoot)) {
            return `cross-directory-path-not-allowed: ${tok}`;
          }
        }
        continue;
      }

      if (
        (NON_PATH_PATTERN_VALUE_FLAGS.has(lowerName) &&
          !(cmd === 'vitest' && (lowerName === '--run' || lowerName === '-run'))) ||
        (cmd === 'cargo' && name === '-p')
      ) {
        // Next token is a filter pattern / count / crate name, not a filesystem path
        if (i + 1 < tokens.length) i += 1;
        continue;
      }

      if (
        PATH_VALUE_LONG_FLAGS.has(lowerName) ||
        (cmd === 'tsc' && name === '-p') ||
        name === '-c' ||
        name === '-C'
      ) {
        if (i + 1 < tokens.length && isPositionalPathOutsideRepo(tokens[i + 1], repoRoot)) {
          return `cross-directory-path-not-allowed: ${tokens[i + 1]}`;
        }
        if (i + 1 < tokens.length) i += 1;
        continue;
      }

      continue;
    }

    if (isPositionalPathOutsideRepo(tok, repoRoot)) {
      return `cross-directory-test-path-not-allowed: ${tok}`;
    }
  }

  return null;
}

function stripLeadingEnvAndCallOp(rawTokens) {
  const tokens = rawTokens.filter((t) => t !== '2>&1');
  while (tokens.length > 0) {
    const first = tokens[0];
    if (first === '&') {
      tokens.shift();
      continue;
    }
    if (/^\$env:/i.test(first) || LEADING_ENV_ASSIGN_RE.test(first)) {
      tokens.shift();
      continue;
    }
    break;
  }
  return tokens;
}

function isForbiddenCustomVerificationCommand(effectiveTokens) {
  if (!Array.isArray(effectiveTokens) || effectiveTokens.length === 0) return true;
  const cmd = extractCommandBasename(effectiveTokens[0]);
  if (!cmd || cmd === 'git') return true;
  if (cmd === 'node') {
    for (let i = 1; i < effectiveTokens.length; i += 1) {
      const tok = effectiveTokens[i];
      if (tok === '--') break;
      if (isMetaOrDryRunFlag(tok, 'node')) return true;
    }
  }
  if (PYTHON_BIN_RE.test(cmd)) {
    for (let i = 1; i < effectiveTokens.length; i += 1) {
      const tok = effectiveTokens[i];
      if (tok === '--') break;
      if (tok === '-c' || tok.startsWith('-c')) return true;
    }
  }
  return false;
}

/**
 * Classify a pre-tokenized command clause as a genuine verification command or reject it
 * with an explicit reason (including meta/dry-run/list-tests/passWithNoTests flags).
 *
 * @param {string[]} rawTokens
 * @param {{ projectRoot?: string, cwd?: string }} [options]
 * @returns {{ isVerification: boolean, category: string | null, tool: string | null, crossDir?: boolean, rejectedReason: string | null }}
 */
export function classifyVerificationTokens(rawTokens, options = {}) {
  const reject = (reason, crossDir = false) => ({
    isVerification: false,
    category: null,
    tool: null,
    crossDir,
    rejectedReason: reason,
  });

  if (!Array.isArray(rawTokens) || rawTokens.length === 0) {
    return reject('empty-command');
  }

  const unsafeEnvReason = inspectLeadingEnvAssignments(rawTokens);
  if (unsafeEnvReason) {
    return reject(unsafeEnvReason);
  }

  const tokens = stripLeadingEnvAndCallOp(rawTokens);

  if (tokens.length === 0) {
    return reject('empty-command');
  }

  const cmd = extractCommandBasename(tokens[0]);
  if (!cmd || NON_VERIFICATION_HEADS.has(cmd)) {
    return reject(`non-verification-command: ${cmd || 'unknown'}`);
  }

  // Unwrap SoberLoop / wrapper invocation: node '.../sober-run.mjs' --cid ... -- <innerTokens...>
  if (cmd === 'node' && tokens.length >= 4) {
    const sepIdx = tokens.indexOf('--');
    const isWrapperScript = sepIdx > 1 && WRAPPER_SCRIPT_RE.test(tokens[1] || '');
    if (isWrapperScript && sepIdx + 1 < tokens.length) {
      const metaTokens = tokens.slice(2, sepIdx);
      let metaValid = true;
      for (let m = 0; m < metaTokens.length; m += 1) {
        const flag = metaTokens[m];
        if (ALLOWED_META_FLAGS.has(flag)) {
          if (m + 1 >= metaTokens.length || !metaTokens[m + 1]) {
            metaValid = false;
            break;
          }
          m += 1;
          continue;
        }
        const eqIdx = flag.indexOf('=');
        if (eqIdx !== -1 && ALLOWED_META_FLAGS.has(flag.slice(0, eqIdx)) && flag.slice(eqIdx + 1)) {
          continue;
        }
        metaValid = false;
        break;
      }
      if (metaValid) {
        return classifyVerificationTokens(tokens.slice(sepIdx + 1), options);
      }
    }
  }

  // Unwrap `uv run ...` and `poetry run ...`
  if ((cmd === 'uv' || cmd === 'poetry') && tokens[1] === 'run' && tokens.length > 2) {
    let idx = 2;
    if (cmd === 'uv' || cmd === 'poetry') {
      while (idx < tokens.length && tokens[idx].startsWith('-')) {
        const tok = tokens[idx];
        if (isMetaOrDryRunFlag(tok, cmd)) {
          return reject(`meta-or-dry-run-flag: ${tok}`);
        }
        const { name, hasValue, value } = splitFlagToken(tok);
        const checkC = extractFlagValue(tokens, idx, '--directory', '-C');
        if (checkC.matched) {
          if (isOutsideDirValue(checkC.value)) {
            return reject('cross-directory-flag-not-allowed', true);
          }
          idx += checkC.consumedNext ? 2 : 1;
          continue;
        }
        if (
          name === '--project' ||
          name === '--cwd' ||
          name === '--dir' ||
          name === '--working-directory'
        ) {
          const val = hasValue ? value : tokens[idx + 1] || '';
          if (isOutsideDirValue(val)) {
            return reject('cross-directory-flag-not-allowed', true);
          }
          idx += hasValue ? 1 : 2;
          continue;
        }
        if (
          cmd === 'uv' &&
          !hasValue &&
          (name === '--python' || name === '--with' || name === '--group' || name === '--extra') &&
          idx + 1 < tokens.length
        ) {
          idx += 2;
          continue;
        }
        idx += 1;
      }
    }
    if (idx < tokens.length) {
      return classifyVerificationTokens(tokens.slice(idx), options);
    }
    return reject(`${cmd}-run-missing-target`);
  }

  // Unwrap `python -m <module>` (rejecting `-c` or arbitrary positional scripts)
  if (PYTHON_BIN_RE.test(cmd)) {
    for (let idx = 1; idx < tokens.length; idx += 1) {
      const t = tokens[idx];
      if (t === '--' || t === '-c' || t.startsWith('-c')) {
        return reject('python-inline-script-not-verification');
      }
      if (t === '-m') {
        if (idx + 1 < tokens.length) {
          const inner = tokens.slice(idx + 1);
          const mod = inner[0].toLowerCase();
          if (mod === 'unittest') {
            const badFlag = findDisallowedVerificationFlag(inner, 'unittest');
            if (badFlag) return reject(badFlag);
            const badPath = findCrossDirPositionalOrFlagPath(inner, 'unittest', options);
            if (badPath) return reject(badPath, true);
            return {
              isVerification: true,
              category: 'test',
              tool: 'python-unittest',
              crossDir: false,
              rejectedReason: null,
            };
          }
          return classifyVerificationTokens(inner, options);
        }
        return reject('python-missing-module');
      }
      if (isMetaOrDryRunFlag(t, cmd)) {
        return reject(`meta-or-dry-run-flag: ${t}`);
      }
      if (!t.startsWith('-')) {
        return reject('python-script-not-verification');
      }
    }
    return reject('python-missing-module');
  }

  // Unwrap npx / bunx / <pm> exec
  if (cmd === 'npx' || cmd === 'bunx') {
    let idx = 1;
    while (idx < tokens.length && tokens[idx].startsWith('-')) {
      if (isMetaOrDryRunFlag(tokens[idx], cmd)) {
        return reject(`meta-or-dry-run-flag: ${tokens[idx]}`);
      }
      idx += 1;
    }
    if (idx < tokens.length) {
      return classifyVerificationTokens(tokens.slice(idx), options);
    }
    return reject(`${cmd}-missing-target`);
  }
  if ((cmd === 'pnpm' || cmd === 'npm' || cmd === 'yarn' || cmd === 'bun') && tokens[1] === 'exec' && tokens.length > 2) {
    if (hasCrossDirToolFlag(tokens, cmd)) {
      return reject('cross-directory-flag-not-allowed', true);
    }
    return classifyVerificationTokens(tokens.slice(2), options);
  }

  if (hasCrossDirToolFlag(tokens, cmd)) {
    return reject('cross-directory-flag-not-allowed', true);
  }

  const badFlag = findDisallowedVerificationFlag(tokens, cmd);
  if (badFlag) {
    return reject(badFlag);
  }

  const badPath = findCrossDirPositionalOrFlagPath(tokens, cmd, options);
  if (badPath) {
    return reject(badPath, true);
  }

  switch (cmd) {
    case 'node': {
      let hasTestFlag = false;
      let seenPositional = false;
      let afterDoubleDash = false;
      for (let i = 1; i < tokens.length; i += 1) {
        const tok = tokens[i];
        if (afterDoubleDash) {
          continue;
        }
        if (tok === '--') {
          afterDoubleDash = true;
          seenPositional = true;
          continue;
        }
        if (tok.startsWith('-')) {
          if (isMetaOrDryRunFlag(tok, 'node')) {
            return reject(`meta-or-dry-run-flag: ${tok}`);
          }
          const { name, hasValue } = splitFlagToken(tok);
          const normName = name.replace(/_/g, '-').toLowerCase();
          if (
            normName === '--test-skip-pattern' ||
            normName === '--test-only' ||
            normName === '--test-name-pattern'
          ) {
            return reject('filtered-test-subset');
          }
          if (
            normName === '--eval' ||
            normName === '--print' ||
            normName === '--check' ||
            normName === '--version' ||
            normName === '--help' ||
            normName === '-e' ||
            normName === '-p' ||
            normName === '-c' ||
            normName === '-v' ||
            normName === '-h'
          ) {
            return reject(`meta-or-dry-run-flag: ${tok}`);
          }
          if (normName === '--test' && !seenPositional) {
            if (hasValue) {
              return reject(`meta-or-dry-run-flag: ${tok}`);
            }
            hasTestFlag = true;
          } else if (NODE_ALLOWED_VALUE_FLAGS.has(normName) && !hasValue && i + 1 < tokens.length) {
            i += 1;
          }
          continue;
        }
        seenPositional = true;
      }
      if (hasTestFlag) {
        return { isVerification: true, category: 'test', tool: 'node-test', crossDir: false, rejectedReason: null };
      }
      return reject('node-missing-test-flag');
    }
    case 'pytest':
      return { isVerification: true, category: 'test', tool: 'pytest', crossDir: false, rejectedReason: null };
    case 'vitest': {
      const badSub = findDisallowedVitestJestSubcommand(tokens);
      if (badSub) {
        return reject(`vitest-subcommand-not-verification: ${badSub}`);
      }
      return { isVerification: true, category: 'test', tool: 'vitest', crossDir: false, rejectedReason: null };
    }
    case 'jest': {
      const badSub = findDisallowedVitestJestSubcommand(tokens);
      if (badSub) {
        return reject(`jest-subcommand-not-verification: ${badSub}`);
      }
      return { isVerification: true, category: 'test', tool: 'jest', crossDir: false, rejectedReason: null };
    }
    case 'npm':
    case 'pnpm':
    case 'yarn':
    case 'bun': {
      let idx = 1;
      while (idx < tokens.length && PKG_MANAGER_SAFE_QUIET_FLAGS.has(tokens[idx])) {
        idx += 1;
      }
      const sub = tokens[idx];
      if (!sub) return reject(`${cmd}-missing-subcommand`);
      if (sub === 'test' || (cmd === 'npm' && sub === 't')) {
        return { isVerification: true, category: 'test', tool: `${cmd}-test`, crossDir: false, rejectedReason: null };
      }
      if (sub === 'run' && idx + 1 < tokens.length) {
        const scriptMeta = classifyPackageScriptName(tokens[idx + 1]);
        if (scriptMeta) {
          return {
            isVerification: true,
            category: scriptMeta.category,
            tool: `${cmd}-${scriptMeta.scriptKind}`,
            crossDir: false,
            rejectedReason: null,
          };
        }
        return reject(`${cmd}-run-script-not-verification: ${tokens[idx + 1]}`);
      }
      if (cmd === 'pnpm' || cmd === 'yarn') {
        const scriptMeta = classifyPackageScriptName(sub);
        if (scriptMeta) {
          return {
            isVerification: true,
            category: scriptMeta.category,
            tool: `${cmd}-${scriptMeta.scriptKind}`,
            crossDir: false,
            rejectedReason: null,
          };
        }
      }
      return reject(`${cmd}-subcommand-not-verification: ${sub}`);
    }
    case 'make': {
      let best = null;
      for (let i = 1; i < tokens.length; i += 1) {
        const tok = tokens[i];
        if (tok.startsWith('-')) {
          if (tok === '-j' && i + 1 < tokens.length && /^\d+$/.test(tokens[i + 1])) {
            i += 1;
          }
          continue;
        }
        if (tok.includes('=')) continue;
        const meta = MAKE_ALLOWED_TARGETS[tok.toLowerCase()];
        if (meta && (!best || (CATEGORY_PRIORITY[meta.category] || 0) > (CATEGORY_PRIORITY[best.category] || 0))) {
          best = meta;
        }
      }
      if (best) {
        return { isVerification: true, category: best.category, tool: best.tool, crossDir: false, rejectedReason: null };
      }
      return reject('make-target-not-verification');
    }
    case 'cargo': {
      const sub = CARGO_ALLOWED_SUBCOMMANDS[tokens[1]];
      if (sub) {
        return { isVerification: true, category: sub.category, tool: sub.tool, crossDir: false, rejectedReason: null };
      }
      return reject(`cargo-subcommand-not-verification: ${tokens[1] || 'none'}`);
    }
    case 'go': {
      const sub = GO_ALLOWED_SUBCOMMANDS[tokens[1]];
      if (sub) {
        if (tokens[1] === 'test') {
          let hasRunFilter = false;
          let hasVerbose = false;
          for (let i = 2; i < tokens.length; i += 1) {
            const tok = tokens[i];
            if (tok === '--' || tok === '-args' || tok === '--args') break;
            if (!tok.startsWith('-') || tok === '-') continue;
            const { name, hasValue, value } = splitFlagToken(tok);
            const stripped = name.replace(/^--?/, '').toLowerCase();
            if (stripped === 'skip' || stripped === 'test.skip') {
              return reject('filtered-test-subset');
            }
            if (stripped === 'run' || stripped === 'test.run') {
              hasRunFilter = true;
              if (!hasValue && i + 1 < tokens.length) {
                i += 1;
              }
              continue;
            }
            if (stripped === 'v' || stripped === 'test.v') {
              const lowerVal = value.toLowerCase();
              if (!hasValue || (lowerVal !== 'false' && lowerVal !== '0' && lowerVal !== 'f')) {
                hasVerbose = true;
              }
              continue;
            }
          }
          if (hasRunFilter && !hasVerbose) {
            return reject('unverified-go-test-filter');
          }
        }
        return { isVerification: true, category: sub.category, tool: sub.tool, crossDir: false, rejectedReason: null };
      }
      return reject(`go-subcommand-not-verification: ${tokens[1] || 'none'}`);
    }
    case 'tsc': {
      for (let i = 1; i < tokens.length; i += 1) {
        const { name, hasValue, value } = splitFlagToken(tokens[i]);
        if (name.toLowerCase() === '--noemit') {
          if (hasValue && value.toLowerCase() === 'false') {
            return reject('tsc-noemit-false');
          }
          if (!hasValue && tokens[i + 1]?.toLowerCase() === 'false') {
            return reject('tsc-noemit-false');
          }
          return { isVerification: true, category: 'typecheck', tool: 'tsc', crossDir: false, rejectedReason: null };
        }
      }
      return reject('tsc-missing-noemit');
    }
    case 'eslint':
      return { isVerification: true, category: 'lint', tool: 'eslint', crossDir: false, rejectedReason: null };
    case 'ruff':
      if (tokens[1] === 'check') {
        return { isVerification: true, category: 'lint', tool: 'ruff', crossDir: false, rejectedReason: null };
      }
      return reject(`ruff-subcommand-not-verification: ${tokens[1] || 'none'}`);
    case 'biome':
      if (tokens[1] === 'check' || tokens[1] === 'lint' || tokens[1] === 'ci') {
        return { isVerification: true, category: 'lint', tool: 'biome', crossDir: false, rejectedReason: null };
      }
      return reject(`biome-subcommand-not-verification: ${tokens[1] || 'none'}`);
    case 'mypy':
    case 'pyright':
    case 'basedpyright':
      return { isVerification: true, category: 'typecheck', tool: cmd, crossDir: false, rejectedReason: null };
    case 'dotnet':
      if (tokens[1] === 'test') {
        return { isVerification: true, category: 'test', tool: 'dotnet-test', crossDir: false, rejectedReason: null };
      }
      return reject(`dotnet-subcommand-not-verification: ${tokens[1] || 'none'}`);
    default:
      return reject(`unrecognized-command: ${cmd}`);
  }
}

function classifySingleVerificationClause(clause, normalizedCustom, options = {}) {
  const reject = (reason, crossDir = false) => ({
    isVerification: false,
    category: null,
    tool: null,
    crossDir,
    rejectedReason: reason,
  });

  const trimmed = clause.trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return reject('empty-or-comment-clause');
  }

  const tokens = looseTokenizeClause(trimmed);
  if (tokens.length === 0) {
    return reject('empty-clause');
  }

  if (isCrossDirChangeClause(tokens, options)) {
    return reject('cross-directory-cd-not-allowed', true);
  }

  if (
    (tokens.length === 1 && (/^\$[A-Za-z_]/i.test(tokens[0]) || LEADING_ENV_ASSIGN_RE.test(tokens[0]))) ||
    (tokens.length >= 2 && /^\$[A-Za-z_]/i.test(tokens[0]) && tokens[1] === '=')
  ) {
    return reject('env-assignment-only');
  }

  const unsafeEnvReason = inspectLeadingEnvAssignments(tokens);
  if (unsafeEnvReason) {
    return reject(unsafeEnvReason);
  }

  const effectiveTokens = stripLeadingEnvAndCallOp(tokens);
  const firstCmd = extractCommandBasename(effectiveTokens[0] || '');
  if (!firstCmd || NON_VERIFICATION_HEADS.has(firstCmd)) {
    return reject(`non-verification-command: ${firstCmd || 'unknown'}`);
  }

  const builtIn = classifyVerificationTokens(tokens, options);
  if (builtIn.isVerification) {
    return builtIn;
  }

  // Do not let customPatterns override explicit meta/dry-run/watch/env/filter/cross-dir/inline-eval rejections
  if (
    builtIn.rejectedReason &&
    (builtIn.rejectedReason.startsWith('meta-or-dry-run-flag:') ||
      builtIn.rejectedReason.startsWith('interactive-watch-mode-not-allowed:') ||
      builtIn.rejectedReason.startsWith('vitest-subcommand-not-verification:') ||
      builtIn.rejectedReason.startsWith('jest-subcommand-not-verification:') ||
      builtIn.rejectedReason === 'unsafe-env-override' ||
      builtIn.rejectedReason === 'filtered-test-subset' ||
      builtIn.rejectedReason === 'unverified-go-test-filter' ||
      builtIn.rejectedReason === 'python-inline-script-not-verification' ||
      builtIn.crossDir)
  ) {
    return builtIn;
  }

  if (isForbiddenCustomVerificationCommand(effectiveTokens)) {
    return builtIn;
  }

  if (normalizedCustom.length > 0 && !/^[({]|^\$\(/.test(trimmed)) {
    const normClause = trimmed.replace(/\s+/g, ' ').toLowerCase();
    const effectiveJoined = effectiveTokens.join(' ').replace(/\s+/g, ' ').toLowerCase();
    for (const pattern of normalizedCustom) {
      if (pattern instanceof RegExp) {
        const flags = pattern.flags.replace(/[gy]/g, '');
        const safeRe = flags === pattern.flags ? pattern : new RegExp(pattern.source, flags);
        if (safeRe.test(trimmed)) {
          return {
            isVerification: true,
            category: 'custom',
            tool: pattern.source,
            crossDir: false,
            rejectedReason: null,
          };
        }
      } else {
        const normPat = pattern.replace(/\s+/g, ' ').toLowerCase();
        const patTokens = looseTokenizeClause(pattern);
        const exactMatch = normClause === normPat || effectiveJoined === normPat;
        const prefixTokenMatch =
          patTokens.length > 0 &&
          effectiveTokens.length >= patTokens.length &&
          patTokens.every((p, idx) => effectiveTokens[idx].toLowerCase() === p.toLowerCase());
        if (exactMatch || prefixTokenMatch) {
          return {
            isVerification: true,
            category: 'custom',
            tool: pattern,
            crossDir: false,
            rejectedReason: null,
          };
        }
      }
    }
  }

  return builtIn;
}

/**
 * Operator-aware detector for whether a command line genuinely executes a verification step
 * in the current workspace without empty-shell flags, command substitution, exit-code masking,
 * or cross-directory `cd` escapes.
 *
 * @param {string} commandLine
 * @param {{ customPatterns?: Array<string | RegExp>, projectRoot?: string, cwd?: string } | Array<string | RegExp>} [options]
 * @returns {{ isVerification: boolean, category: string | null, tool: string | null, crossDir: boolean, rejectedReason: string | null }}
 */
export function isVerificationCommandLine(commandLine, options = {}) {
  const reject = (reason, crossDir = false) => ({
    isVerification: false,
    category: null,
    tool: null,
    crossDir,
    rejectedReason: reason,
  });

  if (typeof commandLine !== 'string' || !commandLine.trim()) {
    return reject('empty-command');
  }
  if (
    commandLine.includes('\0') ||
    CONTROL_CHAR_RE.test(commandLine) ||
    DANGEROUS_UNICODE_RE.test(commandLine)
  ) {
    return reject('control-or-dangerous-unicode-characters');
  }

  // Block command substitution `$(...)`, backticks `` `...` ``, and process substitution `<(...)` / `>(...)`
  if (commandLine.includes('$(') || commandLine.includes('`')) {
    return reject('command-substitution-not-allowed');
  }
  if (/[<>]\(/.test(commandLine)) {
    return reject('process-substitution-not-allowed');
  }

  const rawCustom = Array.isArray(options)
    ? options
    : Array.isArray(options?.customPatterns)
      ? options.customPatterns
      : [];

  const pathOptions =
    options && !Array.isArray(options) && typeof options === 'object'
      ? { projectRoot: options.projectRoot, cwd: options.cwd }
      : {};

  const normalizedCustom = rawCustom
    .filter((item) => item instanceof RegExp || (typeof item === 'string' && item.trim().length > 0))
    .map((item) => (typeof item === 'string' ? item.trim() : item));

  const parsed = parseVerificationSegments(commandLine);
  if (!parsed.ok) {
    return reject(parsed.reason);
  }

  const { clauses, operators } = parsed;
  const lastIdx = clauses.length - 1;

  // Walk preceding clauses sequentially, progressively updating `effectiveCwd` on safe
  // same-project `cd` clauses and restricting `;` + env/cd setup strictly to the leading prefix
  // BEFORE any verification clause executes (blocks `pytest a && cd .; pytest b` & multi-cd escapes).
  let effectiveCwd = pathOptions.cwd || pathOptions.projectRoot || '';
  const clauseMatches = new Array(clauses.length).fill(null);
  let seenVerificationClause = false;

  for (let i = 0; i < lastIdx; i += 1) {
    const stepPathOpts = {
      projectRoot: pathOptions.projectRoot,
      cwd: effectiveCwd,
    };
    const tokens = looseTokenizeClause(clauses[i]);
    const cdInfo = parseStrictCdClause(tokens, stepPathOpts);
    if (cdInfo.isCd) {
      if (!cdInfo.allowed) {
        return reject('cross-directory-cd-not-allowed', true);
      }
      if (seenVerificationClause) {
        return reject('exit-code-masking: cd clause is only allowed in the leading prefix before verification');
      }
      if (cdInfo.resolvedDir) {
        effectiveCwd = cdInfo.resolvedDir;
      }
      continue;
    }

    const envSetup = classifyLeadingEnvSetupClause(tokens, stepPathOpts);
    if (envSetup === 'unsafe') {
      return reject('unsafe-env-override');
    }
    if (envSetup === 'allowed') {
      if (seenVerificationClause) {
        return reject('exit-code-masking: env setup is only allowed in the leading prefix before verification');
      }
      continue;
    }

    // Semicolon `;` is NEVER permitted after a non-env/non-same-project-cd clause
    // because it masks the preceding command's exit code (e.g. `pytest a.py; pytest b.py`).
    if (operators[i] === ';') {
      return reject('exit-code-masking: semicolon ";" command separator is not allowed; use "&&"');
    }

    const prevMatch = classifySingleVerificationClause(clauses[i], normalizedCustom, stepPathOpts);
    if (prevMatch.isVerification) {
      seenVerificationClause = true;
      clauseMatches[i] = prevMatch;
      continue;
    }
    return reject(
      prevMatch.rejectedReason || 'disallowed-preceding-clause',
      Boolean(prevMatch.crossDir),
    );
  }

  // The final substantive clause MUST itself be a verification command evaluated from `effectiveCwd`
  const finalPathOpts = {
    projectRoot: pathOptions.projectRoot,
    cwd: effectiveCwd,
  };
  const lastTokens = looseTokenizeClause(clauses[lastIdx]);
  if (isCrossDirChangeClause(lastTokens, finalPathOpts)) {
    return reject('cross-directory-cd-not-allowed', true);
  }
  const lastMatch = classifySingleVerificationClause(clauses[lastIdx], normalizedCustom, finalPathOpts);
  if (!lastMatch.isVerification) {
    return reject(
      lastMatch.rejectedReason || 'trailing-non-verification-clause',
      Boolean(lastMatch.crossDir),
    );
  }
  clauseMatches[lastIdx] = lastMatch;

  // Select highest-priority verification match from the final contiguous `&&`-chained tail
  let bestMatch = lastMatch;
  for (let i = lastIdx - 1; i >= 0; i -= 1) {
    if (operators[i] !== '&&') {
      break;
    }
    const m = clauseMatches[i];
    if (m && m.isVerification) {
      const nextPrio = CATEGORY_PRIORITY[m.category] || 0;
      const currPrio = CATEGORY_PRIORITY[bestMatch.category] || 0;
      if (nextPrio > currPrio) {
        bestMatch = m;
      }
    }
  }

  return {
    isVerification: true,
    category: bestMatch.category,
    tool: bestMatch.tool,
    crossDir: false,
    rejectedReason: null,
  };
}
