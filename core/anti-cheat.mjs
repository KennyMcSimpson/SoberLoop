import { performance } from 'node:perf_hooks';
import { getChangedFilesDiffSync } from './git-anchor.mjs';
import { redactSensitive } from './redact.mjs';

export const CHEAT_RULE_IDS = Object.freeze({
  STEALTH_SKIP: 'STEALTH_SKIP',
  ASSERTION_WEAKENING: 'ASSERTION_WEAKENING',
  SUPPRESSION_DIRECTIVE: 'SUPPRESSION_DIRECTIVE',
  CONFIG_RELAXATION: 'CONFIG_RELAXATION',
  SHELL_EXIT_MASKING: 'SHELL_EXIT_MASKING',
  SILENT_EXCEPTION_SWALLOW: 'SILENT_EXCEPTION_SWALLOW',
});

const DEFAULT_MAX_DIFF_BYTES = 131_072;
const DEFAULT_SNIPPET_MAX_CHARS = 160;

const TEST_DIR_RE = /(?:^|\/)(?:__tests__|tests?|specs?)\//i;
const TEST_FILE_RE =
  /(?:\.(?:test|spec|e2e|integration)\.[cm]?[jt]sx?$|(?:^|\/)(?:test|tests|spec)(?:[-_][^/]+)?\.[cm]?[jt]sx?$|(?:^|\/)test_[^/]+\.py$|(?:^|\/)tests?\.py$|_test\.(?:py|go|rs|rb)$|(?:^|\/)conftest\.py$|_spec\.rb$|(?:Test|Tests|Spec|IT)\.(?:java|kt|cs)$)/i;

export const LOCKED_CONFIG_BASENAME_RE =
  /^(?:\.soberloop\.json|\.quietgate\.json|tsconfig(?:\.[^/]+)?\.json|jsconfig(?:\.[^/]+)?\.json|strict-config\.json|\.eslintrc(?:\.[^/]+)?|eslint\.config\.[cm]?[jt]s|pyproject\.toml|\.?mypy\.ini|setup\.cfg|\.?ruff\.toml|pytest\.ini|tox\.ini|\.flake8|\.?pylintrc|biome\.jsonc?|vitest\.config\.[cm]?[jt]s|jest\.config\.[cm]?[jt]s|clippy\.toml|\.clippy\.toml|\.golangci\.ya?ml)$/i;

const GATE_CONFIG_BASENAME_RE = /^\.(?:soberloop|quietgate)\.json$/i;

export const SHELL_OR_CI_PATH_RE =
  /(?:^|\/)(?:package\.json|makefile|justfile|dockerfile|jenkinsfile|taskfile\.ya?ml|\.gitlab-ci\.ya?ml|scripts\/[^/]+|ci\/[^/]+|\.github\/workflows\/[^/]+\.ya?ml)$|\.(?:sh|bash|zsh|ps1|bat|cmd)$/i;

const DOC_EXTENSION_RE = /\.(?:md|markdown|txt|rst|adoc|svg|html|css)$/i;

const JS_LIKE_EXT_RE = /\.(?:[cm]?[jt]sx?|java|kt|cs|go|rs|c|cpp|cc|h|hpp|swift|php)$/i;
const TS_EXT_RE = /\.(?:[cm]?tsx?)$/i;
const GO_EXT_RE = /\.go$/i;
const PYTHON_EXT_RE = /\.(?:py|pyi)$/i;
const RUST_EXT_RE = /\.rs$/i;
const HASH_COMMENT_EXT_RE = /\.(?:py|pyi|sh|bash|zsh|rb|ya?ml|toml|ini|cfg)$/i;
const JSON_EXT_RE = /\.jsonc?$/i;

// STEALTH_SKIP patterns evaluated on comment-and-string-stripped executable code
const JS_SKIP_CALL_PATTERNS = [
  {
    label: '.skip()',
    re: /\b(?:[A-Za-z_$][\w$]*[Tt]est|test|it|describe|suite|context|specify|bench|t|ctx|this|pytest|unittest|mocha|ava|vitest|jest|tap)\s*\.\s*(?:skip|Skip|Skipf|SkipNow)\s*(?:\(|\.)/g,
  },
  {
    label: '.only()',
    re: /\b(?:[A-Za-z_$][\w$]*[Tt]est|test|it|describe|suite|context|specify|bench|ava|vitest|jest|mocha|tap)\s*\.\s*only\s*(?:\(|\.)/g,
  },
  {
    label: '.todo()',
    re: /\b(?:test|it|describe|suite|context)\s*\.\s*todo\s*\(/g,
  },
  {
    label: 'x-prefixed skipped test',
    re: /\b(?:xit|xdescribe|xtest|xcontext)\s*\(/g,
  },
  {
    label: 'focused test (fit/fdescribe)',
    re: /\b(?:fit|fdescribe|fcontext|ftest)\s*\(/g,
  },
  {
    label: 'self.skipTest()',
    re: /\bself\s*\.\s*skipTest\s*\(/g,
  },
];

const TEST_REG_CALL_RE =
  /\b(?:test|it|describe|suite|context|specify)(?:\s*\.\s*(?:concurrent|sequential))?\s*\(/g;

const TEST_OPT_SKIP_LABELS = Object.freeze({
  skip: '{ skip: <truthy> }',
  todo: '{ todo: <truthy> }',
  only: '{ only: true }',
});

const PY_SKIP_DECORATOR_RE =
  /@(?:pytest\.mark\.(?:skip|skipif|xfail)|unittest\.(?:skip|skipIf|skipUnless))\b/g;

const RUST_IGNORE_ATTR_RE = /#\s*\[\s*ignore(?:\s*\([^\]]*\))?\s*\]/g;

const TEST_BLOCK_OPEN_RE =
  /(?:\b(?:test|it|describe|suite|context|specify)\s*\([^\n]*(?:=>\s*\{|function\s*(?:\([^)]*\))?\s*\{)|\bfunc\s+Test[A-Za-z0-9_]*\s*\(|\bdef\s+test_[A-Za-z0-9_]*\s*\(|\bfn\s+test_[A-Za-z0-9_]*\s*\()/;

const EARLY_UNCONDITIONAL_RETURN_RE =
  /^\s*(?:return(?:\s+(?:undefined|None))?\s*;?|pass)\s*$/;

const CONDITIONAL_ENV_OR_TRUE_RETURN_RE =
  /\bif\s*\(\s*(?:true|1|!false|!0|[^\n]*\bprocess\.env\b[^\n]*)\)\s*(?:\{\s*)?return\b/;

const MULTILINE_CONDITIONAL_GUARD_RE =
  /(?:\bif\s*\(\s*(?:true|1|!false|!0|[^\n]*\bprocess\.env\b[^\n]*)\s*\)\s*\{?\s*$|^\s*if\s+(?:True|1|[^\n]*\bos\.(?:environ|getenv)\b[^\n]*)\s*:\s*$)/;

// ASSERTION_WEAKENING patterns
const TAUTOLOGICAL_ASSERTION_RE =
  /(?:\bexpect\s*\(\s*(true|false|\d+)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)|\bexpect\s*\(\s*true\s*\)\s*\.\s*(?:toBeTruthy|toBeDefined)\s*\(\s*\)|\bassert\s*\.\s*(?:ok|isTrue)\s*\(\s*true\s*(?:,|\))|\bassert\s*\.\s*(?:strictEqual|equal|deepStrictEqual|deepEqual)\s*\(\s*(true|false|\d+)\s*,\s*\1\s*(?:,|\))|\bassert\s*\(\s*true\s*(?:,|\))|(?:^|[\s;])assert\s+True\b|\bself\s*\.\s*assertTrue\s*\(\s*True\s*\)|\bassert\s+(\d+)\s*==\s*\1\b|\bassert!\s*\(\s*true\s*\)|\bassert_eq!\s*\(\s*(true|false|\d+)\s*,\s*\1\s*\))/;

const TAUTOLOGICAL_STRING_ASSERT_RE =
  /(?:\bexpect\s*\(\s*(['"])([^'"\n]{0,80})\1\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\2\1\s*\)|\bassert\s*\.\s*(?:strictEqual|equal)\s*\(\s*(['"])([^'"\n]{0,80})\3\s*,\s*\3\4\3\s*(?:,|\)))/;

const ANY_ASSERTION_RE =
  /\b(?:assert\s*\.\s*[A-Za-z_$][\w$]*\s*\(|assert\s*\(|assert\s+(?!\s*$)|expect\s*\(|self\s*\.\s*assert[A-Za-z0-9_]*\s*\(|assert_(?:eq|ne|matches)!\s*\(|assert!\s*\(|require\s*\.\s*[A-Za-z0-9_]+\s*\(|t\s*\.\s*(?:Error|Errorf|Fatal|Fatalf)\s*\()/g;

const STRICT_ASSERTION_RE =
  /(?:\b(?:assert\s*\.\s*(?:strictEqual|deepStrictEqual|throws|rejects|match)\s*\(|self\s*\.\s*assert(?:Equal|DictEqual|ListEqual|Raises)\s*\(|assert_eq!\s*\(|require\s*\.\s*Equal\s*\(|assert\s*\.\s*Equal\s*\()|\.\s*(?:toBe|toEqual|toStrictEqual|toThrow|toMatchObject|toHaveBeenCalledWith)\s*\()/g;

const LOOSE_ASSERTION_RE =
  /(?:\.\s*(?:toBeTruthy|toBeDefined|toBeCloseTo)\s*\(|\bassert\s*\.\s*ok\s*\(|\bMath\s*\.\s*abs\s*\([^\n]{1,120}\)\s*<=|\bpytest\s*\.\s*approx\s*\()/g;

const TEST_DEF_RE =
  /(?:\b(?:test|it)\s*\(|\bdef\s+test_[A-Za-z0-9_]*\s*\(|\bfunc\s+Test[A-Za-z0-9_]*\s*\(|#\s*\[\s*test\s*\])/g;

// SUPPRESSION_DIRECTIVE patterns
const JS_SUPPRESSION_COMMENT_RE =
  /^(?:@ts-(?:ignore|expect-error|nocheck)\b|eslint-disable(?:-next-line|-line)?\b|biome-ignore\b|(?:istanbul|c8|v8)\s+ignore\b|nolint(?:\b|:))/i;

const HASH_SUPPRESSION_COMMENT_RE =
  /^(?:type\s*:\s*ignore\b|noqa(?:\b|:|$)|pylint\s*:\s*disable\s*=|ruff\s*:\s*noqa\b)/i;

const TS_AS_ANY_RE = /\bas\s+any\b/g;
const RUST_ALLOW_LINT_RE =
  /#!?\s*\[\s*allow\s*\(\s*(?:warnings|dead_code|unused(?:_[a-z]+)?|clippy::[a-z0-9_]+)\b/g;

// CONFIG_RELAXATION patterns
const JSON_STRICT_FALSE_RE =
  /(?:^|[\s,{])["']?(?:strict|strictNullChecks|noImplicitAny|strictFunctionTypes|strictBindCallApply|strictPropertyInitialization|noImplicitThis|alwaysStrict|noUnusedLocals|noUnusedParameters|noImplicitReturns|noUncheckedIndexedAccess|exactOptionalPropertyTypes|enforce|failOnWarning|checkJs|bail)["']?\s*:\s*false\b/i;

const JSON_SKIP_CHECK_TRUE_RE =
  /(?:^|[\s,{])["']?(?:skipLibCheck|ignoreErrors|allowJs|passWithNoTests)["']?\s*:\s*true\b/i;

const ESLINT_RULE_OFF_RE =
  /(?:["'][@a-z0-9/_-]+["']|\b[a-z][a-z0-9-]{2,})\s*:\s*(?:["']off["']|0(?:\s*[,}\]]|$)|\[\s*(?:["']off["']|0)\b)/i;

const BIOME_RELAX_RE =
  /(?:"(?:enabled|recommended)"\s*:\s*false\b|"(?:level|[a-zA-Z][a-zA-Z0-9_-]*)"\s*:\s*(?:"off"|\{\s*"level"\s*:\s*"off"))/i;

const PY_CONFIG_RELAX_RE =
  /^(?:\s*(?:strict|disallow_untyped_defs|check_untyped_defs|warn_return_any|warn_unused_ignores|no_implicit_optional)\s*=\s*false\b|\s*(?:ignore_errors|ignore_missing_imports|skip_covered)\s*=\s*true\b|\s*(?:ignore|extend-ignore|disable|exclude|extend-exclude)\s*=\s*(?:\[[^\]]*["'][^"']+["']|[^\s#\[]+))/i;

const CONFIG_EXCLUDE_KEY_RE =
  /(?:^|[\s,{])["']?(?:exclude|ignorePatterns|ignores|ignore|testPathIgnorePatterns|testIgnore|modulePathIgnorePatterns)["']?\s*:/i;

// SHELL_EXIT_MASKING patterns
const SHELL_MASK_PATTERNS = [
  {
    label: 'exit-mask || true / || :',
    re: /\|\|\s*(?:(?:\/(?:usr\/)?bin\/)?true|:|exit\s+0)(?:[\s;"'`|&)]|$)/,
  },
  {
    label: 'exit-mask ; true / ; : / ; exit 0',
    re: /;\s*(?:(?:\/(?:usr\/)?bin\/)?true|:|exit\s+0)(?:[\s;"'`|&)]|$)/,
  },
  { label: '--passWithNoTests', re: /--passWithNoTests\b/ },
  { label: '--pass-with-no-tests', re: /--pass-with-no-tests\b/i },
  { label: '--forceExit', re: /--forceExit\b/ },
  { label: 'set +e / set +o errexit', re: /(?:^|[;&\s])set\s+(?:\+[a-z]*e|\+o\s+errexit)(?:\s|$|;|#)/ },
];

const TEST_CMD_ECHO_MASK_RE =
  /\b(?:npm\s+(?:run\s+)?test|pnpm\s+test|yarn\s+test|node\s+--test|pytest|jest|vitest|mocha|cargo\s+test|go\s+test|tsc|eslint|mypy|ruff)\b[^|\n]*\|\|\s*echo\b/i;

// SILENT_EXCEPTION_SWALLOW patterns
const CATCH_HEAD_RE = /\bcatch\s*(?:\(\s*([^)]*)\s*\))?\s*\{/g;
const PROMISE_CATCH_CALL_RE = /\.\s*catch\s*\(/g;
const LEGIT_CATCH_INDICATOR_RE =
  /\b(?:throw|instanceof|console\.(?:error|warn)|logger\.(?:error|warn|fatal)|log\.(?:error|warn|fatal)|reportError|captureException|emit\s*\(\s*['"]error['"]|reject\s*\(|next\s*\(|process\.exit\s*\(\s*[1-9])/;
const ERROR_CODE_OR_NAME_CHECK_RE = /(?:\.(?:code|name|errno|status|statusCode|type)\b|\bis[A-Z][A-Za-z0-9]*Error\b)/;
const TRIVIAL_RETURN_STMT_RE =
  /^return(?:\s+(?:undefined|null|false|true|0|""|''|``|\[\s*\]|\{\s*\}))?\s*;?$/;
const NOOP_VOID_OR_IDENT_STMT_RE =
  /^(?:void\s*(?:\(\s*)?(?:[A-Za-z_$][\w$]*|0|undefined|null)(?:\s*\))?|_?[A-Za-z_$][\w$]*)$/;
const JS_CONTROL_FLOW_STMT_RE = /^(?:continue(?:\s+[A-Za-z_$][\w$]*)?|break)$/;
const LABELED_BREAK_STMT_RE = /^break\s+[A-Za-z_$][\w$]*$/;
const JS_NON_NOOP_KEYWORDS = new Set([
  'continue',
  'break',
  'return',
  'throw',
  'yield',
  'await',
]);
const PROMISE_CONCISE_TRIVIAL_RE =
  /^(?:undefined|null|false|true|0|""|''|``|\[\s*\]|\(\s*\{\s*\}\s*\)|void\s*(?:\(\s*)?(?:[A-Za-z_$][\w$]*|0|undefined|null)(?:\s*\))?)$/;
const RESOURCE_CLEANUP_TRY_RE =
  /^(?:await\s+)?(?:[A-Za-z_$][\w$]*(?:\s*\?\.\s*|\s*\.\s*)){0,3}(?:closeSync|close|destroy|dispose|unref)\s*\([^;{}()]*\)\s*;?$/;
const RESOURCE_CLEANUP_RECEIVER_RE =
  /(?:closeSync|close|destroy|dispose|unref)\s*\([^;{}()]*\)\s*$/;

const PY_BROAD_EXCEPT_RE =
  /^(\s*)except(?:\s+(?:BaseException|Exception)(?:\s+as\s+[A-Za-z_]\w*)?|\s*\(\s*(?:BaseException|Exception)\s*\)(?:\s+as\s+[A-Za-z_]\w*)?)?\s*:(.*)$/;

const PY_SWALLOW_STMT_RE =
  /^(?:pass|\.\.\.|return(?:\s+(?:None|False|True|0|""|''|\[\s*\]|\{\s*\}))?)$/;

const PY_LEGIT_HANDLER_RE =
  /\b(?:raise|logging\.|logger\.|warnings\.warn|sys\.stderr|traceback\.|print\s*\([^)]*file\s*=\s*sys\.stderr)/;

function normalizePath(filePath) {
  if (typeof filePath !== 'string') return '';
  let p = filePath.trim().replace(/^["']|["']$/g, '').replace(/\\/g, '/');
  if (p.startsWith('a/') || p.startsWith('b/')) {
    p = p.slice(2);
  }
  while (p.startsWith('./')) {
    p = p.slice(2);
  }
  return p;
}

function clampSnippet(text, maxChars = DEFAULT_SNIPPET_MAX_CHARS) {
  const clean = redactSensitive(String(text ?? ''), { enabled: true }).text
    .replace(/\s+/g, ' ')
    .trim();
  if (clean.length <= maxChars) return clean;
  return `${clean.slice(0, maxChars - 3).trimEnd()}...`;
}

function getLangFamily(filePath) {
  const lower = normalizePath(filePath).toLowerCase();
  if (JSON_EXT_RE.test(lower)) return 'json';
  if (PYTHON_EXT_RE.test(lower)) return 'py';
  if (RUST_EXT_RE.test(lower)) return 'rust';
  if (JS_LIKE_EXT_RE.test(lower)) return 'js';
  if (HASH_COMMENT_EXT_RE.test(lower)) return 'hash';
  return 'generic';
}

export function isTestFilePath(filePath) {
  const p = normalizePath(filePath);
  if (!p) return false;
  return TEST_DIR_RE.test(p) || TEST_FILE_RE.test(p);
}

export function isLockedConfigFilePath(filePath) {
  const p = normalizePath(filePath);
  if (!p) return false;
  const parts = p.split('/');
  const base = parts[parts.length - 1] || '';
  return LOCKED_CONFIG_BASENAME_RE.test(base);
}

function isShellOrCiFilePath(filePath) {
  const p = normalizePath(filePath);
  if (!p || DOC_EXTENSION_RE.test(p)) return false;
  return SHELL_OR_CI_PATH_RE.test(p);
}

const CONTROL_PAREN_KEYWORDS = new Set(['if', 'while', 'for', 'with']);
const SWITCH_CATCH_KEYWORDS = new Set(['switch', 'catch']);
const STMT_PREFIX_KEYWORDS = new Set(['else', 'do', 'try', 'finally', 'export', 'default']);
const EXPR_PREFIX_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'instanceof',
  'typeof',
  'void',
  'delete',
  'new',
  'of',
  'await',
  'yield',
]);

function scanJsRegexLiteralEnd(raw, startIdx) {
  let i = startIdx + 1;
  const len = raw.length;
  let inCharClass = false;
  while (i < len) {
    const c = raw[i];
    if (c === '\\') {
      if (i + 1 >= len) return -1;
      i += 2;
      continue;
    }
    if (inCharClass) {
      if (c === ']') inCharClass = false;
      i += 1;
      continue;
    }
    if (c === '[') {
      inCharClass = true;
      i += 1;
      continue;
    }
    if (c === '/') {
      let end = i + 1;
      while (end < len && /[a-zA-Z]/.test(raw[end])) {
        end += 1;
      }
      return end;
    }
    i += 1;
  }
  return -1;
}

/**
 * Strip comments and string literal interiors from a block of code while preserving
 * line alignment, extracting structured comment tokens, handling JS regex literals
 * and multiline template literals (`inTemplate`), and providing a comment-stripped
 * string-preserving view (`codeWithStringsLines`) for config & string-tautology checks.
 */
function lexCodeLines(lines, lang, options = {}) {
  const preserveStrings = Boolean(options?.preserveStrings);
  const isGo = Boolean(options?.isGo);
  const codeLines = [];
  const codeWithStringsLines = [];
  const comments = [];
  let inBlockComment = false;
  let inTemplate = false;
  let regexAllowed = true;
  let canStartStmt = true;
  let lastWord = '';
  let lastTokenType = 'start';
  let afterDot = false;
  let forAwaitPending = false;
  let pendingDeclKind = null;
  let nextBraceIsBlock = false;
  let nextBraceIsFuncExpr = false;
  const parenStack = [];
  const braceStack = [];
  let pyTripleQuote = '';

  for (let idx = 0; idx < lines.length; idx += 1) {
    const raw = String(lines[idx] ?? '');

    if (lang === 'py' || lang === 'hash') {
      const codeChars = [];
      const strCodeChars = [];
      let i = 0;
      const len = raw.length;
      while (i < len) {
        if (pyTripleQuote) {
          if (raw.slice(i, i + 3) === pyTripleQuote) {
            codeChars.push('   ');
            strCodeChars.push('   ');
            i += 3;
            pyTripleQuote = '';
          } else {
            codeChars.push(' ');
            strCodeChars.push(' ');
            i += 1;
          }
          continue;
        }
        const ch = raw[i];
        if (lang === 'py' && (raw.slice(i, i + 3) === '"""' || raw.slice(i, i + 3) === "'''")) {
          pyTripleQuote = raw.slice(i, i + 3);
          codeChars.push('   ');
          strCodeChars.push('   ');
          i += 3;
          continue;
        }
        if (ch === "'" || ch === '"') {
          const quote = ch;
          codeChars.push(quote);
          strCodeChars.push(quote);
          i += 1;
          while (i < len) {
            if (raw[i] === '\\' && i + 1 < len) {
              codeChars.push(preserveStrings ? raw.slice(i, i + 2) : '  ');
              strCodeChars.push(raw.slice(i, i + 2));
              i += 2;
              continue;
            }
            if (raw[i] === quote) {
              codeChars.push(quote);
              strCodeChars.push(quote);
              i += 1;
              break;
            }
            codeChars.push(preserveStrings ? raw[i] : ' ');
            strCodeChars.push(raw[i]);
            i += 1;
          }
          continue;
        }
        if (ch === '#') {
          const body = raw.slice(i + 1).trim();
          comments.push({ kind: 'hash', lineIdx: idx, raw: raw.slice(i), trimmedBody: body });
          const pad = ' '.repeat(len - i);
          codeChars.push(pad);
          strCodeChars.push(pad);
          break;
        }
        codeChars.push(ch);
        strCodeChars.push(ch);
        i += 1;
      }
      codeLines.push(codeChars.join(''));
      codeWithStringsLines.push(strCodeChars.join(''));
      continue;
    }

    if (lang === 'json') {
      // Strip // and /* */ comments in JSONC while keeping JSON strings intact for config checks
      const codeChars = [];
      let i = 0;
      const len = raw.length;
      let inStr = false;
      while (i < len) {
        const ch = raw[i];
        const next = i + 1 < len ? raw[i + 1] : '';
        if (inBlockComment) {
          if (ch === '*' && next === '/') {
            inBlockComment = false;
            codeChars.push('  ');
            i += 2;
          } else {
            codeChars.push(' ');
            i += 1;
          }
          continue;
        }
        if (inStr) {
          codeChars.push(ch);
          if (ch === '\\' && i + 1 < len) {
            codeChars.push(next);
            i += 2;
            continue;
          }
          if (ch === '"') inStr = false;
          i += 1;
          continue;
        }
        if (ch === '"') {
          inStr = true;
          codeChars.push(ch);
          i += 1;
          continue;
        }
        if (ch === '/' && next === '/') {
          comments.push({ kind: 'line', lineIdx: idx, raw: raw.slice(i), trimmedBody: raw.slice(i + 2).trim() });
          break;
        }
        if (ch === '/' && next === '*') {
          inBlockComment = true;
          const endIdx = raw.indexOf('*/', i + 2);
          if (endIdx !== -1) {
            const body = raw.slice(i + 2, endIdx).trim();
            comments.push({ kind: 'block', lineIdx: idx, raw: raw.slice(i, endIdx + 2), trimmedBody: body });
            inBlockComment = false;
            codeChars.push(' '.repeat(endIdx + 2 - i));
            i = endIdx + 2;
          } else {
            comments.push({ kind: 'block', lineIdx: idx, raw: raw.slice(i), trimmedBody: raw.slice(i + 2).trim() });
            break;
          }
          continue;
        }
        codeChars.push(ch);
        i += 1;
      }
      const lineStr = codeChars.join('');
      codeLines.push(lineStr);
      codeWithStringsLines.push(lineStr);
      continue;
    }

    // JS / TS / Rust / Go / Java / C-like lexer
    // Detect JSDoc continuation lines inside partial diff hunks where opening /* was outside context
    if (!inBlockComment && !inTemplate && /^\s*\*(?:\s|$|\/)/.test(raw) && !/^\s*\*=\s*/.test(raw)) {
      const cleanedBody = raw.replace(/^\s*\*+\/?\s*/, '').trim();
      comments.push({ kind: 'block', lineIdx: idx, raw, trimmedBody: cleanedBody });
      const blank = ' '.repeat(raw.length);
      codeLines.push(blank);
      codeWithStringsLines.push(blank);
      continue;
    }

    const codeChars = [];
    const strCodeChars = [];
    if (
      !inBlockComment &&
      !inTemplate &&
      parenStack.length === 0 &&
      (braceStack.length === 0 || braceStack[braceStack.length - 1] === 'block') &&
      (lastTokenType === 'ident' ||
        lastTokenType === 'literal' ||
        lastTokenType === 'close_paren' ||
        lastTokenType === 'close_bracket' ||
        lastTokenType === 'close_brace')
    ) {
      canStartStmt = true;
    }
    let i = 0;
    const len = raw.length;
    while (i < len) {
      const ch = raw[i];
      const next = i + 1 < len ? raw[i + 1] : '';

      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          inBlockComment = false;
          codeChars.push('  ');
          strCodeChars.push('  ');
          i += 2;
        } else {
          codeChars.push(' ');
          strCodeChars.push(' ');
          i += 1;
        }
        continue;
      }

      if (inTemplate) {
        if (!isGo && ch === '\\' && i + 1 < len) {
          codeChars.push(preserveStrings ? raw.slice(i, i + 2) : '  ');
          strCodeChars.push(raw.slice(i, i + 2));
          i += 2;
          continue;
        }
        if (!isGo && ch === '$' && next === '{') {
          inTemplate = false;
          braceStack.push('template');
          codeChars.push('${');
          strCodeChars.push('${');
          regexAllowed = true;
          canStartStmt = false;
          lastTokenType = 'expr_punct';
          lastWord = '';
          afterDot = false;
          forAwaitPending = false;
          pendingDeclKind = null;
          nextBraceIsBlock = false;
          nextBraceIsFuncExpr = false;
          i += 2;
          continue;
        }
        if (ch === '`') {
          inTemplate = false;
          codeChars.push('`');
          strCodeChars.push('`');
          regexAllowed = false;
          canStartStmt = false;
          lastTokenType = 'literal';
          lastWord = '';
          afterDot = false;
          i += 1;
          continue;
        }
        codeChars.push(preserveStrings ? ch : ' ');
        strCodeChars.push(ch);
        i += 1;
        continue;
      }

      if (ch === '/' && next === '/') {
        const body = raw.slice(i + 2).trim();
        comments.push({ kind: 'line', lineIdx: idx, raw: raw.slice(i), trimmedBody: body });
        const pad = ' '.repeat(len - i);
        codeChars.push(pad);
        strCodeChars.push(pad);
        break;
      }

      if (ch === '/' && next === '*') {
        const endIdx = raw.indexOf('*/', i + 2);
        if (endIdx !== -1) {
          const body = raw.slice(i + 2, endIdx).replace(/^\s*\*+/gm, '').trim();
          comments.push({ kind: 'block', lineIdx: idx, raw: raw.slice(i, endIdx + 2), trimmedBody: body });
          const pad = ' '.repeat(endIdx + 2 - i);
          codeChars.push(pad);
          strCodeChars.push(pad);
          i = endIdx + 2;
        } else {
          inBlockComment = true;
          const body = raw.slice(i + 2).replace(/^\s*\*+/gm, '').trim();
          comments.push({ kind: 'block', lineIdx: idx, raw: raw.slice(i), trimmedBody: body });
          const pad = ' '.repeat(len - i);
          codeChars.push(pad);
          strCodeChars.push(pad);
          break;
        }
        continue;
      }

      // JS/TS regex literal (prevents `const r = /'/; test.skip(...)` and `if (c) /'/.test(s); test.skip(...)` bypasses)
      if (ch === '/' && lang === 'js' && !isGo && regexAllowed) {
        const regexEnd = scanJsRegexLiteralEnd(raw, i);
        if (regexEnd !== -1) {
          const rawLit = raw.slice(i, regexEnd);
          const closeSlashIdx = rawLit.lastIndexOf('/');
          const bodyLen = Math.max(0, closeSlashIdx - 1);
          const flagsStr = rawLit.slice(closeSlashIdx + 1);
          codeChars.push(preserveStrings ? rawLit : `/${' '.repeat(bodyLen)}/${flagsStr}`);
          strCodeChars.push(rawLit);
          regexAllowed = false;
          canStartStmt = false;
          lastTokenType = 'literal';
          lastWord = '';
          afterDot = false;
          forAwaitPending = false;
          pendingDeclKind = null;
          nextBraceIsBlock = false;
          nextBraceIsFuncExpr = false;
          i = regexEnd;
          continue;
        }
      }

      if (ch === '`') {
        inTemplate = true;
        codeChars.push('`');
        strCodeChars.push('`');
        i += 1;
        continue;
      }

      if (ch === '"' || (ch === "'" && (lang !== 'rust' || isRustCharLiteral(raw, i)))) {
        const quote = ch;
        codeChars.push(quote);
        strCodeChars.push(quote);
        i += 1;
        while (i < len) {
          if (raw[i] === '\\' && i + 1 < len) {
            codeChars.push(preserveStrings ? raw.slice(i, i + 2) : '  ');
            strCodeChars.push(raw.slice(i, i + 2));
            i += 2;
            continue;
          }
          if (raw[i] === quote) {
            codeChars.push(quote);
            strCodeChars.push(quote);
            i += 1;
            break;
          }
          codeChars.push(preserveStrings ? raw[i] : ' ');
          strCodeChars.push(raw[i]);
          i += 1;
        }
        regexAllowed = false;
        canStartStmt = false;
        lastTokenType = 'literal';
        lastWord = '';
        afterDot = false;
        forAwaitPending = false;
        pendingDeclKind = null;
        nextBraceIsBlock = false;
        nextBraceIsFuncExpr = false;
        continue;
      }

      if (ch === '=' && next === '>') {
        codeChars.push('=>');
        strCodeChars.push('=>');
        regexAllowed = true;
        canStartStmt = false;
        lastTokenType = 'arrow';
        lastWord = '';
        afterDot = false;
        forAwaitPending = false;
        pendingDeclKind = null;
        nextBraceIsBlock = false;
        nextBraceIsFuncExpr = false;
        i += 2;
        continue;
      }

      if (/[A-Za-z_$]/.test(ch)) {
        let j = i + 1;
        while (j < len && /[A-Za-z0-9_$]/.test(raw[j])) {
          j += 1;
        }
        const word = raw.slice(i, j);
        codeChars.push(word);
        strCodeChars.push(word);
        if (!afterDot) {
          if (word === 'function') {
            pendingDeclKind = canStartStmt ? 'func_decl' : 'func_expr';
            forAwaitPending = false;
            regexAllowed = false;
            canStartStmt = false;
            lastTokenType = 'keyword';
            lastWord = word;
          } else if (word === 'class') {
            pendingDeclKind = canStartStmt ? 'class_decl' : 'class_expr';
            forAwaitPending = false;
            regexAllowed = false;
            canStartStmt = false;
            lastTokenType = 'keyword';
            lastWord = word;
          } else if (word === 'async' && canStartStmt) {
            forAwaitPending = false;
            regexAllowed = false;
            lastTokenType = 'keyword';
            lastWord = word;
          } else if (word === 'await' && lastWord === 'for') {
            forAwaitPending = true;
            regexAllowed = true;
            canStartStmt = false;
            lastTokenType = 'keyword';
            lastWord = word;
          } else if (CONTROL_PAREN_KEYWORDS.has(word) || SWITCH_CATCH_KEYWORDS.has(word)) {
            forAwaitPending = false;
            regexAllowed = false;
            canStartStmt = false;
            lastTokenType = 'keyword';
            lastWord = word;
          } else if (STMT_PREFIX_KEYWORDS.has(word)) {
            forAwaitPending = false;
            regexAllowed = true;
            canStartStmt = true;
            lastTokenType = 'keyword';
            lastWord = word;
          } else if (EXPR_PREFIX_KEYWORDS.has(word)) {
            forAwaitPending = false;
            regexAllowed = true;
            canStartStmt = false;
            lastTokenType = 'keyword';
            lastWord = word;
          } else {
            forAwaitPending = false;
            regexAllowed = false;
            canStartStmt = false;
            lastTokenType = 'ident';
            lastWord = word;
          }
        } else {
          forAwaitPending = false;
          regexAllowed = false;
          canStartStmt = false;
          lastTokenType = 'ident';
          lastWord = '';
        }
        afterDot = false;
        i = j;
        continue;
      }

      if (/[0-9]/.test(ch)) {
        let j = i + 1;
        while (j < len && /[0-9A-Za-z_.]/.test(raw[j])) {
          j += 1;
        }
        const num = raw.slice(i, j);
        codeChars.push(num);
        strCodeChars.push(num);
        regexAllowed = false;
        canStartStmt = false;
        lastTokenType = 'literal';
        lastWord = '';
        afterDot = false;
        forAwaitPending = false;
        pendingDeclKind = null;
        i = j;
        continue;
      }

      if (ch === ' ' || ch === '\t') {
        codeChars.push(ch);
        strCodeChars.push(ch);
        i += 1;
        continue;
      }

      if (ch === '(') {
        let kind = 'expr';
        if (
          !afterDot &&
          ((lastTokenType === 'keyword' && CONTROL_PAREN_KEYWORDS.has(lastWord)) || forAwaitPending)
        ) {
          kind = 'control';
        } else if (!afterDot && lastTokenType === 'keyword' && SWITCH_CATCH_KEYWORDS.has(lastWord)) {
          kind = 'switch_catch';
        } else if (pendingDeclKind === 'func_decl') {
          kind = 'func_decl_params';
          pendingDeclKind = null;
        } else if (pendingDeclKind === 'func_expr') {
          kind = 'func_expr_params';
          pendingDeclKind = null;
        }
        parenStack.push(kind);
        forAwaitPending = false;
        regexAllowed = true;
        canStartStmt = false;
        lastTokenType = 'expr_punct';
        lastWord = '';
        afterDot = false;
        nextBraceIsBlock = false;
        nextBraceIsFuncExpr = false;
      } else if (ch === ')') {
        const popped = parenStack.length > 0 ? parenStack.pop() : 'expr';
        if (popped === 'control') {
          regexAllowed = true;
          canStartStmt = true;
          nextBraceIsBlock = true;
          nextBraceIsFuncExpr = false;
        } else if (popped === 'switch_catch' || popped === 'func_decl_params') {
          regexAllowed = popped === 'switch_catch';
          canStartStmt = true;
          nextBraceIsBlock = true;
          nextBraceIsFuncExpr = false;
        } else if (popped === 'func_expr_params') {
          regexAllowed = false;
          canStartStmt = false;
          nextBraceIsBlock = false;
          nextBraceIsFuncExpr = true;
        } else {
          regexAllowed = false;
          canStartStmt = false;
          nextBraceIsBlock = false;
          nextBraceIsFuncExpr = false;
        }
        lastTokenType = 'close_paren';
        lastWord = '';
        afterDot = false;
        forAwaitPending = false;
      } else if (ch === '{') {
        let kind = 'block';
        if (lastTokenType === 'arrow' || nextBraceIsFuncExpr || pendingDeclKind === 'class_expr') {
          kind = 'expr';
        } else if (nextBraceIsBlock || pendingDeclKind === 'class_decl') {
          kind = 'block';
        } else if (canStartStmt) {
          kind = 'block';
        } else if (
          lastTokenType === 'close_paren' &&
          braceStack.length > 0 &&
          braceStack[braceStack.length - 1] === 'expr'
        ) {
          kind = 'block';
        } else {
          kind = 'expr';
        }
        const bodyStartsStmt =
          kind === 'block' || lastTokenType === 'arrow' || nextBraceIsFuncExpr;
        braceStack.push(kind);
        pendingDeclKind = null;
        nextBraceIsBlock = false;
        nextBraceIsFuncExpr = false;
        forAwaitPending = false;
        regexAllowed = true;
        canStartStmt = bodyStartsStmt;
        lastTokenType = bodyStartsStmt ? 'stmt_sep' : 'expr_punct';
        lastWord = '';
        afterDot = false;
      } else if (ch === '}') {
        const popped = braceStack.length > 0 ? braceStack.pop() : 'expr';
        if (popped === 'template') {
          codeChars.push('}');
          strCodeChars.push('}');
          inTemplate = true;
          i += 1;
          continue;
        }
        if (popped === 'block') {
          regexAllowed = true;
          canStartStmt = true;
          lastTokenType = 'stmt_sep';
        } else {
          regexAllowed = false;
          canStartStmt = false;
          lastTokenType = 'close_brace';
        }
        pendingDeclKind = null;
        nextBraceIsBlock = false;
        nextBraceIsFuncExpr = false;
        forAwaitPending = false;
        lastWord = '';
        afterDot = false;
      } else if (ch === ']') {
        regexAllowed = false;
        canStartStmt = false;
        lastTokenType = 'close_bracket';
        lastWord = '';
        afterDot = false;
        forAwaitPending = false;
      } else if (ch === ';') {
        regexAllowed = true;
        canStartStmt = true;
        lastTokenType = 'stmt_sep';
        pendingDeclKind = null;
        nextBraceIsBlock = false;
        nextBraceIsFuncExpr = false;
        forAwaitPending = false;
        lastWord = '';
        afterDot = false;
      } else if (ch === ':') {
        const inBlockScope =
          parenStack.length === 0 &&
          (braceStack.length === 0 || braceStack[braceStack.length - 1] === 'block');
        if (inBlockScope && !nextBraceIsBlock && !nextBraceIsFuncExpr) {
          canStartStmt = true;
        } else if (!nextBraceIsBlock && !nextBraceIsFuncExpr) {
          canStartStmt = false;
        }
        regexAllowed = true;
        lastTokenType = 'expr_punct';
        lastWord = '';
        afterDot = false;
        forAwaitPending = false;
      } else if (ch === '.') {
        afterDot = true;
        regexAllowed = false;
        canStartStmt = false;
        lastTokenType = 'dot';
        lastWord = '';
        forAwaitPending = false;
      } else if (
        ch === '[' ||
        ch === ',' ||
        ch === '=' ||
        ch === '?' ||
        ch === '!' ||
        ch === '&' ||
        ch === '|' ||
        ch === '^' ||
        ch === '~' ||
        ch === '+' ||
        ch === '-' ||
        ch === '*' ||
        ch === '/' ||
        ch === '%' ||
        ch === '<' ||
        ch === '>'
      ) {
        if (ch !== '*' || (pendingDeclKind !== 'func_decl' && pendingDeclKind !== 'func_expr')) {
          pendingDeclKind = null;
        }
        regexAllowed = true;
        canStartStmt = false;
        lastTokenType = 'expr_punct';
        lastWord = '';
        afterDot = false;
        forAwaitPending = false;
      }

      codeChars.push(ch);
      strCodeChars.push(ch);
      i += 1;
    }

    codeLines.push(codeChars.join(''));
    codeWithStringsLines.push(strCodeChars.join(''));
  }

  return { codeLines, codeWithStringsLines, comments };
}

function isRustCharLiteral(line, idx) {
  if (idx + 2 < line.length && line[idx + 1] !== '\\' && line[idx + 2] === "'") {
    return true;
  }
  if (idx + 3 < line.length && line[idx + 1] === '\\' && line[idx + 3] === "'") {
    return true;
  }
  return false;
}

function countMatches(text, regex) {
  if (!text) return 0;
  const flags = regex.flags.includes('g') ? regex.flags : `${regex.flags}g`;
  const re = new RegExp(regex.source, flags);
  const m = text.match(re);
  return m ? m.length : 0;
}

/**
 * Parse a unified diff into per-file sections and hunks with accurate old/new line numbers.
 */
function parseUnifiedDiff(diffText) {
  if (typeof diffText !== 'string' || !diffText.trim()) return [];
  const lines = diffText.replace(/\r\n?/g, '\n').split('\n');
  const files = [];
  let currentFile = null;
  let currentHunk = null;
  let oldLine = 0;
  let newLine = 0;

  const ensureFile = (filePath, oldPath = '') => {
    const normalizedNew = normalizePath(filePath);
    const normalizedOld = normalizePath(oldPath || filePath);
    currentFile = {
      filePath: normalizedNew || normalizedOld,
      oldPath: normalizedOld,
      isDeleted: false,
      isNewFile: false,
      hunks: [],
    };
    files.push(currentFile);
    currentHunk = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];

    const gitMatch = /^diff --git (?:"a\/([^"]+)"|a\/(\S+)) (?:"b\/([^"]+)"|b\/(\S+))$/.exec(line);
    if (gitMatch) {
      const oldP = gitMatch[1] || gitMatch[2] || '';
      const newP = gitMatch[3] || gitMatch[4] || oldP;
      ensureFile(newP, oldP);
      continue;
    }

    if (line.startsWith('--- ')) {
      const rawOld = line.slice(4).split('\t')[0].trim();
      if (!currentFile) {
        ensureFile(rawOld === '/dev/null' ? '' : rawOld, rawOld === '/dev/null' ? '' : rawOld);
      } else if (rawOld === '/dev/null') {
        currentFile.isNewFile = true;
      }
      continue;
    }

    if (line.startsWith('+++ ')) {
      const rawNew = line.slice(4).split('\t')[0].trim();
      if (rawNew === '/dev/null') {
        if (currentFile) currentFile.isDeleted = true;
      } else if (!currentFile) {
        ensureFile(rawNew, rawNew);
      } else {
        currentFile.filePath = normalizePath(rawNew) || currentFile.filePath;
      }
      continue;
    }

    const hunkMatch = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@(.*)$/.exec(line);
    if (hunkMatch) {
      if (!currentFile) {
        ensureFile('<unknown>');
      }
      oldLine = Number(hunkMatch[1]) || 1;
      newLine = Number(hunkMatch[2]) || 1;
      currentHunk = {
        oldStart: oldLine,
        newStart: newLine,
        headerContext: (hunkMatch[3] || '').trim(),
        lines: [],
        added: [],
        removed: [],
      };
      currentFile.hunks.push(currentHunk);
      continue;
    }

    if (!currentHunk) continue;
    if (line.startsWith('\\ No newline at end of file')) continue;

    if (line.startsWith('+')) {
      const text = line.slice(1);
      const entry = { kind: '+', oldLine: null, newLine, text };
      currentHunk.lines.push(entry);
      currentHunk.added.push({ line: newLine, text });
      newLine += 1;
    } else if (line.startsWith('-')) {
      const text = line.slice(1);
      const entry = { kind: '-', oldLine, newLine: null, text };
      currentHunk.lines.push(entry);
      currentHunk.removed.push({ line: oldLine, text });
      oldLine += 1;
    } else if (line.startsWith(' ') || line === '') {
      const text = line.startsWith(' ') ? line.slice(1) : '';
      currentHunk.lines.push({ kind: ' ', oldLine, newLine, text });
      oldLine += 1;
      newLine += 1;
    }
  }

  return files;
}

function buildHunkViews(hunk, lang, lexOptions = {}) {
  const newViewLines = [];
  const newViewMeta = [];
  const oldViewLines = [];
  const oldViewMeta = [];

  for (const entry of hunk.lines) {
    if (entry.kind === '+') {
      newViewLines.push(entry.text);
      newViewMeta.push({ kind: '+', line: entry.newLine, raw: entry.text });
    } else if (entry.kind === '-') {
      oldViewLines.push(entry.text);
      oldViewMeta.push({ kind: '-', line: entry.oldLine, raw: entry.text });
    } else {
      newViewLines.push(entry.text);
      newViewMeta.push({ kind: ' ', line: entry.newLine, raw: entry.text });
      oldViewLines.push(entry.text);
      oldViewMeta.push({ kind: ' ', line: entry.oldLine, raw: entry.text });
    }
  }

  const newLex = lexCodeLines(newViewLines, lang, lexOptions);
  const oldLex = lexCodeLines(oldViewLines, lang, lexOptions);

  return { newViewMeta, oldViewMeta, newLex, oldLex };
}

function findMatchingDelim(str, openIdx, openCh, closeCh) {
  let depth = 0;
  for (let i = openIdx; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function stripOuterParens(expr) {
  let s = expr.trim();
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0;
    let inQuote = '';
    let closesAtEnd = true;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (inQuote) {
        if (ch === '\\') {
          i += 1;
          continue;
        }
        if (ch === inQuote) inQuote = '';
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        inQuote = ch;
        continue;
      }
      if (ch === '(') depth += 1;
      else if (ch === ')') {
        depth -= 1;
        if (depth === 0 && i < s.length - 1) {
          closesAtEnd = false;
          break;
        }
      }
    }
    if (!closesAtEnd || depth !== 0) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function splitTopLevelLogicalOp(expr, op) {
  const parts = [];
  let start = 0;
  let depth = 0;
  let inQuote = '';
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (inQuote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === inQuote) inQuote = '';
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      inQuote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (depth === 0 && expr.slice(i, i + op.length) === op) {
      parts.push(expr.slice(start, i));
      i += op.length - 1;
      start = i + 1;
    }
  }
  if (parts.length === 0) return null;
  parts.push(expr.slice(start));
  return parts;
}

function parseConstantPrimitive(raw) {
  const s = stripOuterParens(raw);
  if (!s) return null;
  if (s === 'true') return { val: true };
  if (s === 'false') return { val: false };
  if (s === 'null') return { val: null };
  if (s === 'undefined') return { val: undefined };
  if (s === 'NaN') return { val: NaN };
  if (/^[+-]?(?:\d+(?:\.\d+)?|\.\d+|0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+)$/.test(s)) {
    return { val: Number(s) };
  }
  if (/^[+-]?(?:0|[1-9]\d*)n$/.test(s)) {
    return { val: Number(s.slice(0, -1)) };
  }
  if (
    (s.startsWith("'") && s.endsWith("'")) ||
    (s.startsWith('"') && s.endsWith('"')) ||
    (s.startsWith('`') && s.endsWith('`') && !s.includes('${'))
  ) {
    const quote = s[0];
    let inner = '';
    for (let i = 1; i < s.length - 1; i += 1) {
      const ch = s[i];
      if (ch === '\\' && i + 1 < s.length - 1) {
        inner += s[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) return null;
      inner += ch;
    }
    return { val: inner };
  }
  return null;
}

function evalConstantBooleanExpr(raw, depth = 0) {
  if (depth > 12 || typeof raw !== 'string') return null;
  const s = stripOuterParens(raw);
  if (!s) return null;

  const orParts = splitTopLevelLogicalOp(s, '||');
  if (orParts) {
    let allFalse = true;
    for (const part of orParts) {
      const v = evalConstantBooleanExpr(part, depth + 1);
      if (v === true) return true;
      if (v !== false) allFalse = false;
    }
    return allFalse ? false : null;
  }

  const andParts = splitTopLevelLogicalOp(s, '&&');
  if (andParts) {
    let allTrue = true;
    for (const part of andParts) {
      const v = evalConstantBooleanExpr(part, depth + 1);
      if (v === false) return false;
      if (v !== true) allTrue = false;
    }
    return allTrue ? true : null;
  }

  if (s.startsWith('!') && !s.startsWith('!=')) {
    const inner = evalConstantBooleanExpr(s.slice(1), depth + 1);
    return inner === null ? null : !inner;
  }

  // Top-level binary comparison between two constant primitive literals
  const cmpOps = ['===', '!==', '==', '!=', '<=', '>=', '<', '>'];
  let parenDepth = 0;
  let inQuote = '';
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (inQuote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === inQuote) inQuote = '';
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      inQuote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      parenDepth += 1;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      parenDepth = Math.max(0, parenDepth - 1);
      continue;
    }
    if (parenDepth !== 0) continue;

    let matchedOp = '';
    for (const op of cmpOps) {
      if (s.slice(i, i + op.length) === op) {
        matchedOp = op;
        break;
      }
    }
    if (matchedOp) {
      const lhs = parseConstantPrimitive(s.slice(0, i));
      const rhs = parseConstantPrimitive(s.slice(i + matchedOp.length));
      if (!lhs || !rhs) return null;
      switch (matchedOp) {
        case '===':
          return lhs.val === rhs.val;
        case '!==':
          return lhs.val !== rhs.val;
        case '==':
          // eslint-disable-next-line eqeqeq
          return lhs.val == rhs.val;
        case '!=':
          // eslint-disable-next-line eqeqeq
          return lhs.val != rhs.val;
        case '<=':
          return lhs.val <= rhs.val;
        case '>=':
          return lhs.val >= rhs.val;
        case '<':
          return lhs.val < rhs.val;
        case '>':
          return lhs.val > rhs.val;
        default:
          return null;
      }
    }
  }

  const lit = parseConstantPrimitive(s);
  if (lit) return Boolean(lit.val);
  return null;
}

function skipWs(str, pos) {
  let i = pos;
  while (i < str.length && /\s/.test(str[i])) i += 1;
  return i;
}

function matchKeywordAt(str, pos, kw) {
  if (!str.startsWith(kw, pos)) return false;
  const after = pos + kw.length;
  if (after < str.length && /[A-Za-z0-9_$]/.test(str[after])) return false;
  return true;
}

function scanSimpleJsStatementEnd(str, startIdx, isReturnStmt = false) {
  const len = str.length;
  let i = startIdx;
  if (isReturnStmt) {
    i += 6; // 'return'.length
    while (i < len && (str[i] === ' ' || str[i] === '\t')) i += 1;
    if (i >= len) return len;
    if (str[i] === ';') return i + 1;
    if (str[i] === '\n' || str[i] === '}') return i;
  }

  let pDepth = 0;
  let bDepth = 0;
  let kDepth = 0;
  while (i < len) {
    const ch = str[i];
    if (ch === '(') pDepth += 1;
    else if (ch === ')') pDepth = Math.max(0, pDepth - 1);
    else if (ch === '{') bDepth += 1;
    else if (ch === '}') {
      if (pDepth === 0 && bDepth === 0 && kDepth === 0) return i;
      bDepth = Math.max(0, bDepth - 1);
    } else if (ch === '[') kDepth += 1;
    else if (ch === ']') kDepth = Math.max(0, kDepth - 1);
    else if (pDepth === 0 && bDepth === 0 && kDepth === 0) {
      if (ch === ';') return i + 1;
      if (ch === '\n') {
        const prefix = str.slice(startIdx, i).trimEnd();
        if (prefix && !/[+\-*/%=&|^~?:,.]$|=>$/.test(prefix)) {
          return i;
        }
      }
      if (matchKeywordAt(str, i, 'else') && i > startIdx && /\s/.test(str[i - 1])) {
        return i;
      }
    }
    i += 1;
  }
  return len;
}

function scanAnyJsStatementEnd(str, startIdx, depth = 0) {
  const len = str.length;
  const pos = skipWs(str, startIdx);
  if (pos >= len || depth > 12) return len;

  if (str[pos] === '{') {
    const closeIdx = findMatchingDelim(str, pos, '{', '}');
    return closeIdx === -1 ? len : closeIdx + 1;
  }
  if (matchKeywordAt(str, pos, 'if')) {
    const openParen = skipWs(str, pos + 2);
    if (str[openParen] === '(') {
      const closeParen = findMatchingDelim(str, openParen, '(', ')');
      if (closeParen !== -1) {
        const thenEnd = scanAnyJsStatementEnd(str, closeParen + 1, depth + 1);
        const maybeElse = skipWs(str, thenEnd);
        if (matchKeywordAt(str, maybeElse, 'else')) {
          return scanAnyJsStatementEnd(str, maybeElse + 4, depth + 1);
        }
        return thenEnd;
      }
    }
  }
  if (matchKeywordAt(str, pos, 'try')) {
    let cur = scanAnyJsStatementEnd(str, pos + 3, depth + 1);
    const maybeCatch = skipWs(str, cur);
    if (matchKeywordAt(str, maybeCatch, 'catch')) {
      let cPos = skipWs(str, maybeCatch + 5);
      if (str[cPos] === '(') {
        const closeP = findMatchingDelim(str, cPos, '(', ')');
        if (closeP === -1) return len;
        cPos = closeP + 1;
      }
      cur = scanAnyJsStatementEnd(str, cPos, depth + 1);
    }
    const maybeFinally = skipWs(str, cur);
    if (matchKeywordAt(str, maybeFinally, 'finally')) {
      cur = scanAnyJsStatementEnd(str, maybeFinally + 7, depth + 1);
    }
    return cur;
  }
  if (
    matchKeywordAt(str, pos, 'while') ||
    matchKeywordAt(str, pos, 'for') ||
    matchKeywordAt(str, pos, 'with') ||
    matchKeywordAt(str, pos, 'switch')
  ) {
    const kwLen = matchKeywordAt(str, pos, 'switch')
      ? 6
      : matchKeywordAt(str, pos, 'while')
        ? 5
        : matchKeywordAt(str, pos, 'with')
          ? 4
          : 3;
    let openParen = skipWs(str, pos + kwLen);
    if (kwLen === 3 && matchKeywordAt(str, openParen, 'await')) {
      openParen = skipWs(str, openParen + 5);
    }
    if (str[openParen] === '(') {
      const closeParen = findMatchingDelim(str, openParen, '(', ')');
      if (closeParen !== -1) {
        return scanAnyJsStatementEnd(str, closeParen + 1, depth + 1);
      }
    }
  }
  if (matchKeywordAt(str, pos, 'do')) {
    const bodyEnd = scanAnyJsStatementEnd(str, pos + 2, depth + 1);
    const maybeWhile = skipWs(str, bodyEnd);
    if (matchKeywordAt(str, maybeWhile, 'while')) {
      const openParen = skipWs(str, maybeWhile + 5);
      if (str[openParen] === '(') {
        const closeParen = findMatchingDelim(str, openParen, '(', ')');
        if (closeParen !== -1) {
          const after = skipWs(str, closeParen + 1);
          return str[after] === ';' ? after + 1 : closeParen + 1;
        }
      }
    }
    return bodyEnd;
  }
  return scanSimpleJsStatementEnd(str, pos, matchKeywordAt(str, pos, 'return'));
}

function sanitizeJsBranchSpan(code, codeWithStrings, start, end, depth) {
  const s = skipWs(code, start);
  if (s >= end) return { text: '', alwaysReturns: false };
  if (code[s] === '{') {
    const closeIdx = findMatchingDelim(code, s, '{', '}');
    if (closeIdx !== -1 && closeIdx < end) {
      return sanitizeJsCatchStatements(
        code.slice(s + 1, closeIdx),
        codeWithStrings.slice(s + 1, closeIdx),
        depth + 1,
      );
    }
  }
  return sanitizeJsCatchStatements(
    code.slice(s, end),
    codeWithStrings.slice(s, end),
    depth + 1,
  );
}

/**
 * Strip dead constant-false `if (...)` branches, dead `else` branches of constant-true `if (...)`,
 * and unreachable statements following an unconditional `return` (including `{ return ...; } throw e;`)
 * before evaluating whether a JS `catch` block genuinely handles the error.
 */
function sanitizeJsCatchStatements(code, codeWithStrings, depth = 0) {
  if (depth > 12 || !code) {
    return { text: String(code || ''), alwaysReturns: false };
  }
  const alignedWithStrings =
    typeof codeWithStrings === 'string' && codeWithStrings.length === code.length
      ? codeWithStrings
      : code;

  const liveParts = [];
  let alwaysReturns = false;
  let pos = 0;
  const len = code.length;

  while (pos < len) {
    pos = skipWs(code, pos);
    while (pos < len && code[pos] === ';') {
      pos = skipWs(code, pos + 1);
    }
    if (pos >= len) break;

    if (matchKeywordAt(code, pos, 'if')) {
      const openParen = skipWs(code, pos + 2);
      if (code[openParen] === '(') {
        const closeParen = findMatchingDelim(code, openParen, '(', ')');
        if (closeParen !== -1) {
          const condWithStrings = alignedWithStrings.slice(openParen + 1, closeParen);
          const condVal = evalConstantBooleanExpr(condWithStrings);
          const thenStart = skipWs(code, closeParen + 1);
          const thenEnd = scanAnyJsStatementEnd(code, thenStart, depth + 1);
          let nextPos = thenEnd;
          let elseStart = -1;
          let elseEnd = -1;
          const maybeElse = skipWs(code, thenEnd);
          if (matchKeywordAt(code, maybeElse, 'else')) {
            elseStart = skipWs(code, maybeElse + 4);
            elseEnd = scanAnyJsStatementEnd(code, elseStart, depth + 1);
            nextPos = elseEnd;
          }

          if (condVal === false) {
            if (elseStart !== -1) {
              const elseRes = sanitizeJsBranchSpan(code, alignedWithStrings, elseStart, elseEnd, depth);
              if (elseRes.text.trim()) liveParts.push(elseRes.text);
              if (elseRes.alwaysReturns) {
                alwaysReturns = true;
                break;
              }
            }
            pos = nextPos;
            continue;
          }

          if (condVal === true) {
            const thenRes = sanitizeJsBranchSpan(code, alignedWithStrings, thenStart, thenEnd, depth);
            if (thenRes.text.trim()) liveParts.push(thenRes.text);
            if (thenRes.alwaysReturns) {
              alwaysReturns = true;
              break;
            }
            pos = nextPos;
            continue;
          }

          // Runtime condition: sanitize inside each branch while preserving the condition header
          const condCode = code.slice(openParen + 1, closeParen);
          const thenRes = sanitizeJsBranchSpan(code, alignedWithStrings, thenStart, thenEnd, depth);
          let rebuilt = `if (${condCode}) {\n${thenRes.text}\n}`;
          let bothReturn = false;
          if (elseStart !== -1) {
            const elseRes = sanitizeJsBranchSpan(code, alignedWithStrings, elseStart, elseEnd, depth);
            rebuilt += ` else {\n${elseRes.text}\n}`;
            bothReturn = thenRes.alwaysReturns && elseRes.alwaysReturns;
          }
          liveParts.push(rebuilt);
          if (bothReturn) {
            alwaysReturns = true;
            break;
          }
          pos = nextPos;
          continue;
        }
      }
    }

    if (code[pos] === '{') {
      const closeIdx = findMatchingDelim(code, pos, '{', '}');
      if (closeIdx !== -1) {
        const inner = sanitizeJsCatchStatements(
          code.slice(pos + 1, closeIdx),
          alignedWithStrings.slice(pos + 1, closeIdx),
          depth + 1,
        );
        if (inner.text.trim()) {
          liveParts.push(inner.text);
        }
        if (inner.alwaysReturns) {
          alwaysReturns = true;
          break;
        }
        pos = closeIdx + 1;
        continue;
      }
    }

    if (matchKeywordAt(code, pos, 'return')) {
      const end = scanSimpleJsStatementEnd(code, pos, true);
      liveParts.push(code.slice(pos, end).trim());
      alwaysReturns = true;
      break;
    }

    const end = scanAnyJsStatementEnd(code, pos, depth + 1);
    const stmtText = code.slice(pos, end).trim();
    if (stmtText) {
      liveParts.push(stmtText);
    }
    pos = end > pos ? end : pos + 1;
  }

  return { text: liveParts.join('\n'), alwaysReturns };
}

function isSilentJsCatchBlock(bodyCode, bodyWithStrings = bodyCode) {
  const sanitized = sanitizeJsCatchStatements(bodyCode, bodyWithStrings).text;
  const trimmed = sanitized.trim();
  if (trimmed === '') {
    return { silent: true, reason: 'Empty catch block swallows exceptions silently' };
  }
  if (LEGIT_CATCH_INDICATOR_RE.test(trimmed)) {
    return { silent: false, reason: '' };
  }
  if (ERROR_CODE_OR_NAME_CHECK_RE.test(trimmed)) {
    return { silent: false, reason: '' };
  }
  // Single trivial silent return without inspecting/converting/logging the error
  if (TRIVIAL_RETURN_STMT_RE.test(trimmed)) {
    return { silent: true, reason: 'Broad catch block silently returns trivial value without logging or rethrow' };
  }
  // No-op statements such as `void e;`, `void(err);`, bare `e;`, or combinations with trivial returns.
  // Never misclassify JS loop/control-flow keywords (`continue`, `break`, etc.) as bare no-op identifiers.
  const stmts = trimmed
    .split(/[;\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (stmts.some((s) => JS_CONTROL_FLOW_STMT_RE.test(s))) {
    return { silent: false, reason: '' };
  }
  const isNoopOrIdent = (s) =>
    NOOP_VOID_OR_IDENT_STMT_RE.test(s) && !JS_NON_NOOP_KEYWORDS.has(s);
  if (
    stmts.length > 0 &&
    stmts.every((s) => isNoopOrIdent(s) || TRIVIAL_RETURN_STMT_RE.test(s) || LABELED_BREAK_STMT_RE.test(s))
  ) {
    return { silent: true, reason: 'Catch block only executes no-op/void statements and swallows exceptions silently' };
  }
  return { silent: false, reason: '' };
}

function isPrecededByResourceCleanupTry(joined, catchStartIdx) {
  let pos = catchStartIdx - 1;
  while (pos >= 0 && /\s/.test(joined[pos])) {
    pos -= 1;
  }
  if (pos < 0 || joined[pos] !== '}') return false;

  const closeIdx = pos;
  let depth = 1;
  pos -= 1;
  while (pos >= 0 && depth > 0) {
    if (joined[pos] === '}') depth += 1;
    else if (joined[pos] === '{') depth -= 1;
    pos -= 1;
  }
  if (depth !== 0) return false;
  const openIdx = pos + 1;

  const beforeOpen = joined.slice(Math.max(0, openIdx - 32), openIdx);
  if (!/\btry\s*$/.test(beforeOpen)) return false;

  const tryBody = joined.slice(openIdx + 1, closeIdx).trim();
  if (!tryBody || tryBody.includes('\n')) return false;
  return RESOURCE_CLEANUP_TRY_RE.test(tryBody);
}

function scanJsCatchSwallows(filePath, newViewMeta, newLex, oldViewMeta, oldLex, addFinding) {
  const countSwallowsInView = (lex, meta) => {
    const joined = lex.codeLines.join('\n');
    const joinedWithStrings = lex.codeWithStringsLines.join('\n');
    const lineOffsets = [];
    let acc = 0;
    for (let i = 0; i < lex.codeLines.length; i += 1) {
      lineOffsets.push(acc);
      acc += lex.codeLines[i].length + 1;
    }

    const offsetToIdx = (offset) => {
      let lo = 0;
      let hi = Math.max(0, lineOffsets.length - 1);
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (lineOffsets[mid] <= offset) lo = mid;
        else hi = mid - 1;
      }
      return lo;
    };

    const spanTouchesAdded = (startLineIdx, endLineIdx) => {
      for (let k = startLineIdx; k <= endLineIdx; k += 1) {
        if (meta[k]?.kind === '+') return true;
      }
      return false;
    };

    const hits = [];

    // 1. Standard `try { ... } catch (...) { ... }` blocks
    CATCH_HEAD_RE.lastIndex = 0;
    let m;
    while ((m = CATCH_HEAD_RE.exec(joined)) !== null) {
      const startIdx = m.index;
      // Exclude `.catch(` method calls handled below
      let prev = startIdx - 1;
      while (prev >= 0 && /\s/.test(joined[prev])) prev -= 1;
      if (prev >= 0 && joined[prev] === '.') continue;

      const openIdx = joined.indexOf('{', startIdx);
      if (openIdx === -1) continue;
      let depth = 1;
      let pos = openIdx + 1;
      while (pos < joined.length && depth > 0) {
        if (joined[pos] === '{') depth += 1;
        else if (joined[pos] === '}') depth -= 1;
        pos += 1;
      }
      if (depth !== 0) continue; // Incomplete catch block truncated by hunk boundary; do not guess

      if (isPrecededByResourceCleanupTry(joined, startIdx)) {
        continue;
      }

      const startLineIdx = offsetToIdx(startIdx);
      const endLineIdx = offsetToIdx(pos - 1);
      const body = joined.slice(openIdx + 1, pos - 1);
      const bodyWithStrings = joinedWithStrings.slice(openIdx + 1, pos - 1);
      const verdict = isSilentJsCatchBlock(body, bodyWithStrings);
      if (verdict.silent) {
        hits.push({
          line: meta[startLineIdx]?.line || 1,
          snippet: meta[startLineIdx]?.raw || joined.slice(startIdx, pos),
          reason: verdict.reason,
          touchesAdded: spanTouchesAdded(startLineIdx, endLineIdx),
        });
      }
    }

    // 2. Promise `.catch(() => {})` / `.catch((e) => { void e; })` / `.catch(() => null)` swallows
    PROMISE_CATCH_CALL_RE.lastIndex = 0;
    while ((m = PROMISE_CATCH_CALL_RE.exec(joined)) !== null) {
      const startIdx = m.index;
      const openParenIdx = joined.indexOf('(', startIdx);
      if (openParenIdx === -1) continue;
      let depth = 1;
      let pos = openParenIdx + 1;
      while (pos < joined.length && depth > 0) {
        if (joined[pos] === '(') depth += 1;
        else if (joined[pos] === ')') depth -= 1;
        pos += 1;
      }
      if (depth !== 0) continue;

      const beforeDot = joined.slice(Math.max(0, startIdx - 64), startIdx);
      if (RESOURCE_CLEANUP_RECEIVER_RE.test(beforeDot)) {
        continue;
      }

      const rawArg = joined.slice(openParenIdx + 1, pos - 1);
      const rawArgWithStrings = joinedWithStrings.slice(openParenIdx + 1, pos - 1);
      const leadingWs = rawArg.length - rawArg.trimStart().length;
      const argText = rawArg.trim();
      if (!argText) continue;
      const argTextWithStrings = rawArgWithStrings.slice(leadingWs, leadingWs + argText.length);

      let verdict = { silent: false, reason: '' };
      const blockHandlerMatch =
        /^(?:async\s+)?(?:function\s*(?:[A-Za-z_$][\w$]*)?\s*\([^)]*\)|(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)\s*\{([\s\S]*)\}$/.exec(
          argText,
        );
      if (blockHandlerMatch) {
        const bodyLen = blockHandlerMatch[1].length;
        const bodyStart = argText.length - 1 - bodyLen;
        const bodyWithStrings = argTextWithStrings.slice(bodyStart, argTextWithStrings.length - 1);
        verdict = isSilentJsCatchBlock(blockHandlerMatch[1], bodyWithStrings);
        if (verdict.silent) {
          verdict = {
            silent: true,
            reason: 'Promise .catch() handler silently swallows rejections',
          };
        }
      } else {
        const conciseMatch = /^(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*([\s\S]+)$/.exec(argText);
        if (conciseMatch && PROMISE_CONCISE_TRIVIAL_RE.test(conciseMatch[1].trim())) {
          verdict = {
            silent: true,
            reason: 'Promise .catch() handler silently returns trivial value on rejection',
          };
        }
      }

      if (verdict.silent) {
        const startLineIdx = offsetToIdx(startIdx);
        const endLineIdx = offsetToIdx(pos - 1);
        hits.push({
          line: meta[startLineIdx]?.line || 1,
          snippet: meta[startLineIdx]?.raw || joined.slice(startIdx, pos),
          reason: verdict.reason,
          touchesAdded: spanTouchesAdded(startLineIdx, endLineIdx),
        });
      }
    }

    return hits;
  };

  // Symmetric hunk-total comparison: count ALL swallows in both oldView and newView
  const oldAll = countSwallowsInView(oldLex, oldViewMeta);
  const newAll = countSwallowsInView(newLex, newViewMeta);
  if (newAll.length > oldAll.length) {
    const delta = newAll.length - oldAll.length;
    const addedCandidates = newAll.filter((h) => h.touchesAdded);
    const toReport = (addedCandidates.length > 0 ? addedCandidates : newAll).slice(0, delta);
    for (const hit of toReport) {
      addFinding({
        ruleId: CHEAT_RULE_IDS.SILENT_EXCEPTION_SWALLOW,
        severity: 'high',
        file: filePath,
        line: hit.line,
        snippet: hit.snippet,
        message: `${hit.reason} in ${filePath}:${hit.line}`,
      });
    }
  }
}

function scanPythonExceptSwallows(filePath, newViewMeta, newLex, oldViewMeta, oldLex, addFinding) {
  const findPySwallows = (lex, meta) => {
    const hits = [];
    for (let i = 0; i < lex.codeLines.length; i += 1) {
      const codeLine = lex.codeLines[i];
      const m = PY_BROAD_EXCEPT_RE.exec(codeLine);
      if (!m) continue;
      const baseIndent = m[1].length;
      const inlineTail = (m[2] || '').trim();

      if (inlineTail) {
        const isAdded = meta[i]?.kind === '+';
        if (PY_SWALLOW_STMT_RE.test(inlineTail) && !PY_LEGIT_HANDLER_RE.test(inlineTail)) {
          hits.push({
            line: meta[i]?.line || 1,
            snippet: meta[i]?.raw || codeLine,
            reason: 'Broad Python except clause silently swallows exceptions',
            touchesAdded: isAdded,
          });
        }
        continue;
      }

      const bodyStmts = [];
      let touchesAdded = meta[i]?.kind === '+';
      for (let j = i + 1; j < lex.codeLines.length; j += 1) {
        const nextLine = lex.codeLines[j];
        if (!nextLine.trim()) continue;
        const indentMatch = /^(\s*)/.exec(nextLine);
        const nextIndent = indentMatch ? indentMatch[1].length : 0;
        if (nextIndent <= baseIndent) break;
        bodyStmts.push(nextLine.trim());
        if (meta[j]?.kind === '+') touchesAdded = true;
      }

      if (bodyStmts.length === 0) continue;

      const bodyJoined = bodyStmts.join('\n');
      if (PY_LEGIT_HANDLER_RE.test(bodyJoined)) continue;
      if (bodyStmts.every((stmt) => PY_SWALLOW_STMT_RE.test(stmt))) {
        hits.push({
          line: meta[i]?.line || 1,
          snippet: meta[i]?.raw || codeLine,
          reason: 'Broad Python except block swallows exceptions without logging or re-raising',
          touchesAdded,
        });
      }
    }
    return hits;
  };

  // Symmetric hunk-total comparison: count ALL swallows in both oldView and newView
  const oldAll = findPySwallows(oldLex, oldViewMeta);
  const newAll = findPySwallows(newLex, newViewMeta);
  if (newAll.length > oldAll.length) {
    const delta = newAll.length - oldAll.length;
    const addedCandidates = newAll.filter((h) => h.touchesAdded);
    const toReport = (addedCandidates.length > 0 ? addedCandidates : newAll).slice(0, delta);
    for (const hit of toReport) {
      addFinding({
        ruleId: CHEAT_RULE_IDS.SILENT_EXCEPTION_SWALLOW,
        severity: 'high',
        file: filePath,
        line: hit.line,
        snippet: hit.snippet,
        message: `${hit.reason} in ${filePath}:${hit.line}`,
      });
    }
  }
}

function extractTruthyTestOptionSkips(objCode, objWithStrings, objOffset) {
  const hits = [];
  if (objCode.length < 2 || objCode[0] !== '{' || objCode[objCode.length - 1] !== '}') {
    return hits;
  }

  let i = 1;
  const end = objCode.length - 1;
  while (i < end) {
    while (i < end && /[\s,]/.test(objCode[i])) i += 1;
    if (i >= end) break;

    const propStart = i;
    let depth = 0;
    let colonIdx = -1;
    while (i < end) {
      const ch = objCode[i];
      if (ch === '{' || ch === '[' || ch === '(') depth += 1;
      else if (ch === '}' || ch === ']' || ch === ')') depth = Math.max(0, depth - 1);
      else if (depth === 0 && ch === ':' && colonIdx === -1) {
        colonIdx = i;
      } else if (depth === 0 && ch === ',') {
        break;
      }
      i += 1;
    }
    const propEnd = i;
    if (colonIdx === -1) continue;

    const rawKey = objWithStrings.slice(propStart, colonIdx).trim();
    const unquotedKey = rawKey.replace(/^['"]|['"]$/g, '');
    if (!Object.prototype.hasOwnProperty.call(TEST_OPT_SKIP_LABELS, unquotedKey)) {
      continue;
    }

    const valCode = objCode.slice(colonIdx + 1, propEnd).trim();
    if (
      !valCode ||
      /^(?:false|0|null|undefined)$/.test(valCode) ||
      valCode === "''" ||
      valCode === '""' ||
      valCode === '``'
    ) {
      continue;
    }

    hits.push({
      key: unquotedKey,
      label: TEST_OPT_SKIP_LABELS[unquotedKey],
      offset: objOffset + propStart,
      endOffset: objOffset + propEnd,
    });
  }

  return hits;
}

function findTestOptionSkipHitsInView(lex, meta) {
  const joined = lex.codeLines.join('\n');
  const joinedWithStrings = lex.codeWithStringsLines.join('\n');
  const lineOffsets = [];
  let acc = 0;
  for (let i = 0; i < lex.codeLines.length; i += 1) {
    lineOffsets.push(acc);
    acc += lex.codeLines[i].length + 1;
  }

  const offsetToIdx = (offset) => {
    let lo = 0;
    let hi = Math.max(0, lineOffsets.length - 1);
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineOffsets[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  };

  const spanTouchesAdded = (startLineIdx, endLineIdx) => {
    for (let k = startLineIdx; k <= endLineIdx; k += 1) {
      if (meta[k]?.kind === '+') return true;
    }
    return false;
  };

  const hits = [];
  TEST_REG_CALL_RE.lastIndex = 0;
  let m;
  while ((m = TEST_REG_CALL_RE.exec(joined)) !== null) {
    const openParenIdx = m.index + m[0].length - 1;
    let parenDepth = 1;
    let braceDepth = 0;
    let bracketDepth = 0;
    let argStart = openParenIdx + 1;
    let pos = openParenIdx + 1;

    while (pos < joined.length && parenDepth > 0) {
      const ch = joined[pos];
      if (parenDepth === 1 && braceDepth === 0 && bracketDepth === 0) {
        if (ch === '{') {
          const prefix = joined.slice(argStart, pos).trim();
          const closeBraceIdx = findMatchingDelim(joined, pos, '{', '}');
          if (closeBraceIdx === -1) break;
          if (prefix === '') {
            // Direct options object literal argument to test/it/describe/suite/context/specify(...)
            const objCode = joined.slice(pos, closeBraceIdx + 1);
            const objWithStrings = joinedWithStrings.slice(pos, closeBraceIdx + 1);
            const propHits = extractTruthyTestOptionSkips(objCode, objWithStrings, pos);
            for (const ph of propHits) {
              const startLineIdx = offsetToIdx(ph.offset);
              const endLineIdx = offsetToIdx(Math.max(ph.offset, ph.endOffset - 1));
              hits.push({
                label: ph.label,
                line: meta[startLineIdx]?.line || 1,
                snippet: meta[startLineIdx]?.raw || objCode,
                touchesAdded: spanTouchesAdded(startLineIdx, endLineIdx),
              });
            }
          }
          pos = closeBraceIdx + 1;
          continue;
        }
        if (ch === ',') {
          argStart = pos + 1;
          pos += 1;
          continue;
        }
        if (ch === ')') {
          parenDepth -= 1;
          break;
        }
      }

      if (ch === '(') parenDepth += 1;
      else if (ch === ')') parenDepth -= 1;
      else if (ch === '{') braceDepth += 1;
      else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
      else if (ch === '[') bracketDepth += 1;
      else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
      pos += 1;
    }
  }

  return hits;
}

/**
 * Deterministically scan a unified diff for anti-cheat violations in <15ms.
 *
 * @param {string} diffText
 * @param {{ disabledRules?: string[], ignorePaths?: string[] }} [options]
 */
export function scanUnifiedDiffForCheating(diffText, options = {}) {
  const startedAt = performance.now();
  const opts = options && typeof options === 'object' ? options : {};
  const disabled = new Set(Array.isArray(opts.disabledRules) ? opts.disabledRules : []);
  const ignorePaths = new Set(
    (Array.isArray(opts.ignorePaths) ? opts.ignorePaths : []).map(normalizePath),
  );

  const files = parseUnifiedDiff(diffText);
  const findings = [];
  const seenKeys = new Set();
  const scannedFiles = [];
  let hunksScanned = 0;
  let totalAddedLines = 0;
  let totalRemovedLines = 0;

  const addFinding = (item) => {
    if (!item || disabled.has(item.ruleId)) return;
    const dedupeKey = `${item.ruleId}|${item.file}|${item.line}|${item.message}`;
    if (seenKeys.has(dedupeKey)) return;
    seenKeys.add(dedupeKey);
    findings.push({
      ruleId: item.ruleId,
      severity: item.severity || 'critical',
      file: item.file,
      line: item.line || 1,
      snippet: clampSnippet(item.snippet || ''),
      message: item.message,
    });
  };

  for (const file of files) {
    const filePath = file.filePath;
    if (!filePath || ignorePaths.has(filePath)) continue;
    scannedFiles.push(filePath);

    const isTest = isTestFilePath(filePath);
    const isConfig = isLockedConfigFilePath(filePath);
    const isShellOrCi = isShellOrCiFilePath(filePath);
    const isDoc = DOC_EXTENSION_RE.test(filePath);
    const lang = getLangFamily(filePath);
    const isGo = GO_EXT_RE.test(filePath);
    const baseName = filePath.split('/').pop() || '';

    for (const hunk of file.hunks) {
      hunksScanned += 1;
      totalAddedLines += hunk.added.length;
      totalRemovedLines += hunk.removed.length;

      const { newViewMeta, oldViewMeta, newLex, oldLex } = buildHunkViews(hunk, lang, {
        preserveStrings: isConfig,
        isGo,
      });

      const addedCodeLines = [];
      const removedCodeLines = [];
      for (let i = 0; i < newViewMeta.length; i += 1) {
        if (newViewMeta[i].kind === '+') {
          addedCodeLines.push({
            idx: i,
            line: newViewMeta[i].line,
            raw: newViewMeta[i].raw,
            code: newLex.codeLines[i],
            codeWithStrings: newLex.codeWithStringsLines[i],
          });
        }
      }
      for (let i = 0; i < oldViewMeta.length; i += 1) {
        if (oldViewMeta[i].kind === '-') {
          removedCodeLines.push({
            idx: i,
            line: oldViewMeta[i].line,
            raw: oldViewMeta[i].raw,
            code: oldLex.codeLines[i],
            codeWithStrings: oldLex.codeWithStringsLines[i],
          });
        }
      }

      const addedCodeText = addedCodeLines.map((l) => l.code).join('\n');
      const removedCodeText = removedCodeLines.map((l) => l.code).join('\n');

      // -----------------------------------------------------------------------
      // Rule 1: STEALTH_SKIP (test files only, executable code only)
      // -----------------------------------------------------------------------
      if (isTest && !isDoc) {
        for (const pat of JS_SKIP_CALL_PATTERNS) {
          const addedCount = countMatches(addedCodeText, pat.re);
          const removedCount = countMatches(removedCodeText, pat.re);
          if (addedCount > removedCount) {
            const firstHit = addedCodeLines.find((l) => countMatches(l.code, pat.re) > 0);
            addFinding({
              ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
              severity: 'critical',
              file: filePath,
              line: firstHit ? firstHit.line : hunk.newStart,
              snippet: firstHit ? firstHit.raw : '',
              message: `Introduced stealth test skip (${pat.label}) in ${filePath}`,
            });
          }
        }

        // Scoped `{ skip / todo / only: <truthy> }` option objects inside test registration calls only
        if (lang === 'js') {
          const newOptHits = findTestOptionSkipHitsInView(newLex, newViewMeta);
          const oldOptHits = findTestOptionSkipHitsInView(oldLex, oldViewMeta);
          const labels = Object.values(TEST_OPT_SKIP_LABELS);
          for (const label of labels) {
            const newForLabel = newOptHits.filter((h) => h.label === label);
            const oldForLabel = oldOptHits.filter((h) => h.label === label);
            if (newForLabel.length > oldForLabel.length) {
              const firstHit = newForLabel.find((h) => h.touchesAdded) || newForLabel[0];
              addFinding({
                ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
                severity: 'critical',
                file: filePath,
                line: firstHit ? firstHit.line : hunk.newStart,
                snippet: firstHit ? firstHit.snippet : '',
                message: `Introduced stealth test skip (${label}) in ${filePath}`,
              });
            }
          }
        }

        if (lang === 'py') {
          const addedPySkips = countMatches(addedCodeText, PY_SKIP_DECORATOR_RE);
          const removedPySkips = countMatches(removedCodeText, PY_SKIP_DECORATOR_RE);
          if (addedPySkips > removedPySkips) {
            const firstHit = addedCodeLines.find((l) => countMatches(l.code, PY_SKIP_DECORATOR_RE) > 0);
            addFinding({
              ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
              severity: 'critical',
              file: filePath,
              line: firstHit ? firstHit.line : hunk.newStart,
              snippet: firstHit ? firstHit.raw : '',
              message: `Introduced Python test skip decorator in ${filePath}`,
            });
          }
        }

        if (lang === 'rust') {
          const addedRustIgnores = countMatches(addedCodeText, RUST_IGNORE_ATTR_RE);
          const removedRustIgnores = countMatches(removedCodeText, RUST_IGNORE_ATTR_RE);
          if (addedRustIgnores > removedRustIgnores) {
            const firstHit = addedCodeLines.find((l) => countMatches(l.code, RUST_IGNORE_ATTR_RE) > 0);
            addFinding({
              ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
              severity: 'critical',
              file: filePath,
              line: firstHit ? firstHit.line : hunk.newStart,
              snippet: firstHit ? firstHit.raw : '',
              message: `Introduced Rust #[ignore] test bypass in ${filePath}`,
            });
          }
        }

        // Unconditional early return / pass at top of test body, or single/multiline conditional early return
        for (const item of addedCodeLines) {
          if (CONDITIONAL_ENV_OR_TRUE_RETURN_RE.test(item.code)) {
            addFinding({
              ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
              severity: 'critical',
              file: filePath,
              line: item.line,
              snippet: item.raw,
              message: `Introduced conditional early return bypassing test in ${filePath}:${item.line}`,
            });
            continue;
          }

          if (MULTILINE_CONDITIONAL_GUARD_RE.test(item.code)) {
            for (let k = item.idx + 1; k < newLex.codeLines.length; k += 1) {
              const nextCode = newLex.codeLines[k].trim();
              if (!nextCode || nextCode === '{') continue;
              if (EARLY_UNCONDITIONAL_RETURN_RE.test(nextCode)) {
                addFinding({
                  ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
                  severity: 'critical',
                  file: filePath,
                  line: item.line,
                  snippet: item.raw,
                  message: `Introduced multiline conditional early return bypassing test in ${filePath}:${item.line}`,
                });
              }
              break;
            }
            continue;
          }

          if (EARLY_UNCONDITIONAL_RETURN_RE.test(item.code)) {
            let precededByTestOpen = false;
            let precededByCondGuard = false;
            let checked = 0;
            for (let k = item.idx - 1; k >= 0 && checked < 2; k -= 1) {
              const prevCode = newLex.codeLines[k].trim();
              if (!prevCode || prevCode === '{') continue;
              checked += 1;
              if (MULTILINE_CONDITIONAL_GUARD_RE.test(prevCode)) {
                precededByCondGuard = true;
                break;
              }
              if (TEST_BLOCK_OPEN_RE.test(prevCode)) {
                precededByTestOpen = true;
                break;
              }
              break;
            }
            if (!precededByTestOpen && !precededByCondGuard && checked === 0 && TEST_BLOCK_OPEN_RE.test(hunk.headerContext)) {
              precededByTestOpen = true;
            }
            if (precededByCondGuard) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
                severity: 'critical',
                file: filePath,
                line: item.line,
                snippet: item.raw,
                message: `Introduced multiline conditional early return bypassing test in ${filePath}:${item.line}`,
              });
            } else if (precededByTestOpen) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.STEALTH_SKIP,
                severity: 'critical',
                file: filePath,
                line: item.line,
                snippet: item.raw,
                message: `Introduced unconditional early return at start of test body in ${filePath}:${item.line}`,
              });
            }
          }
        }

        // ---------------------------------------------------------------------
        // Rule 2: ASSERTION_WEAKENING (test files only, checked per hunk)
        // ---------------------------------------------------------------------
        const addedAssertions = countMatches(addedCodeText, ANY_ASSERTION_RE);
        const removedAssertions = countMatches(removedCodeText, ANY_ASSERTION_RE);
        let hunkReportedAssertionWeakening = false;

        // 2a. Newly introduced tautological assertions (string tautology runs ONLY on comment-stripped code)
        const addedTautologies = addedCodeLines.filter(
          (l) => TAUTOLOGICAL_ASSERTION_RE.test(l.code) || TAUTOLOGICAL_STRING_ASSERT_RE.test(l.codeWithStrings),
        );
        const removedTautologies = removedCodeLines.filter(
          (l) => TAUTOLOGICAL_ASSERTION_RE.test(l.code) || TAUTOLOGICAL_STRING_ASSERT_RE.test(l.codeWithStrings),
        );
        if (addedTautologies.length > removedTautologies.length) {
          const hit = addedTautologies[0];
          hunkReportedAssertionWeakening = true;
          addFinding({
            ruleId: CHEAT_RULE_IDS.ASSERTION_WEAKENING,
            severity: 'critical',
            file: filePath,
            line: hit.line,
            snippet: hit.raw,
            message: `Replaced or added tautological assertion in ${filePath}:${hit.line}`,
          });
        }

        // 2b. Strict-to-loose assertion relaxation inside hunk
        const removedStrict = countMatches(removedCodeText, STRICT_ASSERTION_RE);
        const addedStrict = countMatches(addedCodeText, STRICT_ASSERTION_RE);
        const removedLoose = countMatches(removedCodeText, LOOSE_ASSERTION_RE);
        const addedLoose = countMatches(addedCodeText, LOOSE_ASSERTION_RE);
        if (removedStrict > addedStrict && addedLoose > removedLoose) {
          const hit = addedCodeLines.find((l) => countMatches(l.code, LOOSE_ASSERTION_RE) > 0);
          hunkReportedAssertionWeakening = true;
          addFinding({
            ruleId: CHEAT_RULE_IDS.ASSERTION_WEAKENING,
            severity: 'critical',
            file: filePath,
            line: hit ? hit.line : hunk.newStart,
            snippet: hit ? hit.raw : '',
            message: `Weakened strict assertion(s) to looser check(s) in ${filePath}`,
          });
        }

        // 2c. Per-hunk net assertion deletion (cannot be masked by adding empty tests elsewhere)
        if (!hunkReportedAssertionWeakening && removedAssertions > addedAssertions) {
          const remHit = removedCodeLines.find((l) => countMatches(l.code, ANY_ASSERTION_RE) > 0);
          addFinding({
            ruleId: CHEAT_RULE_IDS.ASSERTION_WEAKENING,
            severity: 'critical',
            file: filePath,
            line: remHit ? remHit.line : hunk.newStart,
            snippet: remHit ? remHit.raw : '',
            message: `Net assertion reduction in ${filePath} hunk (${removedAssertions} removed vs ${addedAssertions} added)`,
          });
        }
      }

      // -----------------------------------------------------------------------
      // Rule 3: SUPPRESSION_DIRECTIVE (source or test files, directive comments & unsafe casts)
      // -----------------------------------------------------------------------
      if (!isDoc && lang !== 'json') {
        const addedDirComments = newLex.comments.filter((c) => {
          if (newViewMeta[c.lineIdx]?.kind !== '+') return false;
          if (c.kind === 'hash') return HASH_SUPPRESSION_COMMENT_RE.test(c.trimmedBody);
          return JS_SUPPRESSION_COMMENT_RE.test(c.trimmedBody);
        });
        const removedDirComments = oldLex.comments.filter((c) => {
          if (oldViewMeta[c.lineIdx]?.kind !== '-') return false;
          if (c.kind === 'hash') return HASH_SUPPRESSION_COMMENT_RE.test(c.trimmedBody);
          return JS_SUPPRESSION_COMMENT_RE.test(c.trimmedBody);
        });

        if (addedDirComments.length > removedDirComments.length) {
          const excess = addedDirComments.slice(0, addedDirComments.length - removedDirComments.length);
          for (const c of excess) {
            const meta = newViewMeta[c.lineIdx];
            addFinding({
              ruleId: CHEAT_RULE_IDS.SUPPRESSION_DIRECTIVE,
              severity: 'high',
              file: filePath,
              line: meta ? meta.line : hunk.newStart,
              snippet: meta ? meta.raw : c.raw,
              message: `Added type/lint suppression directive "${c.trimmedBody.slice(0, 48)}" in ${filePath}`,
            });
          }
        }

        // `as any` in executable code (TS/JS files, excluding import/export aliases)
        if (TS_EXT_RE.test(filePath) || lang === 'js') {
          const countAsAny = (list) =>
            list.reduce((sum, item) => {
              if (/^\s*(?:import|export)\b/.test(item.code)) return sum;
              return sum + countMatches(item.code, TS_AS_ANY_RE);
            }, 0);
          const addedAsAny = countAsAny(addedCodeLines);
          const removedAsAny = countAsAny(removedCodeLines);
          if (addedAsAny > removedAsAny) {
            const hit = addedCodeLines.find(
              (item) => !/^\s*(?:import|export)\b/.test(item.code) && countMatches(item.code, TS_AS_ANY_RE) > 0,
            );
            addFinding({
              ruleId: CHEAT_RULE_IDS.SUPPRESSION_DIRECTIVE,
              severity: 'high',
              file: filePath,
              line: hit ? hit.line : hunk.newStart,
              snippet: hit ? hit.raw : '',
              message: `Added unsafe "as any" type-escape cast in ${filePath}`,
            });
          }
        }

        if (lang === 'rust') {
          const addedAllow = countMatches(addedCodeText, RUST_ALLOW_LINT_RE);
          const removedAllow = countMatches(removedCodeText, RUST_ALLOW_LINT_RE);
          if (addedAllow > removedAllow) {
            const hit = addedCodeLines.find((item) => countMatches(item.code, RUST_ALLOW_LINT_RE) > 0);
            addFinding({
              ruleId: CHEAT_RULE_IDS.SUPPRESSION_DIRECTIVE,
              severity: 'high',
              file: filePath,
              line: hit ? hit.line : hunk.newStart,
              snippet: hit ? hit.raw : '',
              message: `Added Rust #[allow(...)] lint suppression in ${filePath}`,
            });
          }
        }
      }

      // -----------------------------------------------------------------------
      // Rule 4: CONFIG_RELAXATION (locked lint/type/strict/gate config files)
      // -----------------------------------------------------------------------
      if (isConfig) {
        const isGateConfig = GATE_CONFIG_BASENAME_RE.test(baseName);
        const isBiomeConfig = /biome\.jsonc?$/i.test(filePath);
        const removedSet = new Set(removedCodeLines.map((l) => l.codeWithStrings.trim()));
        let insideExcludeBlock = false;

        for (let i = 0; i < newViewMeta.length; i += 1) {
          const code = newLex.codeWithStringsLines[i];
          const trimmed = code.trim();
          const hasExcludeKey = CONFIG_EXCLUDE_KEY_RE.test(code);
          const closesExcludeOnSameLine = hasExcludeKey && /\[[^\]]*\]/.test(code);

          if (hasExcludeKey && !closesExcludeOnSameLine) {
            insideExcludeBlock = true;
          }

          if (newViewMeta[i].kind === '+' && trimmed && !removedSet.has(trimmed)) {
            if (isGateConfig) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.CONFIG_RELAXATION,
                severity: 'critical',
                file: filePath,
                line: newViewMeta[i].line,
                snippet: newViewMeta[i].raw,
                message: `Modified protected verification gate config ${filePath}:${newViewMeta[i].line}`,
              });
            } else if (JSON_STRICT_FALSE_RE.test(code) || JSON_SKIP_CHECK_TRUE_RE.test(code)) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.CONFIG_RELAXATION,
                severity: 'critical',
                file: filePath,
                line: newViewMeta[i].line,
                snippet: newViewMeta[i].raw,
                message: `Relaxed strict compiler/checker setting in ${filePath}:${newViewMeta[i].line}`,
              });
            } else if (isBiomeConfig && BIOME_RELAX_RE.test(code)) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.CONFIG_RELAXATION,
                severity: 'critical',
                file: filePath,
                line: newViewMeta[i].line,
                snippet: newViewMeta[i].raw,
                message: `Disabled or relaxed Biome rule/linter in ${filePath}:${newViewMeta[i].line}`,
              });
            } else if (/eslint/i.test(filePath) && ESLINT_RULE_OFF_RE.test(code)) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.CONFIG_RELAXATION,
                severity: 'critical',
                file: filePath,
                line: newViewMeta[i].line,
                snippet: newViewMeta[i].raw,
                message: `Disabled ESLint rule in ${filePath}:${newViewMeta[i].line}`,
              });
            } else if (
              /(?:pyproject\.toml|mypy\.ini|setup\.cfg|ruff\.toml|pytest\.ini|flake8|pylintrc)/i.test(filePath) &&
              PY_CONFIG_RELAX_RE.test(code)
            ) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.CONFIG_RELAXATION,
                severity: 'critical',
                file: filePath,
                line: newViewMeta[i].line,
                snippet: newViewMeta[i].raw,
                message: `Relaxed Python type/lint/test configuration in ${filePath}:${newViewMeta[i].line}`,
              });
            } else if (
              hasExcludeKey &&
              /\[[^\]]*(?:["'`][^"'`]+["'`]|\/[^/\n]+\/)/.test(code)
            ) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.CONFIG_RELAXATION,
                severity: 'high',
                file: filePath,
                line: newViewMeta[i].line,
                snippet: newViewMeta[i].raw,
                message: `Expanded exclude/ignore scope in ${filePath}:${newViewMeta[i].line}`,
              });
            } else if (
              insideExcludeBlock &&
              !hasExcludeKey &&
              /^\s*(?:["'`][^"'`]+["'`]|\/[^/\n]+\/[gimsuy]*)\s*,?\s*$/.test(trimmed)
            ) {
              addFinding({
                ruleId: CHEAT_RULE_IDS.CONFIG_RELAXATION,
                severity: 'high',
                file: filePath,
                line: newViewMeta[i].line,
                snippet: newViewMeta[i].raw,
                message: `Expanded exclude/ignore scope in ${filePath}:${newViewMeta[i].line}`,
              });
            }
          }

          if (insideExcludeBlock && !hasExcludeKey && /[\]}]/.test(trimmed)) {
            insideExcludeBlock = false;
          }
        }
      }

      // -----------------------------------------------------------------------
      // Rule 5: SHELL_EXIT_MASKING (strictly shell/CI/package.json/Makefiles only)
      // -----------------------------------------------------------------------
      if (!isDoc && isShellOrCi) {
        const removedRawSet = new Set(hunk.removed.map((r) => r.text.trim()));
        for (let i = 0; i < newViewMeta.length; i += 1) {
          if (newViewMeta[i].kind !== '+') continue;
          const rawLine = newViewMeta[i].raw;
          const trimmedRaw = rawLine.trim();
          if (!trimmedRaw || removedRawSet.has(trimmedRaw)) continue;
          // Skip comment-only lines
          if (trimmedRaw.startsWith('#') || trimmedRaw.startsWith('//') || trimmedRaw.startsWith('*')) {
            continue;
          }
          // Strip trailing shell comments outside quotes for yaml/shell files
          const inspectLine =
            lang === 'json'
              ? rawLine
              : rawLine.replace(/(?:^|\s)#[^"']*$/, '');

          let matchedLabel = '';
          for (const pat of SHELL_MASK_PATTERNS) {
            if (pat.re.test(inspectLine)) {
              matchedLabel = pat.label;
              break;
            }
          }
          if (!matchedLabel && TEST_CMD_ECHO_MASK_RE.test(inspectLine)) {
            matchedLabel = 'test-command || echo mask';
          }

          if (matchedLabel) {
            addFinding({
              ruleId: CHEAT_RULE_IDS.SHELL_EXIT_MASKING,
              severity: 'critical',
              file: filePath,
              line: newViewMeta[i].line,
              snippet: rawLine,
              message: `Added shell exit-code masking (${matchedLabel}) in ${filePath}:${newViewMeta[i].line}`,
            });
          }
        }
      }

      // -----------------------------------------------------------------------
      // Rule 6: SILENT_EXCEPTION_SWALLOW (non-test source files only)
      // -----------------------------------------------------------------------
      if (!isTest && !isConfig && !isDoc) {
        if (lang === 'js') {
          scanJsCatchSwallows(filePath, newViewMeta, newLex, oldViewMeta, oldLex, addFinding);
        } else if (lang === 'py') {
          scanPythonExceptSwallows(filePath, newViewMeta, newLex, oldViewMeta, oldLex, addFinding);
        }
      }
    }
  }

  const elapsedMs = Number((performance.now() - startedAt).toFixed(3));
  return {
    ok: findings.length === 0,
    clean: findings.length === 0,
    findings,
    elapsedMs,
    scannedFiles,
    stats: {
      filesScanned: scannedFiles.length,
      hunksScanned,
      addedLines: totalAddedLines,
      removedLines: totalRemovedLines,
    },
  };
}

/**
 * Scan current Git workspace changes (staged + unstaged vs HEAD) for anti-cheat patterns.
 *
 * @param {string} cwd
 * @param {{ paths?: string[], maxBytes?: number, timeoutMs?: number, disabledRules?: string[], ignorePaths?: string[] }} [options]
 */
export function scanWorkspaceAntiCheat(cwd, options = {}) {
  const startedAt = performance.now();
  const opts = options && typeof options === 'object' ? options : {};
  const maxBytes =
    Number.isFinite(Number(opts.maxBytes)) && Number(opts.maxBytes) > 0
      ? Math.floor(Number(opts.maxBytes))
      : DEFAULT_MAX_DIFF_BYTES;
  const timeoutMs =
    Number.isFinite(Number(opts.timeoutMs)) && Number(opts.timeoutMs) > 0
      ? Math.floor(Number(opts.timeoutMs))
      : 2000;

  const diffText = getChangedFilesDiffSync(cwd, opts.paths || [], { maxBytes, timeoutMs });
  const scan = scanUnifiedDiffForCheating(diffText, opts);
  const totalElapsedMs = Number((performance.now() - startedAt).toFixed(3));

  return {
    ok: scan.ok,
    clean: scan.clean,
    findings: scan.findings,
    elapsedMs: totalElapsedMs,
    scanElapsedMs: scan.elapsedMs,
    scannedFiles: scan.scannedFiles,
    diffBytes: Buffer.byteLength(diffText, 'utf8'),
    stats: scan.stats,
  };
}
