import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, isAbsolute, join, posix as posixPath, resolve } from 'node:path';
import { tokenizeSingleCommand } from './allowlist.mjs';
import { computeWorkspaceHash, normalizeErrorSignature, trimUtf8Bytes } from './canonical-ir.mjs';
import {
  canonicalFileKey,
  canonicalRealKey,
  computeShortHash,
  ensureDir,
  fileUriToPath,
  isNotSymlink,
  isSafeKey,
  nowIso,
  readJsonSafe,
  resolveNearestRealPath,
  resolvePluginRoot,
  safeStat,
  sha256Hex,
  truncateText,
  withLock,
  writeJsonAtomic,
} from './fs-utils.mjs';
import { redactSensitive } from './redact.mjs';
import { DEFAULT_CONFIG, getInvariantsPath, updateRuntimeState } from './state-store.mjs';

export const ROT_LEVELS = Object.freeze({
  GREEN: 'GREEN',
  AMBER: 'AMBER',
  ORANGE: 'ORANGE',
  RED: 'RED',
});

export const INJECTION_TRIGGERS = Object.freeze({
  SESSION_START: 'session_start',
  INVARIANTS_CHANGED: 'invariants_changed',
  POST_COMPACTION: 'post_compaction',
  ROT_ALERT: 'rot_alert',
});

const ALLOWED_INJECTION_TRIGGERS = new Set(Object.values(INJECTION_TRIGGERS));
const MAX_INVARIANTS_ITEMS = 200;
const MAX_PROBE_CONVERSATIONS = 80;
const MAX_PROBE_FILES_PER_CONV = 24;
const MAX_HASH_HISTORY_PER_FILE = 16;
const MAX_ERROR_WINDOW_STORAGE = 12;
const DEFAULT_ERROR_WINDOW = 6;
const DEFAULT_ERROR_THRESHOLD = 3;
const DEFAULT_MAX_NUDGES_PER_EPOCH = 2;
const MAX_HASH_FILE_BYTES = 8 * 1024 * 1024;
const MAX_INJECTION_BYTES = 4096;

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toNonNegInt(value, fallback = 0) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.floor(num);
}

function scrub(text) {
  const str = typeof text === 'string' ? text : String(text ?? '');
  if (!str) return '';
  return redactSensitive(str, { enabled: true }).text;
}

function clampSingleLine(text, maxLen = 200) {
  const single = safeStr(scrub(text)).replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ');
  if (!single) return '';
  return single.length <= maxLen ? single : truncateText(single, maxLen);
}

const DATA_DIR_MUTATE_OR_ENTER_CMD_RE =
  /(?:^|[\s;|&(])(?:cd|chdir|pushd|set-location|sl|cp|copy|copy-item|cpi|mv|move|move-item|mi|ren|rename|rename-item|rni|rm|del|erase|rmdir|rd|remove-item|ri|out-file|set-content|sc|add-content|ac|clear-content|clc|new-item|ni|tee|touch|truncate|dd|ln|mklink|rsync|robocopy|xcopy)(?=[\s;|&"'/\\]|$)|>>?/i;

const READONLY_SOBERLOOP_SUBCOMMANDS = new Set(['doctor', 'status', 'stats', 'logs', 'search']);

const FORBIDDEN_SOBERLOOP_CLI_FLAGS = new Set([
  '-e',
  '--eval',
  '-p',
  '--print',
  '-c',
  '--check',
  '--input-type',
  '--import',
  '-r',
  '--require',
  '--loader',
  '--experimental-loader',
  '--svg',
  '-o',
  '--out',
  '--output',
]);

const LOCAL_SOBERLOOP_SHADOW_NAMES = Object.freeze([
  'soberloop',
  'soberloop.cmd',
  'soberloop.bat',
  'soberloop.exe',
  'soberloop.com',
  'soberloop.ps1',
  'soberloop.vbs',
  'soberloop.mjs',
  'soberloop.js',
  'soberloop.cjs',
]);

const LOCAL_NODE_SHADOW_NAMES = Object.freeze([
  'node',
  'node.cmd',
  'node.bat',
  'node.exe',
  'node.com',
  'node.ps1',
  'node.vbs',
  'node.mjs',
  'node.js',
  'node.cjs',
]);

const CD_VERBS = new Set(['cd', 'chdir', 'pushd', 'set-location', 'sl', 'push-location']);

const EMBEDDED_INTERPRETER_CMD_RE =
  /(?:^|[\s;|&(])(?:python3?(?:\.\d+)?|py|node|deno|bun|perl|ruby|php|pwsh|powershell|cmd|bash|sh|zsh)(?:\.exe)?(?:\s|$)/i;

function expandHomeVariables(rawStr, preferredTildeHome = '') {
  let s = String(rawStr ?? '');
  if (!s) return '';

  const fallbackHome = (() => {
    try {
      return safeStr(homedir());
    } catch {
      return '';
    }
  })();
  const posixHome = safeStr(process.env.HOME) || fallbackHome || safeStr(process.env.USERPROFILE);
  const winHome = safeStr(process.env.USERPROFILE) || fallbackHome || safeStr(process.env.HOME);
  const tildeHome = safeStr(preferredTildeHome) || fallbackHome || posixHome || winHome;

  if (tildeHome) {
    if (s === '~') {
      s = tildeHome;
    } else {
      s = s.replace(/(^|[\s;|&<>(),=:"'(+])~(?=[\\/])/g, `$1${tildeHome}`);
      if (/^~[\\/]/.test(s)) {
        s = `${tildeHome}${s.slice(1)}`;
      }
    }
  }
  if (posixHome) {
    s = s.replace(/\$\{HOME\}/gi, posixHome);
    s = s.replace(/\$HOME(?=$|[\\/:\s"'`;|&<>(),])/g, posixHome);
  }
  if (winHome) {
    s = s.replace(/%USERPROFILE%/gi, winHome);
    s = s.replace(/\$\{?env:USERPROFILE\}?/gi, winHome);
  }
  if (posixHome || winHome) {
    const anyHome = posixHome || winHome;
    s = s.replace(/%HOME%/gi, anyHome);
    s = s.replace(/\$\{?env:HOME\}?/gi, anyHome);
  }
  return s;
}

function listAlternateHomeRoots() {
  const roots = new Set();
  try {
    const h = safeStr(homedir());
    if (h) roots.add(h);
  } catch {
    // Ignore homedir error
  }
  const envHome = safeStr(process.env.HOME);
  const envProfile = safeStr(process.env.USERPROFILE);
  if (envHome) roots.add(envHome);
  if (envProfile) roots.add(envProfile);
  return Array.from(roots);
}

function stripShellAdjacentQuotes(rawStr) {
  let s = String(rawStr ?? '');
  if (!s) return '';
  // Remove shell quote concatenation boundaries (`runtime-"state".json`, `'dispatch'-'state'.json`)
  // and PowerShell backtick escapes before filename characters (`` runtime-`state.json ``).
  s = s.replace(/\\(["'])/g, '$1');
  s = s.replace(/`([A-Za-z0-9._-])/g, '$1');
  s = s.replace(/["']/g, '');
  return s;
}

function stripTrailingDotsAndSpacesFromSegments(pathStr) {
  const parts = pathStr.split(/[\\/]/);
  const cleaned = parts.map((seg, idx) => {
    if (idx === 0 && /^[A-Za-z]:$/.test(seg)) return seg;
    if (seg === '.' || seg === '..' || seg === '') return seg;
    return seg.replace(/[. ]+$/, '');
  });
  return cleaned.join('/');
}

function normalizeCandidatePathString(rawPath, cwd = '', preferredTildeHome = '', { resolveReal = true } = {}) {
  let s = String(rawPath ?? '').trim();
  if (!s) return '';
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  if (!s) return '';

  // Strip shell adjacent quote splicing inside a single path token (e.g. runtime-"state".json)
  if (s.includes('"') || s.includes("'") || /`[A-Za-z0-9._-]/.test(s)) {
    s = stripShellAdjacentQuotes(s).trim();
  }
  if (!s) return '';

  // Expand home directory shorthands & environment variables (~, ~/, ~\, $HOME, ${HOME}, %USERPROFILE%, $env:USERPROFILE)
  s = expandHomeVariables(s, preferredTildeHome).trim();
  if (!s) return '';

  if (/^file:\/\//i.test(s)) {
    s = fileUriToPath(s).trim();
  }
  // Strip Windows extended-length or device path prefixes (\\?\, \\.\, \??\)
  s = s.replace(/^[\\/]{2}[?.][\\/]/, '').replace(/^\\\?\?\\/, '');
  if (/^UNC[\\/]/i.test(s)) {
    s = `\\\\${s.slice(4)}`;
  }

  // Strip NTFS Alternate Data Streams (`file.json:stream`) while keeping Windows drive `C:`
  const drivePrefixMatch = /^([A-Za-z]:)(.*)$/.exec(s);
  if (drivePrefixMatch) {
    const rest = drivePrefixMatch[2].split(':')[0];
    s = `${drivePrefixMatch[1]}${rest}`;
  } else if (s.includes(':')) {
    s = s.split(':')[0];
  }

  // Normalize Windows trailing dots/spaces per path segment (e.g. `runtime-state.json.  `)
  const isWinDrivePath = /^[A-Za-z]:[\\/]/.test(s);
  const isWin = process.platform === 'win32' || isWinDrivePath || s.includes('\\');
  s = stripTrailingDotsAndSpacesFromSegments(s);

  // On POSIX hosts, normalize synthetic/cross-platform Windows drive paths (`C:/...`)
  // lexically without passing them to POSIX `path.resolve()` (which would prepend cwd).
  if (isWinDrivePath && process.platform !== 'win32') {
    const drive = s.slice(0, 2).toLowerCase();
    const restNorm = posixPath.normalize(s.slice(2)).replace(/\/+$/, '');
    return `${drive}${restNorm.startsWith('/') ? restNorm : `/${restNorm}`}`.toLowerCase();
  }

  const abs = cwd ? resolve(cwd, s) : resolve(s);
  let resolved = abs;
  if (resolveReal) {
    const nearest = resolveNearestRealPath(abs);
    resolved = nearest.ok && nearest.realPath ? nearest.realPath : abs;
  }
  let normalized = resolved.replace(/\\/g, '/').replace(/\/+$/, '');
  if (isWin) {
    normalized = normalized.toLowerCase();
  }
  return normalized;
}

function isProtectedRepoGateConfigPath(normPath) {
  if (!normPath) return false;
  const slashIdx = normPath.lastIndexOf('/');
  const base = (slashIdx === -1 ? normPath : normPath.slice(slashIdx + 1)).toLowerCase();
  if (!base) return false;
  return (
    base === '.soberloop.json' ||
    base === '.quietgate.json' ||
    base.startsWith('.soberloop.json.') ||
    base.startsWith('.quietgate.json.')
  );
}

function buildProtectedTargets(dataDir, options = {}) {
  const rawStr = String(dataDir).trim();
  const normRoots = new Set();
  const rawNorm = normalizeCandidatePathString(rawStr, '', '', { resolveReal: false });
  const realNorm = normalizeCandidatePathString(rawStr, '', '', { resolveReal: true });
  if (rawNorm) normRoots.add(rawNorm);
  if (realNorm) normRoots.add(realNorm);

  const protectedRoots = [];
  const protectedDirs = [];
  const protectedFiles = [];
  const protectedPrefixes = [];

  for (const normRoot of normRoots) {
    protectedRoots.push(normRoot);
    protectedDirs.push(
      `${normRoot}/invariants`,
      `${normRoot}/pending-handoffs`,
      `${normRoot}/sessions`,
    );
    protectedFiles.push(
      `${normRoot}/runtime-state.json`,
      `${normRoot}/rot-probes-state.json`,
      `${normRoot}/dispatch-state.json`,
      `${normRoot}/pending-handoff.json`,
      `${normRoot}/.local-config.json`,
    );
    protectedPrefixes.push(
      `${normRoot}/runtime-state.json.`,
      `${normRoot}/runtime.lock`,
      `${normRoot}/rot-probes-state.json.`,
      `${normRoot}/rot-probes.lock`,
      `${normRoot}/dispatch-state.json.`,
      `${normRoot}/dispatch.lock`,
      `${normRoot}/pending-handoff.json.`,
      `${normRoot}/pending-handoff.lock`,
      `${normRoot}/.local-config.json.`,
      `${normRoot}/.local-config.lock`,
    );
  }

  // Protect plugin root `.local-config.json` as well
  const pluginRoots = new Set();
  const explicitPluginRoot = safeStr(options?.pluginRoot);
  if (explicitPluginRoot) pluginRoots.add(explicitPluginRoot);
  const detectedPluginRoot = safeStr(resolvePluginRoot());
  if (detectedPluginRoot) pluginRoots.add(detectedPluginRoot);
  for (const pr of pluginRoots) {
    const normPr = normalizeCandidatePathString(pr);
    if (!normPr) continue;
    protectedFiles.push(`${normPr}/.local-config.json`);
    protectedPrefixes.push(`${normPr}/.local-config.json.`, `${normPr}/.local-config.lock`);
  }

  // Protect repo-root `.soberloop.json` / `.quietgate.json` explicitly ONLY when protectRepoConfig is enabled
  const protectRepoConfig = options?.protectRepoConfig !== false;
  if (protectRepoConfig) {
    for (const repoCandidate of [options?.projectRoot, options?.repoRoot, options?.cwd]) {
      const cleanRepo = safeStr(repoCandidate);
      if (!cleanRepo) continue;
      const normRepo = normalizeCandidatePathString(cleanRepo);
      if (!normRepo) continue;
      protectedFiles.push(`${normRepo}/.soberloop.json`, `${normRepo}/.quietgate.json`);
      protectedPrefixes.push(`${normRepo}/.soberloop.json.`, `${normRepo}/.quietgate.json.`);
    }
  }

  return {
    protectedRoots,
    protectedDirs,
    protectedFiles,
    protectedPrefixes,
    protectRepoConfig,
  };
}

function matchesProtectedRoot(normPath, targets) {
  if (!normPath) return false;
  for (const root of targets.protectedRoots) {
    if (normPath === root) return true;
  }
  return false;
}

function matchesProtectedNormalizedPath(normPath, targets, { includeRoot = true } = {}) {
  if (!normPath) return false;
  if (includeRoot && matchesProtectedRoot(normPath, targets)) {
    return true;
  }
  if (targets.protectRepoConfig && isProtectedRepoGateConfigPath(normPath)) {
    return true;
  }
  for (const dir of targets.protectedDirs) {
    if (normPath === dir || normPath.startsWith(`${dir}/`)) return true;
  }
  for (const file of targets.protectedFiles) {
    if (normPath === file) return true;
  }
  for (const prefix of targets.protectedPrefixes) {
    if (normPath === prefix || normPath.startsWith(prefix)) return true;
  }
  return false;
}

function splitShellWordsKeepQuotedConcat(rawStr) {
  const words = [];
  let current = '';
  let inWord = false;
  let quote = null;
  const len = rawStr.length;

  const flush = () => {
    if (inWord && current) {
      words.push(current);
    }
    current = '';
    inWord = false;
  };

  for (let i = 0; i < len; i += 1) {
    const ch = rawStr[i];
    if (quote !== null) {
      if (quote === '"' && ch === '\\' && i + 1 < len && (rawStr[i + 1] === '"' || rawStr[i + 1] === '\\')) {
        current += rawStr[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
        continue;
      }
      current += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      inWord = true;
      continue;
    }

    if (/[\s;|&<>(),]/.test(ch)) {
      flush();
      continue;
    }

    // PowerShell backtick escape before ordinary filename characters
    if (ch === '`' && i + 1 < len && /[A-Za-z0-9._-]/.test(rawStr[i + 1])) {
      current += rawStr[i + 1];
      inWord = true;
      i += 1;
      continue;
    }

    current += ch;
    inWord = true;
  }
  flush();
  return words;
}

function hasLocalCommandShadow(cwd, shadowNames) {
  const dir = safeStr(cwd) ? resolve(cwd) : process.cwd();
  for (const name of shadowNames) {
    if (safeStat(join(dir, name))) {
      return true;
    }
  }
  return false;
}

function getTrustedSoberLoopCliPaths(pluginRoot = '') {
  const trusted = new Set();
  for (const rootCandidate of [safeStr(pluginRoot), safeStr(resolvePluginRoot())]) {
    if (!rootCandidate) continue;
    const normCli = normalizeCandidatePathString(resolve(rootCandidate, 'bin', 'soberloop.mjs'));
    if (normCli) trusted.add(normCli);
  }
  return trusted;
}

function looksLikeReadOnlySoberLoopCli(commandLine, cwd = '', pluginRoot = '') {
  if (typeof commandLine !== 'string' || !commandLine.trim()) return false;
  const tokenized = tokenizeSingleCommand(commandLine);
  if (!tokenized.ok || !Array.isArray(tokenized.tokens) || tokenized.tokens.length < 2) {
    return false;
  }

  const trustedCliPaths = getTrustedSoberLoopCliPaths(pluginRoot);
  const trustedNodePath = normalizeCandidatePathString(process.execPath);
  const tokens = tokenized.tokens;
  const rawHeadTok = String(tokens[0] ?? '').trim();
  const rawHead = rawHeadTok.replace(/\\/g, '/');
  const headBase = (rawHead.split('/').pop() || '')
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/, '');
  const hasPathPart = rawHead.includes('/') || rawHead.startsWith('.') || rawHead.includes(':');

  let subIdx = -1;
  if (headBase === 'soberloop' || headBase === 'soberloop.mjs') {
    if (hasPathPart) {
      if (!isAbsolute(rawHeadTok) && !safeStr(cwd)) return false;
      const normHead = normalizeCandidatePathString(rawHeadTok, cwd);
      if (!trustedCliPaths.has(normHead)) return false;
    } else {
      // Bare invocation MUST be strictly `soberloop` (not `soberloop.cmd` / `soberloop.mjs`)
      // AND must not be shadowed by any local `soberloop*` file in cwd.
      if (rawHead.toLowerCase() !== 'soberloop') return false;
      if (hasLocalCommandShadow(cwd, LOCAL_SOBERLOOP_SHADOW_NAMES)) return false;
    }
    subIdx = 1;
  } else if (headBase === 'node') {
    if (tokens.length < 3) return false;
    if (hasPathPart) {
      // Path-qualified node runtime MUST be an absolute path resolving to the real process.execPath
      if (!isAbsolute(rawHeadTok)) return false;
      const normNodeHead = normalizeCandidatePathString(rawHeadTok, cwd);
      if (!trustedNodePath || normNodeHead !== trustedNodePath) return false;
    } else {
      // Bare invocation MUST be `node` or `node.exe` (rejecting `node.cmd`/`node.bat`)
      // AND must not be shadowed by any local `node*` file in cwd.
      const lowerHead = rawHead.toLowerCase();
      if (lowerHead !== 'node' && lowerHead !== 'node.exe') return false;
      if (hasLocalCommandShadow(cwd, LOCAL_NODE_SHADOW_NAMES)) return false;
    }
    const scriptTok = String(tokens[1] ?? '').trim();
    if (!scriptTok || scriptTok.startsWith('-')) return false;
    const scriptBase = (scriptTok.replace(/\\/g, '/').split('/').pop() || '').toLowerCase();
    if (scriptBase !== 'soberloop.mjs') return false;
    if (!isAbsolute(scriptTok) && !safeStr(cwd)) return false;
    const normScript = normalizeCandidatePathString(scriptTok, cwd);
    if (!trustedCliPaths.has(normScript)) return false;
    subIdx = 2;
  } else {
    return false;
  }

  if (subIdx >= tokens.length) return false;
  const subcommand = String(tokens[subIdx] ?? '').toLowerCase();
  if (!READONLY_SOBERLOOP_SUBCOMMANDS.has(subcommand)) {
    return false;
  }

  for (let i = 1; i < tokens.length; i += 1) {
    const tok = String(tokens[i] ?? '');
    if (!tok.startsWith('-') || tok === '-' || tok === '--') continue;
    const flagName = tok.split('=')[0].toLowerCase();
    if (FORBIDDEN_SOBERLOOP_CLI_FLAGS.has(flagName)) {
      return false;
    }
    if (!tok.startsWith('--') && /^-[A-Za-z]+$/.test(flagName)) {
      if (/[epcro]/i.test(flagName.slice(1))) {
        return false;
      }
    }
  }

  return true;
}

function splitShellClauses(rawStr) {
  const clauses = [];
  const str = String(rawStr ?? '');
  let current = '';
  let quote = null;
  const len = str.length;

  const flush = () => {
    const trimmed = current.trim();
    if (trimmed) clauses.push(trimmed);
    current = '';
  };

  for (let i = 0; i < len; i += 1) {
    const ch = str[i];
    if (quote !== null) {
      if (quote === '"' && ch === '\\' && i + 1 < len && (str[i + 1] === '"' || str[i + 1] === '\\')) {
        current += ch + str[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      current += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }

    if (ch === ';' || ch === '\n' || ch === '\r' || ch === '(' || ch === ')') {
      flush();
      continue;
    }

    if (ch === '&' || ch === '|') {
      flush();
      if (i + 1 < len && str[i + 1] === ch) {
        i += 1;
      }
      continue;
    }

    current += ch;
  }
  flush();
  return clauses;
}

function extractCdTargetFromClause(clause) {
  const trimmed = String(clause ?? '').trim();
  if (!trimmed) return '';

  // Handle cmd.exe style glued quote: `cd"C:\parent"` or `cd'C:\parent'`
  const gluedMatch = /^(?:cd|chdir|pushd)(["'])(.+?)\1(?:\s|$)/i.exec(trimmed);
  if (gluedMatch && gluedMatch[2]) {
    return gluedMatch[2].trim();
  }

  const words = splitShellWordsKeepQuotedConcat(trimmed);
  if (words.length < 2) return '';

  const verb = words[0].toLowerCase().replace(/\.exe$/, '');
  if (!CD_VERBS.has(verb)) return '';

  for (let i = 1; i < words.length; i += 1) {
    const w = words[i];
    if (!w) continue;
    const lower = w.toLowerCase();
    if (lower === '--' || lower === '-p' || lower === '-l' || lower === '/d' || lower === '-passthru') {
      continue;
    }
    if (lower === '-path' || lower === '-literalpath') {
      if (i + 1 < words.length) return words[i + 1].trim();
      return '';
    }
    const psEqMatch = /^-(?:literal)?path[:=](.+)$/i.exec(w);
    if (psEqMatch && psEqMatch[1]) {
      return psEqMatch[1].trim();
    }
    if (w.startsWith('-') && w !== '-') {
      continue;
    }
    return w.trim();
  }

  return '';
}

function extractEffectiveCwdsFromCommand(rawInput, initialCwd, tildeHomes) {
  const effectiveCwds = [];
  const seen = new Set();

  const addCwd = (dirPath) => {
    const clean = safeStr(dirPath);
    if (!clean) return;
    const key = process.platform === 'win32' ? clean.toLowerCase() : clean;
    if (seen.has(key)) return;
    seen.add(key);
    effectiveCwds.push(clean);
  };

  const baseInitial = safeStr(initialCwd);
  if (baseInitial) {
    addCwd(resolve(baseInitial));
  } else {
    addCwd('');
  }

  const clauses = splitShellClauses(rawInput);
  for (const clause of clauses) {
    const rawTarget = extractCdTargetFromClause(clause);
    if (!rawTarget || rawTarget === '-') continue;

    const currentBases = effectiveCwds.slice();
    for (const th of tildeHomes) {
      let expanded = expandHomeVariables(rawTarget, th);
      expanded = stripShellAdjacentQuotes(expanded).trim();
      if (!expanded) continue;
      if (/^file:\/\//i.test(expanded)) {
        expanded = fileUriToPath(expanded).trim();
      }
      expanded = expanded.replace(/^[\\/]{2}[?.][\\/]/, '').replace(/^\\\?\?\\/, '');
      expanded = stripTrailingDotsAndSpacesFromSegments(expanded);
      if (!expanded) continue;

      for (const base of currentBases) {
        const resolved = base ? resolve(base, expanded) : resolve(expanded);
        addCwd(resolved);
        const nearest = resolveNearestRealPath(resolved);
        if (nearest.ok && nearest.realPath) {
          addCwd(nearest.realPath);
        }
      }
      if (!rawTarget.includes('~')) break;
    }
  }

  return effectiveCwds;
}

function containsNonLogProtectedRootSubstr(rawNormalizedForSubstr, targets, targetPath, hasMutateOrEnterVerb) {
  const hasInterpreter = EMBEDDED_INTERPRETER_CMD_RE.test(targetPath);

  for (const root of targets.protectedRoots) {
    const needle = root.toLowerCase();
    if (!needle) continue;
    let fromIdx = 0;
    while (fromIdx < rawNormalizedForSubstr.length) {
      const idx = rawNormalizedForSubstr.indexOf(needle, fromIdx);
      if (idx === -1) break;
      fromIdx = idx + needle.length;

      const after = rawNormalizedForSubstr.slice(idx + needle.length);
      // Skip unrelated sibling directory names that merely share the same prefix (e.g. `data` vs `data2`)
      if (after.length > 0 && /^[a-z0-9_-]/.test(after)) {
        continue;
      }

      // Allow explicit, non-mutating, non-script reads strictly under `<dataDir>/logs/<file>` with zero `..`
      let isExplicitSafeLogRead = false;
      if (!hasMutateOrEnterVerb && !hasInterpreter && after.startsWith('/logs/')) {
        const logRest = after.slice('/logs/'.length).split(/[\s;|&<>(),`+]/)[0] || '';
        if (logRest.length > 0 && !logRest.includes('..') && !logRest.includes(':')) {
          isExplicitSafeLogRead = true;
        }
      }

      if (!isExplicitSafeLogRead) {
        return true;
      }
    }
  }

  return false;
}

function extractCommandPathCandidates(rawInput) {
  const candidates = [];
  const seen = new Set();
  const str = String(rawInput ?? '');
  if (!str.trim()) return candidates;

  const push = (val) => {
    const cleaned = String(val ?? '').trim();
    if (!cleaned) return;
    if (!/[A-Za-z0-9.~_/-]/.test(cleaned)) return;
    if (seen.has(cleaned)) return;
    seen.add(cleaned);
    candidates.push(cleaned);
  };

  // 1. Quote-aware shell word assembly (handles `runtime-"state".json`, `'a''b'`, paths with spaces, `>file`)
  const words = splitShellWordsKeepQuotedConcat(str);
  for (const word of words) {
    push(word);
    // Also check RHS of `--flag=value` or `key=value`
    const eqIdx = word.indexOf('=');
    if (eqIdx > 0 && eqIdx + 1 < word.length) {
      push(word.slice(eqIdx + 1));
    }
  }

  // 2. Quoted substrings inside embedded script arguments (e.g. python -c "open('runtime-state.json')")
  const quoteRe = /"([^"\r\n]+)"|'([^'\r\n]+)'/g;
  let qm;
  while ((qm = quoteRe.exec(str)) !== null) {
    const val = (qm[1] || qm[2] || '').trim();
    if (val) push(val);
  }

  // 3. Raw operator-split tokens after stripping adjacent quotes
  const dequoted = stripShellAdjacentQuotes(str);
  const rawTokens = dequoted.split(/[\s;|&<>(),=]+/);
  for (const tok of rawTokens) {
    const cleaned = tok.replace(/^[`]+|[`;,]+$/g, '').trim();
    if (cleaned) push(cleaned);
  }

  return candidates;
}

/**
 * Determine whether a tool target path or shell command argument attempts to touch
 * protected SoberLoop human-owned state (`<dataDir>` root, `<dataDir>/invariants/`,
 * `<dataDir>/pending-handoffs/`, `runtime-state.json`, `rot-probes-state.json`,
 * `dispatch-state.json`, `pending-handoff.json`, `.local-config.json`, or repository
 * `.soberloop.json` / `.quietgate.json`). Used by PreToolUse to block agent tampering.
 *
 * @param {string} targetPath
 * @param {string} dataDir
 * @param {{ cwd?: string, projectRoot?: string, repoRoot?: string, pluginRoot?: string, protectRepoConfig?: boolean }} [options]
 * @returns {boolean}
 */
export function isProtectedSoberLoopPath(targetPath, dataDir, options = {}) {
  if (typeof targetPath !== 'string' || !targetPath.trim()) return false;
  if (typeof dataDir !== 'string' || !dataDir.trim()) return false;

  const cwd = safeStr(options?.cwd);
  const targets = buildProtectedTargets(dataDir, options);
  const homeRoots = listAlternateHomeRoots();
  const tildeHomes = homeRoots.length > 0 ? homeRoots : [''];
  const readOnlyCli = looksLikeReadOnlySoberLoopCli(targetPath, cwd, options?.pluginRoot);
  const hasMutateOrEnterVerb = DATA_DIR_MUTATE_OR_ENTER_CMD_RE.test(targetPath);

  // 1. Direct path check (handles paths containing spaces, ~, $HOME, %USERPROFILE%, ADS, trailing dots)
  for (const th of tildeHomes) {
    const directNorm = normalizeCandidatePathString(targetPath, cwd, th);
    if (matchesProtectedNormalizedPath(directNorm, targets, { includeRoot: true })) {
      return true;
    }
    if (!targetPath.includes('~')) break;
  }

  // 2. De-quoted & home-expanded substring check for protected dirs, files, prefixes, and roots
  for (const th of tildeHomes) {
    const homeExpandedFirst = expandHomeVariables(targetPath, th);
    const dequotedExpanded = expandHomeVariables(stripShellAdjacentQuotes(homeExpandedFirst), th);
    const rawNormalizedForSubstr = stripTrailingDotsAndSpacesFromSegments(
      dequotedExpanded.replace(/\\/g, '/').replace(/\/+/g, '/'),
    ).toLowerCase();

    for (const dir of targets.protectedDirs) {
      const needle = dir.toLowerCase();
      if (rawNormalizedForSubstr.includes(needle)) return true;
    }
    for (const file of targets.protectedFiles) {
      const needle = file.toLowerCase();
      if (rawNormalizedForSubstr.includes(needle)) return true;
    }
    for (const prefix of targets.protectedPrefixes) {
      const needle = prefix.toLowerCase();
      if (rawNormalizedForSubstr.includes(needle)) return true;
    }
    if (!readOnlyCli) {
      if (containsNonLogProtectedRootSubstr(rawNormalizedForSubstr, targets, targetPath, hasMutateOrEnterVerb)) {
        return true;
      }
    }
    if (!targetPath.includes('~')) break;
  }

  // 3. Shell command / argument candidate token scan across initial cwd and any cd/chdir/pushd/Set-Location targets
  const effectiveCwds = extractEffectiveCwdsFromCommand(targetPath, cwd, tildeHomes);
  const candidates = extractCommandPathCandidates(targetPath);
  for (const effCwd of effectiveCwds) {
    for (const cand of candidates) {
      for (const th of tildeHomes) {
        const norm = normalizeCandidatePathString(cand, effCwd, th);
        if (matchesProtectedNormalizedPath(norm, targets, { includeRoot: false })) {
          return true;
        }
        if (matchesProtectedRoot(norm, targets)) {
          if (hasMutateOrEnterVerb || !readOnlyCli) {
            return true;
          }
        }
        if (!cand.includes('~')) break;
      }
    }
  }

  return false;
}

// ============================================================================
// Human-Owned /pin Invariants Ledger (<dataDir>/invariants/<ws-hash>.json)
// ============================================================================

function resolveInvariantsLockPath(dataDir, workspacePath) {
  const wsHash = computeWorkspaceHash(workspacePath);
  if (!wsHash) return null;
  const invDir = join(dataDir, 'invariants');
  const invPath = getInvariantsPath(dataDir, wsHash);
  if (!invPath) return null;
  return {
    wsHash,
    invDir,
    invPath,
    lockPath: join(invDir, `${wsHash}.lock`),
  };
}

function normalizeLedgerItem(raw, isSuperseded = false) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const text = trimUtf8Bytes(scrub(safeStr(raw.text || raw.rule || '')), 1024);
  if (!text) return null;
  const base = {
    id: safeStr(raw.id) || `inv-${computeShortHash(text, 8)}`,
    text,
    scope: clampSingleLine(raw.scope || 'workspace', 64) || 'workspace',
    pinnedAt: safeStr(raw.pinnedAt || raw.createdAt) || nowIso(),
    pinnedBy: clampSingleLine(raw.pinnedBy || 'human', 64) || 'human',
    tags: Array.isArray(raw.tags)
      ? raw.tags.map((t) => clampSingleLine(t, 32)).filter(Boolean).slice(0, 12)
      : [],
  };
  if (safeStr(raw.supersedesId)) {
    base.supersedesId = safeStr(raw.supersedesId);
  }
  if (isSuperseded) {
    const status = safeStr(raw.status) === 'retired' ? 'retired' : 'superseded';
    return {
      ...base,
      status,
      supersededAt: safeStr(raw.supersededAt || raw.retiredAt) || nowIso(),
      supersededBy: clampSingleLine(raw.supersededBy || raw.retiredBy || 'human', 64) || 'human',
      replacedById: safeStr(raw.replacedById),
      reason: clampSingleLine(raw.reason || '', 240),
    };
  }
  return base;
}

function readLedgerUnlocked(dataDir, workspacePath) {
  const wsHash = computeWorkspaceHash(workspacePath);
  const empty = {
    schemaVersion: 1,
    version: 0,
    workspaceHash: wsHash,
    workspacePath: safeStr(scrub(workspacePath)),
    updatedAt: '',
    nextSeq: 1,
    items: [],
    superseded: [],
  };
  if (!dataDir || typeof dataDir !== 'string' || !wsHash) return empty;

  const invPath = getInvariantsPath(dataDir, wsHash);
  if (!invPath || !isNotSymlink(invPath)) return empty;

  const raw = readJsonSafe(invPath, null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return empty;

  const items = Array.isArray(raw.items)
    ? raw.items.map((it) => normalizeLedgerItem(it, false)).filter(Boolean).slice(-MAX_INVARIANTS_ITEMS)
    : [];
  const superseded = Array.isArray(raw.superseded)
    ? raw.superseded.map((it) => normalizeLedgerItem(it, true)).filter(Boolean).slice(-MAX_INVARIANTS_ITEMS)
    : [];

  const inferredVersion =
    Number.isInteger(raw.version) && raw.version >= 0
      ? raw.version
      : items.length > 0 || superseded.length > 0
        ? 1
        : 0;

  let maxSeq = toNonNegInt(raw.nextSeq, 0);
  for (const it of [...items, ...superseded]) {
    const m = /^inv-(\d+)$/i.exec(it.id);
    if (m) {
      const n = Number(m[1]);
      if (n >= maxSeq) maxSeq = n + 1;
    }
  }
  if (maxSeq < 1) maxSeq = items.length + superseded.length + 1;

  return {
    schemaVersion: 1,
    version: inferredVersion,
    workspaceHash: wsHash,
    workspacePath: safeStr(raw.workspacePath) || safeStr(scrub(workspacePath)),
    updatedAt: safeStr(raw.updatedAt),
    nextSeq: maxSeq,
    items,
    superseded,
  };
}

function allocateInvariantId(ledger, preferredId = '') {
  const used = new Set([
    ...ledger.items.map((i) => i.id.toLowerCase()),
    ...ledger.superseded.map((i) => i.id.toLowerCase()),
  ]);
  const cleanedPref = safeStr(preferredId);
  if (cleanedPref && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$/.test(cleanedPref) && !used.has(cleanedPref.toLowerCase())) {
    return cleanedPref;
  }
  let seq = Math.max(1, toNonNegInt(ledger.nextSeq, 1));
  while (used.has(`inv-${String(seq).padStart(3, '0')}`)) {
    seq += 1;
  }
  ledger.nextSeq = seq + 1;
  return `inv-${String(seq).padStart(3, '0')}`;
}

export function addHumanInvariant(dataDir, workspacePath, text, meta = {}) {
  if (!dataDir || typeof dataDir !== 'string') {
    return { ok: false, error: 'dataDir is required' };
  }
  const cleanText = trimUtf8Bytes(scrub(safeStr(text)), 1024);
  if (!cleanText) {
    return { ok: false, error: 'Invariant text must be non-empty' };
  }
  const m = meta && typeof meta === 'object' ? meta : {};
  if (String(m.actor || m.pinnedBy || '').toLowerCase() === 'agent') {
    return { ok: false, error: 'Agents are not permitted to mutate human-owned invariants' };
  }

  const paths = resolveInvariantsLockPath(dataDir, workspacePath);
  if (!paths) {
    return { ok: false, error: 'Invalid workspacePath' };
  }
  ensureDir(paths.invDir);

  return withLock(paths.lockPath, () => {
    const ledger = readLedgerUnlocked(dataDir, workspacePath);
    const normalizedLower = cleanText.replace(/\s+/g, ' ').toLowerCase();
    const existing = ledger.items.find(
      (it) => it.text.replace(/\s+/g, ' ').toLowerCase() === normalizedLower,
    );
    if (existing) {
      return {
        ok: true,
        added: false,
        duplicate: true,
        version: ledger.version,
        item: { ...existing },
        ledger,
      };
    }

    const item = normalizeLedgerItem(
      {
        id: allocateInvariantId(ledger, m.id),
        text: cleanText,
        scope: m.scope || 'workspace',
        pinnedAt: nowIso(),
        pinnedBy: m.pinnedBy || 'human',
        tags: Array.isArray(m.tags) ? m.tags : [],
      },
      false,
    );

    ledger.items.push(item);
    if (ledger.items.length > MAX_INVARIANTS_ITEMS) {
      ledger.items = ledger.items.slice(-MAX_INVARIANTS_ITEMS);
    }
    ledger.version += 1;
    ledger.updatedAt = nowIso();
    writeJsonAtomic(paths.invPath, ledger);

    return {
      ok: true,
      added: true,
      duplicate: false,
      version: ledger.version,
      item: { ...item },
      ledger,
    };
  });
}

export function supersedeHumanInvariant(dataDir, workspacePath, oldId, newText, meta = {}) {
  if (!dataDir || typeof dataDir !== 'string') {
    return { ok: false, error: 'dataDir is required' };
  }
  const targetId = safeStr(oldId);
  const cleanText = trimUtf8Bytes(scrub(safeStr(newText)), 1024);
  if (!targetId) return { ok: false, error: 'oldId is required' };
  if (!cleanText) return { ok: false, error: 'newText must be non-empty' };

  const m = meta && typeof meta === 'object' ? meta : {};
  if (String(m.actor || m.supersededBy || '').toLowerCase() === 'agent') {
    return { ok: false, error: 'Agents are not permitted to supersede human-owned invariants' };
  }

  const paths = resolveInvariantsLockPath(dataDir, workspacePath);
  if (!paths) return { ok: false, error: 'Invalid workspacePath' };
  ensureDir(paths.invDir);

  return withLock(paths.lockPath, () => {
    const ledger = readLedgerUnlocked(dataDir, workspacePath);
    const idx = ledger.items.findIndex((it) => it.id.toLowerCase() === targetId.toLowerCase());
    if (idx === -1) {
      return {
        ok: false,
        error: `Active invariant not found: ${targetId}`,
        version: ledger.version,
      };
    }

    const oldItem = ledger.items[idx];
    const stamp = nowIso();
    const newId = allocateInvariantId(ledger, m.newId);
    const newItem = normalizeLedgerItem(
      {
        id: newId,
        text: cleanText,
        scope: m.scope || oldItem.scope || 'workspace',
        pinnedAt: stamp,
        pinnedBy: m.pinnedBy || 'human',
        tags: Array.isArray(m.tags) ? m.tags : oldItem.tags || [],
        supersedesId: oldItem.id,
      },
      false,
    );

    const supersededRecord = normalizeLedgerItem(
      {
        ...oldItem,
        status: 'superseded',
        supersededAt: stamp,
        supersededBy: m.supersededBy || 'human',
        replacedById: newItem.id,
        reason: m.reason || `Superseded by ${newItem.id}`,
      },
      true,
    );

    ledger.items.splice(idx, 1, newItem);
    ledger.superseded.push(supersededRecord);
    if (ledger.superseded.length > MAX_INVARIANTS_ITEMS) {
      ledger.superseded = ledger.superseded.slice(-MAX_INVARIANTS_ITEMS);
    }
    ledger.version += 1;
    ledger.updatedAt = stamp;
    writeJsonAtomic(paths.invPath, ledger);

    return {
      ok: true,
      version: ledger.version,
      oldItem: { ...supersededRecord },
      newItem: { ...newItem },
      ledger,
    };
  });
}

export function retireHumanInvariant(dataDir, workspacePath, id, meta = {}) {
  if (!dataDir || typeof dataDir !== 'string') {
    return { ok: false, error: 'dataDir is required' };
  }
  const targetId = safeStr(id);
  if (!targetId) return { ok: false, error: 'id is required' };

  const m = meta && typeof meta === 'object' ? meta : {};
  if (String(m.actor || m.retiredBy || '').toLowerCase() === 'agent') {
    return { ok: false, error: 'Agents are not permitted to retire human-owned invariants' };
  }

  const paths = resolveInvariantsLockPath(dataDir, workspacePath);
  if (!paths) return { ok: false, error: 'Invalid workspacePath' };
  ensureDir(paths.invDir);

  return withLock(paths.lockPath, () => {
    const ledger = readLedgerUnlocked(dataDir, workspacePath);
    const idx = ledger.items.findIndex((it) => it.id.toLowerCase() === targetId.toLowerCase());
    if (idx === -1) {
      return {
        ok: false,
        error: `Active invariant not found: ${targetId}`,
        version: ledger.version,
      };
    }

    const oldItem = ledger.items[idx];
    const stamp = nowIso();
    const retiredRecord = normalizeLedgerItem(
      {
        ...oldItem,
        status: 'retired',
        supersededAt: stamp,
        supersededBy: m.retiredBy || 'human',
        replacedById: '',
        reason: m.reason || 'Retired by human',
      },
      true,
    );

    ledger.items.splice(idx, 1);
    ledger.superseded.push(retiredRecord);
    if (ledger.superseded.length > MAX_INVARIANTS_ITEMS) {
      ledger.superseded = ledger.superseded.slice(-MAX_INVARIANTS_ITEMS);
    }
    ledger.version += 1;
    ledger.updatedAt = stamp;
    writeJsonAtomic(paths.invPath, ledger);

    return {
      ok: true,
      version: ledger.version,
      retiredItem: { ...retiredRecord },
      ledger,
    };
  });
}

export function listHumanInvariants(dataDir, workspacePath) {
  const ledger = readLedgerUnlocked(dataDir, workspacePath);
  const retired = ledger.superseded.filter((it) => it.status === 'retired');
  return {
    workspaceHash: ledger.workspaceHash,
    workspacePath: ledger.workspacePath,
    version: ledger.version,
    updatedAt: ledger.updatedAt,
    items: ledger.items.map((it) => ({ ...it })),
    active: ledger.items.map((it) => ({ ...it })),
    superseded: ledger.superseded.map((it) => ({ ...it })),
    retired: retired.map((it) => ({ ...it })),
  };
}

/**
 * KV-cache-safe delta-only tail injection for human-owned invariants.
 * Returns null on routine turns or when no invariant version / compaction epoch delta exists.
 *
 * @param {string} dataDir
 * @param {string} workspacePath
 * @param {Record<string, any> | null} convState
 * @param {string} triggerReason
 */
export function computeDeltaInvariantInjection(dataDir, workspacePath, convState, triggerReason) {
  const reason = safeStr(triggerReason).toLowerCase();
  if (!ALLOWED_INJECTION_TRIGGERS.has(reason)) {
    return null;
  }

  const ledger = listHumanInvariants(dataDir, workspacePath);
  if (ledger.version <= 0) {
    return null;
  }

  const conv = convState && typeof convState === 'object' ? convState : {};
  const prevVersion = toNonNegInt(conv.lastInjectedInvariantVersion, 0);
  const currVersion = toNonNegInt(ledger.version, 0);
  const currCompactionEpoch = toNonNegInt(conv.compactionEpoch, 0);
  const prevCompactionEpoch = toNonNegInt(conv.lastInjectedCompactionEpoch, 0);

  const hasVersionDelta = currVersion > prevVersion;
  const hasCompactionDelta = currCompactionEpoch > prevCompactionEpoch;

  if (!hasVersionDelta && !hasCompactionDelta) {
    return null;
  }

  const supersedeNote = prevVersion > 0 && hasVersionDelta ? ` (supersedes v${prevVersion})` : '';
  const compactionNote = hasCompactionDelta ? ` | compactionEpoch=${currCompactionEpoch}` : '';
  const lines = [
    `[SoberLoop Invariants v${currVersion}${supersedeNote} | trigger=${reason}${compactionNote}]`,
  ];

  if (ledger.items.length > 0) {
    lines.push('Active human-owned invariants (authoritative):');
    for (const item of ledger.items) {
      lines.push(`- [${item.id}] ${item.text}`);
    }
  } else {
    lines.push('Active human-owned invariants: (none currently active)');
  }

  const recentSuperseded = ledger.superseded.slice(-6);
  if (recentSuperseded.length > 0) {
    lines.push('Superseded / retired rules (do not resurrect):');
    for (const old of recentSuperseded) {
      const label =
        old.status === 'retired'
          ? `RETIRED ${old.id}`
          : `SUPERSEDED ${old.id} -> ${old.replacedById || 'replaced'}`;
      lines.push(`- [${label}] ${truncateText(old.text, 120)}`);
    }
  }

  const text = trimUtf8Bytes(lines.join('\n'), MAX_INJECTION_BYTES, '\n... [invariants truncated]');

  return {
    text,
    version: currVersion,
    previousVersion: prevVersion,
    compactionEpoch: currCompactionEpoch,
    triggerReason: reason,
    activeCount: ledger.items.length,
    supersededCount: ledger.superseded.length,
    nextState: {
      lastInjectedInvariantVersion: currVersion,
      lastInjectedCompactionEpoch: currCompactionEpoch,
    },
    toString() {
      return text;
    },
  };
}

// ============================================================================
// Persistent Rot Probe Telemetry Store (<dataDir>/rot-probes-state.json)
// ============================================================================

function getProbePaths(dataDir) {
  return {
    statePath: join(dataDir, 'rot-probes-state.json'),
    lockPath: join(dataDir, 'rot-probes.lock'),
  };
}

function createEmptyConvProbe(convId) {
  return {
    conversationId: convId,
    files: Object.create(null),
    recentErrors: [],
    nudgesByEpoch: Object.create(null),
    oscillationEvents: 0,
    errorLoopEvents: 0,
    lastOscillation: null,
    lastErrorLoop: null,
    updatedAt: '',
  };
}

function loadProbeStateUnlocked(dataDir) {
  const { statePath } = getProbePaths(dataDir);
  const raw = readJsonSafe(statePath, null);
  const conversations = Object.create(null);
  if (raw && typeof raw === 'object' && !Array.isArray(raw) && raw.conversations && typeof raw.conversations === 'object') {
    for (const [cid, entry] of Object.entries(raw.conversations)) {
      if (!isSafeKey(cid) || !entry || typeof entry !== 'object') continue;
      const files = Object.create(null);
      if (entry.files && typeof entry.files === 'object') {
        for (const [fk, fv] of Object.entries(entry.files)) {
          if (!isSafeKey(fk) || !fv || typeof fv !== 'object') continue;
          const hashes = Array.isArray(fv.hashes)
            ? fv.hashes.filter((h) => typeof h === 'string' && h.length > 0).slice(-MAX_HASH_HISTORY_PER_FILE)
            : [];
          files[fk] = {
            epochId: safeStr(fv.epochId) || 'epoch-0',
            hashes,
          };
        }
      }
      const nudgesByEpoch = Object.create(null);
      if (entry.nudgesByEpoch && typeof entry.nudgesByEpoch === 'object') {
        for (const [ek, ev] of Object.entries(entry.nudgesByEpoch)) {
          if (!isSafeKey(ek)) continue;
          nudgesByEpoch[ek] = toNonNegInt(ev, 0);
        }
      }
      conversations[cid] = {
        conversationId: cid,
        files,
        recentErrors: Array.isArray(entry.recentErrors)
          ? entry.recentErrors.slice(-MAX_ERROR_WINDOW_STORAGE)
          : [],
        nudgesByEpoch,
        oscillationEvents: toNonNegInt(entry.oscillationEvents, 0),
        errorLoopEvents: toNonNegInt(entry.errorLoopEvents, 0),
        lastOscillation: entry.lastOscillation && typeof entry.lastOscillation === 'object' ? entry.lastOscillation : null,
        lastErrorLoop: entry.lastErrorLoop && typeof entry.lastErrorLoop === 'object' ? entry.lastErrorLoop : null,
        updatedAt: safeStr(entry.updatedAt),
      };
    }
  }
  return {
    version: 1,
    updatedAt: safeStr(raw?.updatedAt),
    conversations,
  };
}

function pruneProbeConversations(conversations) {
  const entries = Object.entries(conversations);
  if (entries.length <= MAX_PROBE_CONVERSATIONS) return conversations;
  entries.sort((a, b) => String(b[1]?.updatedAt || '').localeCompare(String(a[1]?.updatedAt || '')));
  const pruned = Object.create(null);
  for (let i = 0; i < MAX_PROBE_CONVERSATIONS; i += 1) {
    const [k, v] = entries[i];
    if (isSafeKey(k)) pruned[k] = v;
  }
  return pruned;
}

function updateProbeState(dataDir, mutator) {
  ensureDir(dataDir);
  const { statePath, lockPath } = getProbePaths(dataDir);
  return withLock(lockPath, () => {
    const state = loadProbeStateUnlocked(dataDir);
    const stamp = nowIso();
    const result = mutator(state, stamp);
    state.updatedAt = stamp;
    state.conversations = pruneProbeConversations(state.conversations);
    writeJsonAtomic(statePath, state);
    return result;
  });
}

function hashDiskFile(filePath) {
  const st = safeStat(filePath);
  if (!st || !st.isFile()) {
    return { ok: false, hash: '', reason: 'file_not_found' };
  }
  if (st.size > MAX_HASH_FILE_BYTES) {
    return {
      ok: true,
      hash: sha256Hex(`stat:${st.size}:${Math.trunc(st.mtimeMs)}`),
      reason: 'stat_fallback_large_file',
    };
  }
  try {
    const buf = readFileSync(filePath);
    return { ok: true, hash: sha256Hex(buf), reason: 'content_sha256' };
  } catch {
    return { ok: false, hash: '', reason: 'file_unreadable' };
  }
}

/**
 * Epoch-scoped disk SHA-256 oscillation probe.
 * Triggers FILE_OSCILLATION only within the SAME human-input `epochId` when:
 * - Immediate A -> B -> A revert: hash(t) === hash(t-2) && hash(t) !== hash(t-1), OR
 * - Repeated writes (>= 4) in the same epoch looping back to any historical hash != hash(t-1).
 * Cross-epoch human-requested reverts reset the epoch ring and never false-positive.
 *
 * @param {string} dataDir
 * @param {string} conversationId
 * @param {string} filePath
 * @param {string | number} epochId
 */
export function evaluateFileOscillation(dataDir, conversationId, filePath, epochId) {
  const convId = safeStr(conversationId);
  const cleanFile = safeStr(filePath);
  const epoch = safeStr(String(epochId ?? 'epoch-0')) || 'epoch-0';

  if (!dataDir || typeof dataDir !== 'string' || !isSafeKey(convId) || !cleanFile) {
    return {
      ok: false,
      oscillated: false,
      code: null,
      severity: ROT_LEVELS.GREEN,
      pattern: null,
      filePath: cleanFile,
      epochId: epoch,
      hash: '',
      writeCountInEpoch: 0,
      recentHashes: [],
      message: '',
    };
  }

  const diskHash = hashDiskFile(cleanFile);
  if (!diskHash.ok) {
    return {
      ok: false,
      oscillated: false,
      code: null,
      severity: ROT_LEVELS.GREEN,
      pattern: null,
      filePath: cleanFile,
      epochId: epoch,
      hash: '',
      writeCountInEpoch: 0,
      recentHashes: [],
      reason: diskHash.reason,
      message: '',
    };
  }

  const fileKey = canonicalRealKey(cleanFile) || canonicalFileKey(cleanFile);
  if (!isSafeKey(fileKey)) {
    return {
      ok: false,
      oscillated: false,
      code: null,
      severity: ROT_LEVELS.GREEN,
      pattern: null,
      filePath: cleanFile,
      epochId: epoch,
      hash: diskHash.hash,
      writeCountInEpoch: 0,
      recentHashes: [],
      message: '',
    };
  }

  const result = updateProbeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || createEmptyConvProbe(convId);
    const prevEntry = conv.files[fileKey];
    const sameEpoch = Boolean(prevEntry && prevEntry.epochId === epoch);
    const prevHashes = sameEpoch && Array.isArray(prevEntry.hashes) ? prevEntry.hashes.slice() : [];

    const currentHash = diskHash.hash;
    const prevLen = prevHashes.length;
    const lastHash = prevLen >= 1 ? prevHashes[prevLen - 1] : '';
    const secondLastHash = prevLen >= 2 ? prevHashes[prevLen - 2] : '';

    const nextHashes = [...prevHashes, currentHash].slice(-MAX_HASH_HISTORY_PER_FILE);
    const writeCountInEpoch = prevLen + 1;

    let pattern = null;
    if (sameEpoch && lastHash && currentHash !== lastHash) {
      if (secondLastHash && currentHash === secondLastHash) {
        pattern = 'ABA';
      } else if (writeCountInEpoch >= 4 && prevHashes.includes(currentHash)) {
        pattern = 'CYCLE_4PLUS';
      }
    }

    const oscillated = pattern !== null;
    delete conv.files[fileKey];
    conv.files[fileKey] = {
      epochId: epoch,
      hashes: nextHashes,
    };

    // Keep bounded file keys per conversation
    const fileKeys = Object.keys(conv.files);
    if (fileKeys.length > MAX_PROBE_FILES_PER_CONV) {
      const keep = fileKeys.slice(-MAX_PROBE_FILES_PER_CONV);
      const nextFiles = Object.create(null);
      for (const k of keep) nextFiles[k] = conv.files[k];
      conv.files = nextFiles;
    }

    if (oscillated) {
      conv.oscillationEvents += 1;
      conv.lastOscillation = {
        filePath: clampSingleLine(cleanFile, 200),
        epochId: epoch,
        pattern,
        hash: currentHash.slice(0, 16),
        ts: stamp,
      };
    }

    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;

    return {
      ok: true,
      oscillated,
      code: oscillated ? 'FILE_OSCILLATION' : null,
      severity: oscillated ? ROT_LEVELS.ORANGE : ROT_LEVELS.GREEN,
      pattern,
      filePath: cleanFile,
      epochId: epoch,
      hash: currentHash,
      writeCountInEpoch,
      recentHashes: nextHashes.slice(-6).map((h) => h.slice(0, 16)),
      oscillationEvents: conv.oscillationEvents,
      message: oscillated
        ? `File oscillation (${pattern}) detected on ${basename(cleanFile)} within epoch ${epoch}`
        : '',
    };
  });

  if (result.oscillated) {
    try {
      updateRuntimeState(dataDir, (rt) => {
        rt.totals.totalOscillationWarnings += 1;
      });
    } catch {
      // Best-effort runtime counter sync
    }
  }

  return result;
}

/**
 * Normalized repeated-error signature stall detector.
 * Triggers ERROR_LOOP_STALL when the same normalized error signature hits >= threshold (default 3)
 * times within the latest sliding window of 6 errors.
 *
 * @param {string} dataDir
 * @param {string} conversationId
 * @param {string} rawErrorText
 * @param {string} [command]
 * @param {{ windowSize?: number, threshold?: number }} [options]
 */
export function evaluateErrorLoop(dataDir, conversationId, rawErrorText, command = '', options = {}) {
  const convId = safeStr(conversationId);
  const sig = normalizeErrorSignature(typeof rawErrorText === 'string' ? rawErrorText : String(rawErrorText ?? ''));
  const windowSize = Math.max(3, Math.min(MAX_ERROR_WINDOW_STORAGE, toNonNegInt(options?.windowSize, DEFAULT_ERROR_WINDOW)));
  const threshold = Math.max(2, toNonNegInt(options?.threshold, DEFAULT_ERROR_THRESHOLD));

  if (!dataDir || typeof dataDir !== 'string' || !isSafeKey(convId) || !sig) {
    return {
      ok: false,
      looped: false,
      code: null,
      severity: ROT_LEVELS.GREEN,
      signature: sig,
      countInWindow: 0,
      windowSize,
      threshold,
      command: clampSingleLine(command, 160),
      sample: clampSingleLine(rawErrorText, 120),
      message: '',
    };
  }

  const cleanCmd = clampSingleLine(command, 160);
  const firstNonEmptyLine = String(rawErrorText ?? '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean) || '';
  const cleanSample = clampSingleLine(firstNonEmptyLine, 120);

  const result = updateProbeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || createEmptyConvProbe(convId);
    const nextErrors = [
      ...conv.recentErrors,
      {
        sig,
        ts: stamp,
        command: cleanCmd,
        sample: cleanSample,
      },
    ].slice(-MAX_ERROR_WINDOW_STORAGE);
    conv.recentErrors = nextErrors;

    const recentSlice = nextErrors.slice(-windowSize);
    let countInWindow = 0;
    for (const item of recentSlice) {
      if (item && item.sig === sig) countInWindow += 1;
    }

    const looped = countInWindow >= threshold;
    if (looped) {
      conv.errorLoopEvents += 1;
      conv.lastErrorLoop = {
        signature: sig,
        countInWindow,
        command: cleanCmd,
        sample: cleanSample,
        ts: stamp,
      };
    }

    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;

    return {
      ok: true,
      looped,
      code: looped ? 'ERROR_LOOP_STALL' : null,
      severity: looped ? ROT_LEVELS.ORANGE : ROT_LEVELS.GREEN,
      signature: sig,
      countInWindow,
      windowSize,
      threshold,
      errorLoopEvents: conv.errorLoopEvents,
      command: cleanCmd,
      sample: cleanSample,
      message: looped
        ? `Repeated error loop detected: signature ${sig} occurred ${countInWindow}/${windowSize} times`
        : '',
    };
  });

  if (result.looped) {
    try {
      updateRuntimeState(dataDir, (rt) => {
        rt.totals.totalRepeatErrorWarnings += 1;
      });
    } catch {
      // Best-effort runtime counter sync
    }
  }

  return result;
}

/**
 * Evaluate overall context-rot health across 4 tiers: GREEN / AMBER / ORANGE / RED.
 * Enforces a hard cap of at most 2 corrective nudge injections per human epoch to
 * prevent infinite correction loops, escalating to RED + Clean Relay `/fork` advice once capped.
 *
 * @param {Record<string, any> | null} convState
 * @param {{
 *   dataDir?: string,
 *   epochId?: string,
 *   maxNudgesPerEpoch?: number,
 *   recordNudge?: boolean,
 *   contextWatermarkWarn?: number,
 *   contextWatermarkOrange?: number,
 *   contextWatermarkRed?: number,
 *   oscillationResult?: object,
 *   errorLoopResult?: object,
 *   antiCheatFindings?: Array<object>,
 * }} [options]
 */
export function evaluateRotHealth(convState, options = {}) {
  const conv = convState && typeof convState === 'object' ? convState : {};
  const opts = options && typeof options === 'object' ? options : {};

  const epochId = safeStr(String(opts.epochId ?? conv.epochId ?? 'epoch-0')) || 'epoch-0';
  const maxNudgesPerEpoch = Math.max(
    1,
    toNonNegInt(opts.maxNudgesPerEpoch, DEFAULT_MAX_NUDGES_PER_EPOCH),
  );

  const warnTokens = toNonNegInt(opts.contextWatermarkWarn, DEFAULT_CONFIG.contextWatermarkWarn);
  const orangeTokens = toNonNegInt(opts.contextWatermarkOrange, Math.round(warnTokens * 1.25));
  const redTokens = toNonNegInt(opts.contextWatermarkRed, Math.round(warnTokens * 1.5));

  const contextTokens = toNonNegInt(
    conv.contextTokens ?? conv.contextWatermark ?? opts.contextTokens,
    0,
  );
  const compactionEpoch = toNonNegInt(conv.compactionEpoch, 0);

  // Merge persisted probe metrics if dataDir + conversationId are supplied
  let persistedNudges = 0;
  let persistedOscEvents = 0;
  let persistedErrLoopEvents = 0;
  const dataDir = safeStr(opts.dataDir);
  const convId = safeStr(conv.conversationId || opts.conversationId);
  if (dataDir && isSafeKey(convId)) {
    const probeState = loadProbeStateUnlocked(dataDir);
    const saved = probeState.conversations[convId];
    if (saved) {
      persistedNudges = toNonNegInt(saved.nudgesByEpoch?.[epochId], 0);
      persistedOscEvents = toNonNegInt(saved.oscillationEvents, 0);
      persistedErrLoopEvents = toNonNegInt(saved.errorLoopEvents, 0);
    }
  }

  const explicitNudges =
    conv.epochNudgeCount !== undefined
      ? toNonNegInt(conv.epochNudgeCount, 0)
      : conv.nudgesByEpoch && typeof conv.nudgesByEpoch === 'object'
        ? toNonNegInt(conv.nudgesByEpoch[epochId], 0)
        : 0;
  const usedNudgesInEpoch = Math.max(explicitNudges, persistedNudges);

  const hasOscillation = Boolean(
    opts.oscillationResult?.oscillated ||
      conv.oscillationDetected ||
      toNonNegInt(conv.oscillationEvents, 0) > 0,
  );
  const oscCount = Math.max(
    toNonNegInt(conv.oscillationEvents, 0),
    opts.oscillationResult?.oscillated ? Math.max(1, toNonNegInt(opts.oscillationResult.oscillationEvents, 1)) : 0,
    hasOscillation ? persistedOscEvents : 0,
  );

  const hasErrorLoop = Boolean(
    opts.errorLoopResult?.looped ||
      conv.errorLoopDetected ||
      toNonNegInt(conv.errorLoopEvents, 0) > 0,
  );
  const errorLoopCount = Math.max(
    toNonNegInt(conv.errorLoopEvents, 0),
    opts.errorLoopResult?.looped ? Math.max(1, toNonNegInt(opts.errorLoopResult.errorLoopEvents, 1)) : 0,
    hasErrorLoop ? persistedErrLoopEvents : 0,
  );

  const antiCheatCount = Array.isArray(opts.antiCheatFindings)
    ? opts.antiCheatFindings.length
    : toNonNegInt(conv.antiCheatFindingsCount, 0);

  const approachingErrorLoop = Boolean(
    !hasErrorLoop &&
      (toNonNegInt(opts.errorLoopResult?.countInWindow, 0) >= 2 ||
        (Array.isArray(conv.errorHistory) && conv.errorHistory.some((e) => toNonNegInt(e?.count, 0) === 2))),
  );

  const reasons = [];
  let level = ROT_LEVELS.GREEN;

  if (contextTokens >= redTokens) {
    level = ROT_LEVELS.RED;
    reasons.push(`context_watermark_critical(${contextTokens}>=${redTokens})`);
  } else if (contextTokens >= orangeTokens) {
    level = ROT_LEVELS.ORANGE;
    reasons.push(`context_watermark_high(${contextTokens}>=${orangeTokens})`);
  } else if (contextTokens >= warnTokens) {
    level = ROT_LEVELS.AMBER;
    reasons.push(`context_watermark_warn(${contextTokens}>=${warnTokens})`);
  }

  if (compactionEpoch >= 1 && level === ROT_LEVELS.GREEN) {
    level = ROT_LEVELS.AMBER;
    reasons.push(`post_compaction_drift_risk(epoch=${compactionEpoch})`);
  }

  if (approachingErrorLoop && level === ROT_LEVELS.GREEN) {
    level = ROT_LEVELS.AMBER;
    reasons.push('repeated_error_approaching_threshold');
  }

  if (hasOscillation) {
    reasons.push(`FILE_OSCILLATION(count=${oscCount})`);
    if (level === ROT_LEVELS.GREEN || level === ROT_LEVELS.AMBER) {
      level = ROT_LEVELS.ORANGE;
    }
  }

  if (hasErrorLoop) {
    reasons.push(`ERROR_LOOP_STALL(count=${errorLoopCount})`);
    if (level === ROT_LEVELS.GREEN || level === ROT_LEVELS.AMBER) {
      level = ROT_LEVELS.ORANGE;
    }
  }

  if (antiCheatCount > 0) {
    reasons.push(`ANTI_CHEAT_FINDINGS(count=${antiCheatCount})`);
    if (level === ROT_LEVELS.GREEN || level === ROT_LEVELS.AMBER) {
      level = ROT_LEVELS.ORANGE;
    }
  }

  // Compound or persistent rot escalates to RED
  if (
    (hasOscillation && hasErrorLoop) ||
    oscCount >= 2 ||
    errorLoopCount >= 2 ||
    (antiCheatCount > 0 && (hasOscillation || hasErrorLoop))
  ) {
    level = ROT_LEVELS.RED;
  }

  const hasBehavioralLoop = hasOscillation || hasErrorLoop || antiCheatCount > 0;
  let nudgeCapReached = usedNudgesInEpoch >= maxNudgesPerEpoch;
  if (nudgeCapReached && hasBehavioralLoop && (level === ROT_LEVELS.ORANGE || level === ROT_LEVELS.RED)) {
    level = ROT_LEVELS.RED;
    reasons.push(`nudge_cap_reached(${usedNudgesInEpoch}/${maxNudgesPerEpoch})`);
  }

  const wantsNudge = hasBehavioralLoop && (level === ROT_LEVELS.ORANGE || level === ROT_LEVELS.RED);
  const canInjectNudge = wantsNudge && !nudgeCapReached;
  let nextNudgeCount = usedNudgesInEpoch;

  if (canInjectNudge && opts.recordNudge === true && dataDir && isSafeKey(convId)) {
    nextNudgeCount = updateProbeState(dataDir, (state, stamp) => {
      const entry = state.conversations[convId] || createEmptyConvProbe(convId);
      const next = toNonNegInt(entry.nudgesByEpoch[epochId], 0) + 1;
      entry.nudgesByEpoch[epochId] = next;
      // Keep bounded epoch keys
      const eKeys = Object.keys(entry.nudgesByEpoch);
      if (eKeys.length > 24) {
        const trimmed = Object.create(null);
        for (const k of eKeys.slice(-24)) trimmed[k] = entry.nudgesByEpoch[k];
        entry.nudgesByEpoch = trimmed;
      }
      entry.updatedAt = stamp;
      delete state.conversations[convId];
      state.conversations[convId] = entry;
      return next;
    });
    nudgeCapReached = nextNudgeCount >= maxNudgesPerEpoch;
  }

  const recommendFork = level === ROT_LEVELS.RED || (hasBehavioralLoop && nudgeCapReached);
  let action = 'none';
  if (recommendFork && !canInjectNudge) {
    action = 'recommend_fork';
  } else if (canInjectNudge) {
    action = 'nudge';
  } else if (level === ROT_LEVELS.AMBER || (!hasBehavioralLoop && level === ROT_LEVELS.ORANGE)) {
    action = 'warn';
  }

  const tokK = Math.max(1, Math.round(contextTokens / 1000));
  let guidance = '';
  if (!hasBehavioralLoop && level === ROT_LEVELS.RED) {
    guidance =
      `SoberLoop Context Watch (${tokK}k tok): high context pressure detected; consider running /fork for a clean 4k-8k handoff before accuracy degrades.`;
  } else if (!hasBehavioralLoop && level === ROT_LEVELS.ORANGE) {
    guidance =
      `SoberLoop Context Watch (${tokK}k tok): context window is growing large; consider running /fork once the current milestone wraps up.`;
  } else if (level === ROT_LEVELS.RED && !canInjectNudge) {
    guidance =
      'SoberLoop RED alert: corrective nudge cap reached for this epoch. Stop repeating edits and run /fork (Clean Relay v2) or ask the human for direction.';
  } else if (canInjectNudge) {
    guidance =
      `SoberLoop ${level} corrective nudge (${nextNudgeCount}/${maxNudgesPerEpoch} for epoch ${epochId}): ` +
      'Stop repeating the same hypothesis. Inspect the verbatim fail-XX.txt log and pinned invariants, then take a genuinely different root-cause approach.';
  } else if (level === ROT_LEVELS.AMBER) {
    guidance =
      'SoberLoop AMBER telemetry: context pressure or early repetition detected; consider running /fork before context rot compounds.';
  }

  return {
    level,
    action,
    epochId,
    isBehavioralLoop: hasBehavioralLoop,
    canInjectNudge,
    nudgeCapReached,
    nudgesUsedInEpoch: nextNudgeCount,
    maxNudgesPerEpoch,
    remainingNudges: Math.max(0, maxNudgesPerEpoch - nextNudgeCount),
    recommendFork,
    reasons,
    guidance,
    signals: {
      contextTokens,
      compactionEpoch,
      hasOscillation,
      oscCount,
      hasErrorLoop,
      errorLoopCount,
      antiCheatCount,
    },
  };
}
