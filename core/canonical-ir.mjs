import { resolve } from 'node:path';
import {
  computeShortHash,
  estimateTokens,
  fileUriToPath,
  resolveNearestRealPath,
  toSafeMap,
} from './fs-utils.mjs';

const ANSI_ESCAPE_RE = /\x1B(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[@-Z\\-_])/g;
const ISO_TIMESTAMP_RE = /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g;
const CLOCK_TIMESTAMP_RE = /\b\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\b/g;
const DURATION_RE = /\b\d+(?:\.\d+)?\s*(?:ms|msec|msecs|s|sec|secs|seconds|us|usec|ns)\b/gi;
const PID_TOKEN_RE = /\b(?:pid|tid|process|worker)\s*[:=#]?\s*\d+\b/gi;
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const HEX_ADDR_RE = /\b0x[0-9a-f]{4,}\b/gi;
const TEMP_SUBDIR_RE =
  /(?:[A-Za-z]:)?(?:[^\s:'"()[\]{}]*[\\/])?(?:tmp|temp|var[\\/]+folders[\\/]+[^\\/\s]+[\\/]+[^\\/\s]+(?:[\\/]+T)?)[\\/]+[^\\/\s:'"()[\]{}]+(?=[\\/])/gi;
const TEMP_LEAF_RE =
  /(?:[A-Za-z]:)?(?:[\\/]+(?:tmp|temp|var[\\/]+folders|AppData[\\/]+Local[\\/]+Temp))[\\/]+[^\s:'"()[\]{}]+/gi;
const TEMP_SUFFIX_RE = /(\b(?:tmp|temp)[._-]?)[a-z0-9]{4,}\b/gi;
const FILE_LINE_COL_RE = /(\.[A-Za-z0-9]{1,8}):\d+(?::\d+)?\b/g;
const COLON_LINE_COL_RE = /:\d+:\d+\b/g;
const PAREN_LINE_COL_RE = /\(\d+,\s*\d+\)/g;
const WORD_LINE_COL_RE = /\bline\s+\d+(?:(?:,?\s*col(?:umn)?\s*\d+))?\b/gi;
const LOCAL_PORT_RE = /\b(localhost|127\.0\.0\.1|\[::1\]):\d{2,5}\b/gi;
const DECORATIVE_LINE_RE = /^[-=_*#~+:|\\/\s]{3,}$/;
const CORE_ERROR_LINE_RE =
  /(?:AssertionError|TypeError|ReferenceError|SyntaxError|RangeError|URIError|EvalError|AggregateError|Error|Exception|ENOENT|EACCES|EPERM|EEXIST|EISDIR|EMFILE|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ERR_[A-Z0-9_]+|\bFAIL(?:ED)?\b|Traceback|panic:|fatal:|error\[E\d+\]|TS\d{4}:)/i;
const CORE_ERROR_TYPE_RE =
  /\b(AssertionError|TypeError|ReferenceError|SyntaxError|RangeError|URIError|EvalError|AggregateError|[A-Z][A-Za-z0-9]*Error|[A-Z][A-Za-z0-9]*Exception|ENOENT|EACCES|EPERM|EEXIST|EISDIR|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ERR_[A-Z0-9_]+|TS\d{4}|E\d{4})\b/;

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toNonNegInt(value, fallback = 0) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.floor(num);
}

function toUniqueStringList(list, maxItems = 128) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const cleaned = safeStr(item);
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
    if (out.length >= maxItems) break;
  }
  return out;
}

/**
 * Truncate a string to at most `maxBytes` UTF-8 bytes without splitting
 * multi-byte UTF-8 sequences or UTF-16 surrogate pairs.
 *
 * @param {string} input
 * @param {number} maxBytes
 * @param {string} [suffix]
 * @returns {string}
 */
export function trimUtf8Bytes(input, maxBytes, suffix = '') {
  const str = typeof input === 'string' ? input : String(input ?? '');
  const limit = Number.isFinite(Number(maxBytes)) ? Math.floor(Number(maxBytes)) : 0;
  if (!str || limit <= 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= limit) return str;

  const tail = typeof suffix === 'string' ? suffix : '';
  const tailBytes = tail ? Buffer.byteLength(tail, 'utf8') : 0;
  const effectiveTail = tail && tailBytes < limit ? tail : '';
  const budget = limit - (effectiveTail ? tailBytes : 0);

  let lo = 0;
  let hi = str.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (Buffer.byteLength(str.slice(0, mid), 'utf8') <= budget) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }

  let cut = str.slice(0, lo);
  if (cut.length > 0) {
    const lastCode = cut.charCodeAt(cut.length - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      cut = cut.slice(0, -1);
    }
  }

  return effectiveTail ? `${cut}${effectiveTail}` : cut;
}

/**
 * Compute a stable 16-char SHA-256 hash for a workspace path after resolving
 * symlinks / Windows NTFS junctions via `resolveNearestRealPath`.
 *
 * @param {string} workspacePath
 * @returns {string}
 */
export function computeWorkspaceHash(workspacePath) {
  if (typeof workspacePath !== 'string' || !workspacePath.trim()) return '';
  let raw = workspacePath.trim();
  if (/^file:\/\//i.test(raw)) {
    raw = fileUriToPath(raw).trim();
  }
  if (!raw) return '';

  const nearest = resolveNearestRealPath(raw);
  let normalized = nearest.ok && nearest.realPath ? nearest.realPath : resolve(raw);
  normalized = normalized.replace(/\\/g, '/');
  if (normalized.length > 1 && !/^[A-Za-z]:\/$/.test(normalized)) {
    normalized = normalized.replace(/\/+$/, '');
  }
  if (process.platform === 'win32') {
    normalized = normalized.toLowerCase();
  }
  return computeShortHash(normalized, 16);
}

function scrubVolatileErrorLine(line) {
  return line
    .replace(ISO_TIMESTAMP_RE, '<TS>')
    .replace(CLOCK_TIMESTAMP_RE, '<TIME>')
    .replace(UUID_RE, '<UUID>')
    .replace(HEX_ADDR_RE, '<HEX>')
    .replace(PID_TOKEN_RE, '<PID>')
    .replace(DURATION_RE, '<DUR>')
    .replace(FILE_LINE_COL_RE, '$1:<LINE>')
    .replace(COLON_LINE_COL_RE, ':<LINE>')
    .replace(PAREN_LINE_COL_RE, '(<LINE>)')
    .replace(WORD_LINE_COL_RE, 'line <LINE>')
    .replace(TEMP_SUBDIR_RE, '<TMP>')
    .replace(TEMP_LEAF_RE, '<TMP>')
    .replace(TEMP_SUFFIX_RE, '$1<RAND>')
    .replace(LOCAL_PORT_RE, '$1:<PORT>')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Deterministically normalize an error message / stack excerpt by stripping ANSI escapes,
 * ISO timestamps, durations, PIDs, hex addresses, temporary directory suffixes, and line-number
 * fluctuations, returning the first 16 hex chars of the SHA-256 over the core error type
 * and top 2 effective error lines.
 *
 * @param {string} text
 * @returns {string}
 */
export function normalizeErrorSignature(text) {
  if (typeof text !== 'string' || !text.trim()) return '';

  const cleaned = text.replace(ANSI_ESCAPE_RE, '').replace(/\r\n?/g, '\n');
  const rawLines = cleaned
    .split('\n')
    .map((line) => scrubVolatileErrorLine(line))
    .filter((line) => line.length > 0 && !DECORATIVE_LINE_RE.test(line));

  if (rawLines.length === 0) return '';

  let coreType = '';
  const prioritized = [];
  const fallback = [];

  for (const line of rawLines) {
    if (!coreType) {
      const typeMatch = line.match(CORE_ERROR_TYPE_RE);
      if (typeMatch && typeMatch[1]) {
        coreType = typeMatch[1].toLowerCase();
      }
    }
    if (CORE_ERROR_LINE_RE.test(line)) {
      prioritized.push(line);
    } else if (!/^Node\.js\s+v\d+/i.test(line)) {
      fallback.push(line);
    }
  }

  const effectiveLines = (prioritized.length > 0 ? prioritized : fallback.length > 0 ? fallback : rawLines)
    .slice(0, 2)
    .map((line) => trimUtf8Bytes(line.toLowerCase(), 240));

  const canonical = [coreType || 'error', ...effectiveLines].join('\n');
  return computeShortHash(canonical, 16);
}

/**
 * Build a schema-normalized canonical tool-call IR entry.
 *
 * @param {Record<string, any>} [input]
 */
export function createCanonicalToolCall(input = {}) {
  const src = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const exitCode =
    src.exitCode === null || src.exitCode === undefined
      ? null
      : Number.isFinite(Number(src.exitCode))
        ? Math.trunc(Number(src.exitCode))
        : null;

  const rawStatus = safeStr(src.status).toLowerCase();
  let status = 'unknown';
  if (rawStatus === 'ok' || rawStatus === 'error' || rawStatus === 'blocked' || rawStatus === 'unknown') {
    status = rawStatus;
  } else if (exitCode === 0) {
    status = 'ok';
  } else if (typeof exitCode === 'number' && exitCode !== 0) {
    status = 'error';
  }

  const rawTokens = toNonNegInt(src.rawTokens);
  const foldedTokens =
    src.foldedTokens !== undefined ? toNonNegInt(src.foldedTokens) : rawTokens;
  const savedTokens =
    src.savedTokens !== undefined
      ? toNonNegInt(src.savedTokens)
      : Math.max(0, rawTokens - foldedTokens);

  const explicitSig = safeStr(src.errorSignature);
  const errorText = safeStr(src.errorText);
  const errorSignature =
    explicitSig || (status === 'error' && errorText ? normalizeErrorSignature(errorText) : '');

  const durationMs =
    src.durationMs === null || src.durationMs === undefined
      ? null
      : toNonNegInt(src.durationMs);

  return {
    id: safeStr(src.id || src.callId),
    tool: safeStr(src.tool || src.name) || 'unknown',
    category: safeStr(src.category) || 'generic',
    command: trimUtf8Bytes(safeStr(src.command), 512),
    targetPath: safeStr(src.targetPath || src.filePath || src.path),
    status,
    exitCode,
    durationMs,
    rawTokens,
    foldedTokens,
    savedTokens,
    folded: Boolean(src.folded ?? savedTokens > 0),
    errorSignature,
    summary: trimUtf8Bytes(safeStr(src.summary), 1024),
    ts: safeStr(src.ts || src.timestamp),
  };
}

/**
 * Build a schema-normalized canonical conversation turn IR entry.
 *
 * @param {Record<string, any>} [input]
 */
export function createCanonicalTurn(input = {}) {
  const src = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const index = toNonNegInt(src.index);
  const maxTextBytes =
    Number.isFinite(Number(src.maxTextBytes)) && Number(src.maxTextBytes) > 0
      ? Math.floor(Number(src.maxTextBytes))
      : 65_536;

  const userText = trimUtf8Bytes(
    String(src.userText ?? '').replace(/\r\n?/g, '\n').trim(),
    maxTextBytes,
  );
  const assistantText = trimUtf8Bytes(
    String(src.assistantText ?? '').replace(/\r\n?/g, '\n').trim(),
    maxTextBytes,
  );
  const thinkingSummary = trimUtf8Bytes(
    String(src.thinkingSummary ?? '').replace(/\r\n?/g, '\n').trim(),
    8192,
  );

  const toolCalls = Array.isArray(src.toolCalls)
    ? src.toolCalls.map((tc) => createCanonicalToolCall(tc))
    : [];

  const explicitRole = safeStr(src.role).toLowerCase();
  let role = 'mixed';
  if (
    explicitRole === 'user' ||
    explicitRole === 'assistant' ||
    explicitRole === 'system' ||
    explicitRole === 'tool' ||
    explicitRole === 'mixed'
  ) {
    role = explicitRole;
  } else if (userText && !assistantText) {
    role = 'user';
  } else if (!userText && assistantText) {
    role = 'assistant';
  }

  const createdAt = safeStr(src.createdAt || src.timestamp);
  const updatedAt = safeStr(src.updatedAt) || createdAt;

  const errorSigs = toUniqueStringList([
    ...(Array.isArray(src.errorSignatures) ? src.errorSignatures : []),
    ...toolCalls.map((tc) => tc.errorSignature).filter(Boolean),
  ]);

  const tokenEstimate =
    src.tokenEstimate !== undefined
      ? toNonNegInt(src.tokenEstimate)
      : estimateTokens(userText) + estimateTokens(assistantText) + estimateTokens(thinkingSummary);

  const metadata = Object.assign({}, toSafeMap(src.metadata));

  return {
    index,
    turnId: safeStr(src.turnId || src.id) || `turn-${index}`,
    role,
    createdAt,
    updatedAt,
    model: safeStr(src.model),
    userText,
    assistantText,
    thinkingSummary,
    toolCalls,
    filesRead: toUniqueStringList(src.filesRead),
    filesModified: toUniqueStringList(src.filesModified),
    errorSignatures: errorSigs,
    tokenEstimate,
    noiseTokens: toNonNegInt(src.noiseTokens),
    metadata,
  };
}
