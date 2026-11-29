import { execFile, execFileSync } from 'node:child_process';
import {
  closeSync,
  existsSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import {
  atomicWriteFile,
  canonicalRealKey,
  ensureDir,
  fileUriToPath,
  isNotSymlink,
  isPathInsideRoot,
  isSymlink,
  resolvePluginRoot,
  safeReaddir,
  safeReaddirWithTypes,
  safeStat,
  withLock,
  writeJsonAtomic,
} from '../core/fs-utils.mjs';

const HOST_ID = 'antigravity';
const DISPLAY_NAME = 'Antigravity';

const MAX_ANNOTATION_BYTES = 64 * 1024;
const MAX_ANNOTATION_TITLE_LEN = 240;
const MAX_INCREMENTAL_READ_BYTES = 8 * 1024 * 1024;
const MAX_OVERSIZED_LINE_SCAN_BYTES = 8 * 1024 * 1024;
const OVERSIZED_SCAN_CHUNK_BYTES = 64 * 1024;
const MAX_BG_TASK_TRANSCRIPT_TAIL_BYTES = 2 * 1024 * 1024;
const MAX_BG_TASK_LOG_TAIL_BYTES = 256 * 1024;
const SAFE_BG_TASK_SLUG_RE = /^task-[A-Za-z0-9_-]{1,32}$/;
const SUBAGENT_INSPECT_MAX_BYTES = 512 * 1024;
const COMPACTION_DROP_MIN_PREV_TOKENS = 25_000;
const COMPACTION_DROP_MIN_RATIO = 0.35;
const IN_PROGRESS_STATUSES = new Set(['PENDING', 'RUNNING', 'IN_PROGRESS', 'STREAMING']);

const CONV_ID_RE = /^[0-9a-zA-Z_-]{8,128}$/;
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;
const UNSAFE_SCRIPT_EXT_RE = /\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|com|sh|bash|zsh|ksh|csh|fish)$/i;
const MAX_SHIM_BYTES = 64 * 1024;
const MAX_TITLE_LEN = 256;
const DEFAULT_COOLDOWN_MS = 5_000;
const DEFAULT_UNAVAILABLE_REASON =
  'ANTIGRAVITY_AGENTAPI_EXE not available (running outside Antigravity Sidecar)';

const TOOL_MATCHER =
  'run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content';

const EMPTY_ANNOTATION = Object.freeze({ title: '', path: '', mtimeMs: 0, size: 0 });

const CAPABILITIES = Object.freeze({
  commandFolding: 'native',
  humanInputPinning: 'deduped-preinvocation',
  compactionEvent: 'incremental-tail',
  oscillationProbe: 'native',
  stopVerificationGate: 'native',
  zeroTokenInlineFeedback: 'native',
  oneClickForkLaunch: 'native',
});

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toNonNegInt(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return Math.floor(num);
}

function realPathNative(targetPath) {
  if (typeof realpathSync.native === 'function') {
    return realpathSync.native(targetPath);
  }
  return realpathSync(targetPath);
}

function tryRealPath(targetPath) {
  try {
    return realPathNative(targetPath);
  } catch {
    return '';
  }
}

function isSafeSessionId(sessionId) {
  if (typeof sessionId !== 'string') return false;
  const id = sessionId.trim();
  if (!id || id !== sessionId) return false;
  if (id === '.' || id === '..' || id.startsWith('.')) return false;
  if (
    id.includes('/') ||
    id.includes('\\') ||
    id.includes('..') ||
    id.includes('\0') ||
    id.includes(':')
  ) {
    return false;
  }
  return true;
}

function normalizeEventName(event) {
  const raw = safeStr(event);
  const lower = raw.toLowerCase();
  if (!lower) return '';
  if (lower === 'pre-tool' || lower === 'pretooluse') return 'pre-tool';
  if (lower === 'post-tool' || lower === 'posttooluse') return 'post-tool';
  if (lower === 'pre-invocation' || lower === 'preinvocation') return 'pre-invocation';
  if (lower === 'post-invocation' || lower === 'postinvocation') return 'post-invocation';
  if (lower === 'stop' || lower === 'subagentstop') return 'stop';
  if (lower === 'session-start' || lower === 'sessionstart') return 'session-start';
  if (lower === 'pre-compact' || lower === 'precompact') return 'pre-compact';
  if (lower === 'post-compact' || lower === 'postcompact') return 'post-compact';
  return lower;
}

function extractIntegerExitCode(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

function extractResultText(value) {
  if (typeof value === 'string') return value;
  if (!value || typeof value !== 'object') return '';
  if (Array.isArray(value)) {
    return value
      .map((item) => extractResultText(item))
      .filter(Boolean)
      .join('\n');
  }
  const parts = [];
  for (const key of ['stdout', 'stderr', 'output', 'content', 'text', 'message', 'error']) {
    const field = value[key];
    if (typeof field === 'string' && field.trim()) {
      parts.push(field);
    } else if (Array.isArray(field)) {
      const nested = extractResultText(field);
      if (nested) parts.push(nested);
    }
  }
  return parts.join('\n');
}

const ALLOWED_BG_HEADER_LINE_RE =
  /^(?:The tool's output was truncated\b|Here is a preview\b|Output truncated\b|A pre-tool hook\b|Created At:\s|Completed At:\s)/i;
const BG_TRUNCATED_HEADER_RE =
  /(?:output\s+(?:was\s+)?truncated|<truncated\b|full\s+output\s+(?:saved|available)\s+(?:to|at|in))/i;

function parseSystemMessageMeta(content) {
  let raw = typeof content === 'string' ? content.trim() : '';
  const initialHead = raw.length > 2048 ? raw.slice(0, 2048) : raw;
  const isSessionStartHook =
    !raw.startsWith('[Message]') &&
    (/injected by a SessionStart hook/i.test(initialHead) || /\bSessionStart hook\b/i.test(initialHead));

  const lower = raw.toLowerCase();
  const openTag = '<system_message>';
  const closeTag = '</system_message>';

  // Only unwrap an OUTER `<system_message>...</system_message>` envelope when `raw` does not
  // already start with `[Message]`, is not a SessionStart hook payload, and either starts
  // directly with `<system_message>` or with Antigravity's exact outer wrapper preamble.
  // Never let `<system_message>` tags printed inside stdout or SessionStart text hijack the envelope.
  if (!isSessionStartHook && !raw.startsWith('[Message]') && lower.endsWith(closeTag)) {
    const closeIdx = lower.lastIndexOf(closeTag);
    if (lower.startsWith(openTag) && closeIdx > openTag.length) {
      raw = raw.slice(openTag.length, closeIdx).trim();
    } else if (/^The following is a <system_message>(?:\s|$)/i.test(raw)) {
      const standaloneOpenRe = /(?:^|\r?\n)[ \t]*<system_message>[ \t]*(?:\r?\n|$)/gi;
      const msgPos = raw.indexOf('[Message]');
      let m;
      while ((m = standaloneOpenRe.exec(raw)) !== null) {
        const innerStart = m.index + m[0].length;
        if (innerStart < closeIdx && (msgPos === -1 || m.index < msgPos)) {
          raw = raw.slice(innerStart, closeIdx).trim();
          break;
        }
      }
    }
  }

  const headSlice = raw.length > 2048 ? raw.slice(0, 2048) : raw;
  const isSessionStartFinal =
    isSessionStartHook ||
    (!raw.startsWith('[Message]') &&
      (/injected by a SessionStart hook/i.test(headSlice) || /\bSessionStart hook\b/i.test(headSlice)));

  let body = raw;
  let sender = '';
  const msgIdx = raw.indexOf('[Message]');
  const hasMessageEnvelope = !isSessionStartFinal && msgIdx === 0;

  if (msgIdx !== -1) {
    const nlIdx = raw.indexOf('\n', msgIdx);
    const crIdx = raw.indexOf('\r', msgIdx);
    let headerEnd = raw.length;
    if (nlIdx !== -1 && nlIdx < headerEnd) headerEnd = nlIdx;
    if (crIdx !== -1 && crIdx < headerEnd) headerEnd = crIdx;

    let contentIdx = -1;
    let searchFrom = msgIdx + '[Message]'.length;
    while (searchFrom < headerEnd) {
      const idx = raw.indexOf('content=', searchFrom);
      if (idx === -1 || idx >= headerEnd) break;
      const prevCode = idx > 0 ? raw.charCodeAt(idx - 1) : 32;
      if (prevCode === 32 || prevCode === 9 || prevCode === 93) {
        contentIdx = idx;
        body = raw.slice(idx + 'content='.length).trim();
        break;
      }
      searchFrom = idx + 1;
    }

    // Parse `sender=` STRICTLY from the `[Message]` envelope header BEFORE `content=` (and before newline)
    const envelopeHeader = raw.slice(msgIdx, contentIdx !== -1 ? contentIdx : headerEnd);
    const senderMatch = envelopeHeader.match(/\bsender=([^\s\]\r\n]+)/);
    sender = senderMatch ? senderMatch[1].trim() : '';
  } else {
    const firstNl = raw.search(/\r?\n/);
    const firstLine = firstNl === -1 ? headSlice : raw.slice(0, Math.min(firstNl, 2048));
    const senderMatch = firstLine.match(/\bsender=([^\s\]\r\n]+)/);
    sender = senderMatch ? senderMatch[1].trim() : '';
  }

  return { raw, body, sender, isSessionStartHook: isSessionStartFinal, hasMessageEnvelope };
}

/**
 * Determine whether a SYSTEM_MESSAGE sender string represents an asynchronous
 * background task callback belonging to the session itself (`<self>/task-NN`).
 *
 * @param {string} sender
 * @param {string} [selfConversationId]
 * @returns {boolean}
 */
export function isSelfTaskSender(sender, selfConversationId = '') {
  const cleanSender = safeStr(sender);
  if (!cleanSender) return false;
  const cleanSelf = safeStr(selfConversationId);
  if (cleanSelf) {
    const lowerSender = cleanSender.toLowerCase();
    const lowerPrefix = `${cleanSelf.toLowerCase()}/task-`;
    if (lowerSender.startsWith(lowerPrefix)) {
      return true;
    }
  }
  return /^[^/\s]+\/task-[a-z0-9_-]+$/i.test(cleanSender);
}

/**
 * Classify whether an Antigravity step sequence belongs to a subagent.
 *
 * Invariant:
 *   1. If ANY `USER_INPUT` step exists in the session (`hasAnyUserInput`), the
 *      session is ALWAYS a main conversation (`isSubagent: false`), regardless of
 *      subsequent `SYSTEM_MESSAGE` entries from child subagents or async tasks.
 *   2. Async command task callbacks (`sender=<self>/task-*`) are ignored and
 *      never treated as external parent directives.
 *   3. Only when `!hasAnyUserInput` and the first substantive non-SessionStart
 *      message carries an external `sender` or explicit `subagent` role is the
 *      session marked `isSubagent: true`.
 *
 * @param {Array<object>} steps
 * @param {{ selfConversationId?: string, priorHasUserInput?: boolean, priorIsSubagent?: boolean, priorParentSessionId?: string }} [options]
 * @returns {{ hasAnyUserInput: boolean, isSubagent: boolean, parentSessionId: string }}
 */
export function classifyAntigravitySubagent(steps, options = {}) {
  const safeSteps = Array.isArray(steps) ? steps : [];
  const selfId = safeStr(options?.selfConversationId || options?.conversationId);

  let hasAnyUserInput = Boolean(options?.priorHasUserInput);
  let hasExternalSubagentDirective = Boolean(options?.priorIsSubagent);
  let parentSessionId = safeStr(options?.priorParentSessionId);

  for (const step of safeSteps) {
    if (!step || typeof step !== 'object') continue;
    const stepType = typeof step.type === 'string' ? step.type : '';

    if (stepType === 'USER_INPUT') {
      hasAnyUserInput = true;
      break;
    }

    if (step.role === 'subagent' || step.is_subagent === true || step.isSubagent === true) {
      hasExternalSubagentDirective = true;
      const explicitParent = safeStr(step.parent_conversation_id || step.parentConversationId);
      if (explicitParent && !isSelfTaskSender(explicitParent, selfId) && !parentSessionId) {
        parentSessionId = explicitParent;
      }
      continue;
    }

    if (stepType === 'SYSTEM_MESSAGE') {
      const meta = parseSystemMessageMeta(step.content);
      if (meta.isSessionStartHook) continue;
      if (meta.sender && isSelfTaskSender(meta.sender, selfId)) continue;

      if (meta.sender) {
        hasExternalSubagentDirective = true;
        if (!parentSessionId) {
          parentSessionId = meta.sender;
        }
      }
    }
  }

  if (hasAnyUserInput) {
    return {
      hasAnyUserInput: true,
      isSubagent: false,
      parentSessionId: '',
    };
  }

  return {
    hasAnyUserInput: false,
    isSubagent: hasExternalSubagentDirective,
    parentSessionId: hasExternalSubagentDirective ? parentSessionId : '',
  };
}

function inspectTranscriptHeadForSubagent(transcriptPath, selfConversationId = '') {
  if (!transcriptPath || typeof transcriptPath !== 'string') {
    return { hasAnyUserInput: false, isSubagent: false, parentSessionId: '' };
  }
  if (isSymlink(transcriptPath)) {
    return { hasAnyUserInput: false, isSubagent: false, parentSessionId: '' };
  }
  const st = safeStat(transcriptPath);
  if (!st || !st.isFile() || st.size === 0) {
    return { hasAnyUserInput: false, isSubagent: false, parentSessionId: '' };
  }

  const maxToRead = Math.min(st.size, SUBAGENT_INSPECT_MAX_BYTES);
  const steps = [];
  let fd;
  try {
    const buf = Buffer.allocUnsafe(maxToRead);
    fd = openSync(transcriptPath, 'r');
    const bytesRead = readSync(fd, buf, 0, maxToRead, 0);
    if (bytesRead <= 0) {
      return { hasAnyUserInput: false, isSubagent: false, parentSessionId: '' };
    }
    const slice = buf.subarray(0, bytesRead);
    let lineStart = 0;
    while (lineStart < bytesRead) {
      const nl = slice.indexOf(0x0a, lineStart);
      const lineEnd = nl === -1 ? bytesRead : nl;
      const rawLine = slice.subarray(lineStart, lineEnd).toString('utf8').replace(/^\uFEFF/, '').trim();
      if (rawLine) {
        try {
          const parsed = JSON.parse(rawLine);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            steps.push(parsed);
            if (parsed.type === 'USER_INPUT') {
              return { hasAnyUserInput: true, isSubagent: false, parentSessionId: '' };
            }
          }
        } catch {
          // Handle a line truncated at the head cap without misclassifying main sessions
          if (/"type"\s*:\s*"USER_INPUT"/.test(rawLine)) {
            return { hasAnyUserInput: true, isSubagent: false, parentSessionId: '' };
          }
        }
      }
      if (nl === -1) break;
      lineStart = nl + 1;
    }
  } catch {
    return { hasAnyUserInput: false, isSubagent: false, parentSessionId: '' };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }

  return classifyAntigravitySubagent(steps, { selfConversationId });
}

// ============================================================================
// Pure-text O(N) .pbtxt sidebar title reader (strictly inside annotations/)
// ============================================================================

function decodePbtxtQuoted(raw, startIndex) {
  const quote = raw[startIndex];
  if (quote !== '"' && quote !== "'") return null;

  const bytes = [];
  let i = startIndex + 1;
  const len = raw.length;

  const pushUtf8 = (str) => {
    for (const b of Buffer.from(str, 'utf8')) {
      bytes.push(b);
    }
  };

  while (i < len) {
    const ch = raw[i];
    if (ch === quote) {
      return { text: Buffer.from(bytes).toString('utf8'), nextIndex: i + 1 };
    }
    if (ch === '\n' || ch === '\r') {
      return null;
    }
    if (ch === '\\') {
      i += 1;
      if (i >= len) return null;
      const esc = raw[i];
      if (esc >= '0' && esc <= '7') {
        let oct = esc;
        if (i + 1 < len && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
          oct += raw[i + 1];
          i += 1;
          if (i + 1 < len && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
            oct += raw[i + 1];
            i += 1;
          }
        }
        bytes.push(parseInt(oct, 8) & 0xff);
        i += 1;
        continue;
      }
      if (esc === 'x' || esc === 'X') {
        let hex = '';
        if (i + 1 < len && /[0-9a-fA-F]/.test(raw[i + 1])) {
          hex += raw[i + 1];
          i += 1;
          if (i + 1 < len && /[0-9a-fA-F]/.test(raw[i + 1])) {
            hex += raw[i + 1];
            i += 1;
          }
        }
        if (!hex) return null;
        bytes.push(parseInt(hex, 16) & 0xff);
        i += 1;
        continue;
      }
      if (esc === 'u' || esc === 'U') {
        const width = esc === 'u' ? 4 : 8;
        const hex = raw.slice(i + 1, i + 1 + width);
        if (hex.length !== width || !/^[0-9a-fA-F]+$/.test(hex)) return null;
        const cp = parseInt(hex, 16);
        if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return null;
        if (cp >= 0xd800 && cp <= 0xdfff) {
          pushUtf8('\uFFFD');
        } else {
          pushUtf8(String.fromCodePoint(cp));
        }
        i += 1 + width;
        continue;
      }
      switch (esc) {
        case 'n':
          pushUtf8('\n');
          break;
        case 'r':
          pushUtf8('\r');
          break;
        case 't':
          pushUtf8('\t');
          break;
        case 'a':
          pushUtf8('\x07');
          break;
        case 'b':
          pushUtf8('\b');
          break;
        case 'f':
          pushUtf8('\f');
          break;
        case 'v':
          pushUtf8('\v');
          break;
        case '\\':
        case '"':
        case "'":
        case '?':
          pushUtf8(esc);
          break;
        default:
          pushUtf8(esc);
          break;
      }
      i += 1;
      continue;
    }

    const cp = raw.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    pushUtf8(raw.slice(i, i + step));
    i += step;
  }

  return null;
}

function skipPbtxtWsAndComments(raw, startIndex) {
  let i = startIndex;
  const len = raw.length;
  while (i < len) {
    const ch = raw[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i += 1;
      continue;
    }
    if (ch === '#') {
      while (i < len && raw[i] !== '\n') i += 1;
      continue;
    }
    break;
  }
  return i;
}

/**
 * Linear O(N) parser for the top-level `title` field in Antigravity plain-text
 * annotation files (`<appDataDir>/annotations/<sessionId>.pbtxt`).
 *
 * @param {string} raw
 * @returns {string}
 */
export function parseAnnotationPbtxtTitle(raw) {
  if (typeof raw !== 'string' || !raw) return '';
  const text = raw.replace(/^\uFEFF/, '');
  const len = text.length;
  let i = 0;
  let depth = 0;
  let foundTitle = '';

  while (i < len) {
    i = skipPbtxtWsAndComments(text, i);
    if (i >= len) break;

    const ch = text[i];
    if (ch === '{' || ch === '<') {
      depth += 1;
      i += 1;
      continue;
    }
    if (ch === '}' || ch === '>') {
      if (depth > 0) depth -= 1;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const lit = decodePbtxtQuoted(text, i);
      if (!lit) break;
      i = lit.nextIndex;
      continue;
    }

    if (/[A-Za-z_]/.test(ch)) {
      const idStart = i;
      i += 1;
      while (i < len && /[A-Za-z0-9_]/.test(text[i])) i += 1;
      const ident = text.slice(idStart, i);

      if (depth === 0 && ident === 'title') {
        let j = skipPbtxtWsAndComments(text, i);
        if (j < len && text[j] === ':') {
          j = skipPbtxtWsAndComments(text, j + 1);
          const parts = [];
          while (j < len && (text[j] === '"' || text[j] === "'")) {
            const lit = decodePbtxtQuoted(text, j);
            if (!lit) {
              parts.length = 0;
              break;
            }
            parts.push(lit.text);
            j = skipPbtxtWsAndComments(text, lit.nextIndex);
          }
          if (parts.length > 0) {
            const cleaned = parts
              .join('')
              .replace(/[\x00-\x1f\x7f]+/g, ' ')
              .replace(/\s+/g, ' ')
              .trim();
            if (cleaned) {
              foundTitle =
                cleaned.length > MAX_ANNOTATION_TITLE_LEN
                  ? cleaned.slice(0, MAX_ANNOTATION_TITLE_LEN).trim()
                  : cleaned;
            }
          }
          i = j;
          continue;
        }
      }
      continue;
    }

    i += 1;
  }

  return foundTitle;
}

/**
 * Read-only extraction of Antigravity sidebar title from `<appDataDir>/annotations/<sessionId>.pbtxt`.
 * Strictly enforces containment inside `annotations/`, rejects symlinked leaf files,
 * and never accesses any binary database files.
 *
 * @param {string} filePath
 * @param {string} sessionId
 * @param {{ statOnly?: boolean }} [options]
 */
export function readAnnotationForTranscript(filePath, sessionId, { statOnly = false } = {}) {
  if (typeof filePath !== 'string' || !filePath.trim()) return EMPTY_ANNOTATION;
  if (!isSafeSessionId(sessionId)) return EMPTY_ANNOTATION;

  const logsDir = dirname(filePath);
  const sysDir = dirname(logsDir);
  const convDir = dirname(sysDir);
  const brainDir = dirname(convDir);
  if (basename(brainDir).toLowerCase() !== 'brain') return EMPTY_ANNOTATION;

  const appDir = dirname(brainDir);
  const annotationsDir = join(appDir, 'annotations');
  const annDirStat = safeStat(annotationsDir);
  if (!annDirStat || !annDirStat.isDirectory()) return EMPTY_ANNOTATION;

  const realAnnotationsDir = tryRealPath(annotationsDir);
  if (!realAnnotationsDir) return EMPTY_ANNOTATION;

  const pbtxtPath = join(realAnnotationsDir, `${sessionId}.pbtxt`);
  if (!isPathInsideRoot(pbtxtPath, realAnnotationsDir) || !isNotSymlink(pbtxtPath)) {
    return EMPTY_ANNOTATION;
  }

  const realPbtxtPath = tryRealPath(pbtxtPath);
  if (!realPbtxtPath || !isPathInsideRoot(realPbtxtPath, realAnnotationsDir)) {
    return EMPTY_ANNOTATION;
  }

  const st = safeStat(realPbtxtPath);
  if (!st || !st.isFile() || st.size <= 0 || st.size > MAX_ANNOTATION_BYTES) {
    return EMPTY_ANNOTATION;
  }

  if (statOnly) {
    return { title: '', path: realPbtxtPath, mtimeMs: st.mtimeMs, size: st.size };
  }

  try {
    const raw = readFileSync(realPbtxtPath, 'utf-8');
    const title = parseAnnotationPbtxtTitle(raw);
    return { title, path: realPbtxtPath, mtimeMs: st.mtimeMs, size: st.size };
  } catch {
    return { title: '', path: realPbtxtPath, mtimeMs: st.mtimeMs, size: st.size };
  }
}

// ============================================================================
// Brain root discovery (NTFS junction-safe via realpathSync.native + cycle guard)
// ============================================================================

function pushBrainRoot(app, brainDir, out, seenBrainKeys) {
  if (!brainDir) return;
  const st = safeStat(brainDir);
  if (!st || !st.isDirectory()) return;
  const realBrain = tryRealPath(brainDir);
  if (!realBrain) return;
  const rk = canonicalRealKey(realBrain);
  if (!rk || seenBrainKeys.has(rk)) return;
  seenBrainKeys.add(rk);
  out.push({ app: app || HOST_ID, brainDir: realBrain });
}

/**
 * Discover Antigravity `brain/` roots safely across platforms, including Windows
 * NTFS junctions on `~/.gemini` via `realpathSync.native` with visited-set cycle protection.
 *
 * @param {{ env?: Record<string, string | undefined>, homeDir?: string }} [options]
 * @returns {Array<{ app: string, brainDir: string }>}
 */
export function discoverBrainRoots(options = {}) {
  const env = options?.env || process.env;
  const home = typeof options?.homeDir === 'string' && options.homeDir.trim()
    ? options.homeDir.trim()
    : homedir();

  const roots = [];
  const seenBrainKeys = new Set();
  const visitedBaseDirs = new Set();

  const explicitRoots = env?.SOBERLOOP_BRAIN_ROOTS ?? env?.CONTEXT_RELAY_BRAIN_ROOTS;
  if (explicitRoots !== undefined) {
    const raw = String(explicitRoots).trim();
    if (!raw) return [];
    for (const entry of raw.split(delimiter)) {
      const brainDir = entry.trim();
      if (brainDir) {
        pushBrainRoot(basename(dirname(brainDir)) || HOST_ID, brainDir, roots, seenBrainKeys);
      }
    }
    return roots;
  }

  if (typeof env?.ANTIGRAVITY_APP_DATA_DIR === 'string' && env.ANTIGRAVITY_APP_DATA_DIR.trim()) {
    const realAppDir = tryRealPath(env.ANTIGRAVITY_APP_DATA_DIR.trim());
    if (realAppDir && safeStat(realAppDir)?.isDirectory()) {
      pushBrainRoot(basename(realAppDir) || HOST_ID, join(realAppDir, 'brain'), roots, seenBrainKeys);
    }
  }

  const scanGeminiBase = (geminiBase) => {
    const realBase = tryRealPath(geminiBase);
    if (!realBase) return;
    const baseStat = safeStat(realBase);
    if (!baseStat || !baseStat.isDirectory()) return;

    const baseKey = canonicalRealKey(realBase);
    if (!baseKey || visitedBaseDirs.has(baseKey)) return;
    visitedBaseDirs.add(baseKey);

    pushBrainRoot(basename(realBase) || HOST_ID, join(realBase, 'brain'), roots, seenBrainKeys);

    const visitedChildren = new Set([baseKey]);
    for (const name of safeReaddir(realBase).sort()) {
      if (!name || name.startsWith('.')) continue;
      const appCandidate = join(realBase, name);
      const realApp = tryRealPath(appCandidate);
      if (!realApp) continue;
      const appKey = canonicalRealKey(realApp);
      if (!appKey || visitedChildren.has(appKey)) continue;
      visitedChildren.add(appKey);
      if (!safeStat(realApp)?.isDirectory()) continue;
      pushBrainRoot(name, join(realApp, 'brain'), roots, seenBrainKeys);
    }
  };

  scanGeminiBase(join(home, '.gemini'));

  const siblingNames = safeReaddirWithTypes(home)
    .map((entry) => entry.name)
    .filter((name) => {
      if (!name) return false;
      const low = name.toLowerCase();
      return low.startsWith('.gemini-') || low.startsWith('.gemini_');
    })
    .sort((a, b) => a.localeCompare(b));

  for (const name of siblingNames) {
    const candidate = join(home, name);
    if (safeStat(candidate)?.isDirectory()) {
      scanGeminiBase(candidate);
    }
  }

  return roots;
}

function buildSourceRecord(app, sessionId, convDir, brainDirReal) {
  const realConv = tryRealPath(convDir);
  if (!realConv || !isPathInsideRoot(realConv, brainDirReal)) return null;

  const sysDir = join(realConv, '.system_generated');
  const logsDir = join(sysDir, 'logs');
  const filePath = join(logsDir, 'transcript.jsonl');
  if (!existsSync(filePath) || !isNotSymlink(filePath)) return null;

  const realFile = tryRealPath(filePath);
  if (!realFile || !isPathInsideRoot(realFile, brainDirReal)) return null;

  const st = safeStat(realFile);
  if (!st || !st.isFile()) return null;

  const candidateFull = join(logsDir, 'transcript_full.jsonl');
  const hasFull =
    existsSync(candidateFull) &&
    isNotSymlink(candidateFull) &&
    Boolean(safeStat(candidateFull)?.isFile());

  const annMeta = readAnnotationForTranscript(realFile, sessionId, { statOnly: true });

  return {
    agent: HOST_ID,
    app: app || HOST_ID,
    sessionId,
    filePath: realFile,
    fullFilePath: hasFull ? candidateFull : null,
    mtimeMs: st.mtimeMs,
    size: st.size,
    annotationMtimeMs: annMeta.mtimeMs,
    annotationSize: annMeta.size,
  };
}

// ============================================================================
// Incremental byte-offset JSONL reader + silent compaction drop detector
// ============================================================================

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
 * Incrementally tail-read an Antigravity `transcript.jsonl` from `lastByteOffset`
 * using `openSync` + `readSync` without re-reading prior bytes.
 * Detects silent compaction drops (>= 35% drop from >= 25,000 tokens between
 * consecutive completed `PLANNER_RESPONSE` steps) and applies the fixed subagent check.
 *
 * @param {string} transcriptPath
 * @param {number} [lastByteOffset]
 * @param {{ maxBytes?: number, selfConversationId?: string, prevContextTokens?: number[], prevState?: object }} [options]
 */
export function readTranscriptIncremental(transcriptPath, lastByteOffset = 0, options = {}) {
  const requestedOffset =
    Number.isFinite(Number(lastByteOffset)) && Number(lastByteOffset) >= 0
      ? Math.floor(Number(lastByteOffset))
      : 0;

  const prevRecent = Array.isArray(options?.prevContextTokens)
    ? options.prevContextTokens.map((n) => toNonNegInt(n)).filter((n) => n > 0).slice(-2)
    : Array.isArray(options?.prevState?.recentContextTokens)
      ? options.prevState.recentContextTokens.map((n) => toNonNegInt(n)).filter((n) => n > 0).slice(-2)
      : [];

  const selfId = safeStr(options?.selfConversationId || options?.conversationId);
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
    parentSessionId: safeStr(options?.prevState?.parentSessionId),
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

  const maxBytes =
    Number.isFinite(Number(options?.maxBytes)) && Number(options.maxBytes) > 0
      ? Math.floor(Number(options.maxBytes))
      : MAX_INCREMENTAL_READ_BYTES;

  let priorSubagentInfo;
  if (reset || startOffset === 0) {
    priorSubagentInfo = { hasAnyUserInput: false, isSubagent: false, parentSessionId: '' };
  } else if (options?.prevState && typeof options.prevState === 'object') {
    priorSubagentInfo = {
      hasAnyUserInput: Boolean(options.prevState.hasAnyUserInput),
      isSubagent: Boolean(options.prevState.isSubagent),
      parentSessionId: safeStr(options.prevState.parentSessionId),
    };
  } else {
    priorSubagentInfo = inspectTranscriptHeadForSubagent(transcriptPath, selfId);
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
      newUserInputCount: 0,
      skippedOversizedLines: 0,
      hasAnyUserInput: priorSubagentInfo.hasAnyUserInput,
      isSubagent: priorSubagentInfo.hasAnyUserInput ? false : priorSubagentInfo.isSubagent,
      parentSessionId: priorSubagentInfo.hasAnyUserInput ? '' : priorSubagentInfo.parentSessionId,
      peakContextTokens: toNonNegInt(options?.prevState?.peakContextTokens),
      latestContextTokens: prevRecent.length > 0 ? prevRecent[prevRecent.length - 1] : 0,
      recentContextTokens: prevRecent,
      silentCompactionDetected: false,
      compactionDrop: null,
    };
  }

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
        const tailSlice = slice.subarray(lineStart, bytesRead);
        const tailText = tailSlice.toString('utf8').replace(/^\uFEFF/, '').trim();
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
            // Leave incomplete trailing line unconsumed so the next tail read retries it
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
        // Skip malformed complete line safely
      }
    }
  }

  const subagentInfo = classifyAntigravitySubagent(steps, {
    selfConversationId: selfId,
    priorHasUserInput: priorSubagentInfo.hasAnyUserInput,
    priorIsSubagent: priorSubagentInfo.isSubagent,
    priorParentSessionId: priorSubagentInfo.parentSessionId,
  });

  const recentContextTokens = reset ? [] : [...prevRecent];
  let peakContextTokens = reset ? 0 : toNonNegInt(options?.prevState?.peakContextTokens);
  let silentCompactionDetected = false;
  let compactionDrop = null;

  let newUserInputCount = 0;
  for (const step of steps) {
    if (step && step.type === 'USER_INPUT') {
      newUserInputCount += 1;
      continue;
    }
    if (!step || step.type !== 'PLANNER_RESPONSE') continue;
    const statusUpper = typeof step.status === 'string' ? step.status.toUpperCase() : '';
    if (IN_PROGRESS_STATUSES.has(statusUpper)) continue;

    const ctxTokens = toNonNegInt(step.input_tokens) + toNonNegInt(step.cache_read_tokens);
    if (ctxTokens <= 0) continue;

    if (ctxTokens > peakContextTokens) {
      peakContextTokens = ctxTokens;
    }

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
            stepIndex: step.step_index !== undefined ? step.step_index : null,
          };
        }
      }
    }

    recentContextTokens.push(ctxTokens);
    if (recentContextTokens.length > 2) {
      recentContextTokens.shift();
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
    newUserInputCount,
    skippedOversizedLines,
    hasAnyUserInput: subagentInfo.hasAnyUserInput,
    isSubagent: subagentInfo.isSubagent,
    parentSessionId: subagentInfo.parentSessionId,
    peakContextTokens,
    latestContextTokens,
    recentContextTokens,
    silentCompactionDetected,
    compactionDrop,
  };
}

function readCompanionTaskLogTail(transcriptPath, taskSlug, maxBytes = MAX_BG_TASK_LOG_TAIL_BYTES) {
  if (!transcriptPath || !SAFE_BG_TASK_SLUG_RE.test(taskSlug)) return '';
  const logsDir = dirname(transcriptPath);
  const sysDir = dirname(logsDir);
  if (basename(logsDir).toLowerCase() !== 'logs' || basename(sysDir).toLowerCase() !== '.system_generated') {
    return '';
  }
  if (!isNotSymlink(logsDir) || !isNotSymlink(sysDir)) return '';
  const tasksDir = join(sysDir, 'tasks');
  if (!isNotSymlink(tasksDir)) return '';
  const tasksStat = safeStat(tasksDir);
  if (!tasksStat || !tasksStat.isDirectory()) return '';
  const realTasksDir = tryRealPath(tasksDir);
  if (!realTasksDir) return '';

  const logPath = join(realTasksDir, `${taskSlug}.log`);
  if (!isPathInsideRoot(logPath, realTasksDir) || !isNotSymlink(logPath)) return '';
  const realLogPath = tryRealPath(logPath);
  if (!realLogPath || !isPathInsideRoot(realLogPath, realTasksDir)) return '';

  const st = safeStat(realLogPath);
  if (!st || !st.isFile() || st.size === 0) return '';

  const readLen = Math.min(st.size, maxBytes);
  const start = Math.max(0, st.size - readLen);
  const buf = Buffer.allocUnsafe(readLen);
  let fd;
  try {
    fd = openSync(realLogPath, 'r');
    const bytesRead = readSync(fd, buf, 0, readLen, start);
    if (bytesRead <= 0) return '';
    return buf.subarray(0, bytesRead).toString('utf8');
  } catch {
    return '';
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close failure
      }
    }
  }
}

/**
 * Tail-read Antigravity `transcript.jsonl` strictly for host-generated `SYSTEM_MESSAGE`
 * background task completion notifications matching tracked `taskIds`.
 * Never trusts `PLANNER_RESPONSE` or `USER_INPUT` entries, enforces optional per-taskId
 * minimum byte offsets (`minOffsetByTaskId`) to prevent historical replay, walks only
 * allowlisted host metadata lines to parse `exitCode` (never scanning command stdout),
 * and optionally supplements truncated exit-0 previews from the verified non-symlink
 * companion log inside `.system_generated/tasks/`.
 *
 * @param {string} transcriptPath
 * @param {string[]} taskIds
 * @param {{ maxTailBytes?: number, minOffsetByTaskId?: Record<string, number> }} [options]
 * @returns {Record<string, { taskId: string, status: 'finished' | 'canceled', exitCode: number | null, outputText: string }>}
 */
export function readBackgroundTaskCompletions(transcriptPath, taskIds = [], options = {}) {
  const results = Object.create(null);
  if (typeof transcriptPath !== 'string' || !transcriptPath.trim()) return results;
  if (!Array.isArray(taskIds) || taskIds.length === 0) return results;
  if (isSymlink(transcriptPath) || !isNotSymlink(transcriptPath)) return results;

  const wanted = new Set();
  for (const id of taskIds) {
    const clean = safeStr(id);
    if (clean) wanted.add(clean);
  }
  if (wanted.size === 0) return results;

  const minOffsetMap =
    options?.minOffsetByTaskId && typeof options.minOffsetByTaskId === 'object'
      ? options.minOffsetByTaskId
      : null;

  const st = safeStat(transcriptPath);
  if (!st || !st.isFile() || st.size === 0) return results;

  const maxTail =
    Number.isFinite(Number(options?.maxTailBytes)) && Number(options.maxTailBytes) > 0
      ? Math.floor(Number(options.maxTailBytes))
      : MAX_BG_TASK_TRANSCRIPT_TAIL_BYTES;
  const readLen = Math.min(st.size, maxTail);
  const start = Math.max(0, st.size - readLen);
  const buf = Buffer.allocUnsafe(readLen);
  let bytesRead = 0;
  let fd;
  try {
    fd = openSync(transcriptPath, 'r');
    bytesRead = readSync(fd, buf, 0, readLen, start);
  } catch {
    return results;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close failure
      }
    }
  }
  if (bytesRead <= 0) return results;

  const slice = buf.subarray(0, bytesRead);
  let lineStart = 0;
  if (start > 0) {
    const firstNl = slice.indexOf(0x0a);
    if (firstNl === -1) return results;
    lineStart = firstNl + 1;
  }

  while (lineStart < bytesRead) {
    const nl = slice.indexOf(0x0a, lineStart);
    const lineEnd = nl === -1 ? bytesRead : nl;
    const lineFileStart = start + lineStart;
    const rawLine = slice.subarray(lineStart, lineEnd).toString('utf8').replace(/^\uFEFF/, '').trim();
    lineStart = nl === -1 ? bytesRead : nl + 1;
    if (!rawLine) continue;

    let entry;
    try {
      entry = JSON.parse(rawLine);
    } catch {
      continue;
    }
    if (!entry || typeof entry !== 'object' || entry.type !== 'SYSTEM_MESSAGE') continue;
    if (typeof entry.content !== 'string' || !entry.content) continue;

    const meta = parseSystemMessageMeta(entry.content);
    // Require genuine Antigravity `[Message]` host envelope (never SessionStart hook text) with matching tracked sender
    if (meta.isSessionStartHook || !meta.hasMessageEnvelope || !meta.sender || !wanted.has(meta.sender)) continue;

    // Enforce launch-time transcript byte offset so historical completions can never be replayed
    const minOffset = minOffsetMap ? toNonNegInt(minOffsetMap[meta.sender]) : 0;
    if (minOffset > 0 && lineFileStart < minOffset) continue;

    const finishedPrefix = `Task id "${meta.sender}" finished with result:`;
    const canceledPrefix = `Task id "${meta.sender}" was canceled with result:`;
    const body = (meta.body || '').trimStart();

    if (body.startsWith(canceledPrefix)) {
      results[meta.sender] = {
        taskId: meta.sender,
        status: 'canceled',
        exitCode: null,
        outputText: '',
      };
      continue;
    }

    if (!body.startsWith(finishedPrefix)) continue;

    const resultBody = body.slice(finishedPrefix.length).trim();
    const bodyLines = resultBody.split(/\r?\n/);

    // Walk strictly allowlisted Antigravity host metadata lines from line 0 until
    // `Command exited with code <N>.` — stop fail-closed on any unrecognized line
    // (such as `Command timed out.`) so command stdout can never spoof an exit code.
    let exitCode = null;
    let exitLineIdx = -1;
    let headerTruncated = false;
    const maxHeaderLines = Math.min(bodyLines.length, 16);
    for (let li = 0; li < maxHeaderLines; li += 1) {
      const trimmedLine = bodyLines[li].trim();
      if (!trimmedLine) continue;
      const exitMatch = /^Command exited with code (-?\d+)\.?\s*$/i.exec(trimmedLine);
      if (exitMatch && exitMatch[1]) {
        exitCode = extractIntegerExitCode(exitMatch[1]);
        exitLineIdx = li;
        break;
      }
      if (ALLOWED_BG_HEADER_LINE_RE.test(trimmedLine)) {
        if (BG_TRUNCATED_HEADER_RE.test(trimmedLine)) {
          headerTruncated = true;
        }
        continue;
      }
      // Unrecognized leading line (e.g. `Command timed out.` or raw error text) -> fail closed
      break;
    }

    let outputText = '';
    if (exitLineIdx !== -1) {
      let nextIdx = exitLineIdx + 1;
      while (nextIdx < bodyLines.length && !bodyLines[nextIdx].trim()) {
        nextIdx += 1;
      }
      if (nextIdx < bodyLines.length && /^Command output:\s*$/i.test(bodyLines[nextIdx].trim())) {
        outputText = bodyLines.slice(nextIdx + 1).join('\n').trim();
      } else {
        outputText = bodyLines.slice(exitLineIdx + 1).join('\n').trim();
      }
    } else {
      outputText = resultBody;
    }

    // If Antigravity truncated the inline preview on an exit-0 completion, supplement from
    // the verified non-symlink companion task log strictly inside `.system_generated/tasks/`.
    const appearsTruncated =
      headerTruncated ||
      BG_TRUNCATED_HEADER_RE.test(outputText) ||
      outputText.length < 40;
    if (exitCode === 0 && appearsTruncated) {
      const slug = meta.sender.split('/').pop() || '';
      const logTail = readCompanionTaskLogTail(transcriptPath, slug);
      if (logTail && logTail.trim()) {
        outputText = `${outputText}\n${logTail}`.trim();
      }
    }

    results[meta.sender] = {
      taskId: meta.sender,
      status: 'finished',
      exitCode,
      outputText,
    };
  }

  return results;
}

// ============================================================================
// Antigravity AgentAPI read-only shim extractor + hot-launch client
// ============================================================================

function sanitizeTitle(title) {
  let cleaned = safeStr(title)
    .replace(/[\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= MAX_TITLE_LEN) return cleaned;
  cleaned = cleaned.slice(0, MAX_TITLE_LEN);
  const lastCode = cleaned.charCodeAt(cleaned.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cleaned = cleaned.slice(0, -1);
  }
  return cleaned.trimEnd();
}

function execFileAsyncDefault(file, args, options) {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(file, args, options, (err, stdout, stderr) => {
      if (err) {
        if (err.stderr === undefined && stderr) {
          err.stderr = stderr;
        }
        rejectPromise(err);
        return;
      }
      resolvePromise(typeof stdout === 'string' ? stdout : String(stdout ?? ''));
    });
  });
}

function safeUriToPath(uri) {
  const cleaned = safeStr(uri);
  if (!cleaned) return '';
  try {
    const decoded = fileUriToPath(cleaned);
    return typeof decoded === 'string' ? decoded : '';
  } catch {
    return '';
  }
}

function parseJsonLenient(text) {
  if (typeof text !== 'string') return null;
  const trimmed = text.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start !== -1 && end > start) {
      try {
        return JSON.parse(trimmed.slice(start, end + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

function normalizeTimestamp(value) {
  if (value == null || value === '') return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) {
    const ms = value > 1e12 ? value : value * 1000;
    const date = new Date(ms);
    return Number.isNaN(date.getTime()) ? '' : date.toISOString();
  }
  if (typeof value === 'object') {
    const seconds = Number(value.seconds ?? 0);
    const nanos = Number(value.nanos ?? 0);
    if (Number.isFinite(seconds) && Number.isFinite(nanos) && (seconds !== 0 || nanos !== 0)) {
      const date = new Date(seconds * 1000 + Math.floor(nanos / 1e6));
      return Number.isNaN(date.getTime()) ? '' : date.toISOString();
    }
  }
  return '';
}

function formatExecError(err) {
  if (!err) return 'Unknown agentapi execution error';
  const parts = [];
  if (err.code === 'ETIMEDOUT' || (err.killed && err.signal)) {
    parts.push(`agentapi timed out or killed (${err.code || err.signal})`);
  } else if (typeof err.message === 'string' && err.message.trim()) {
    parts.push(err.message.trim().split(/\r?\n/)[0]);
  }
  const stderr =
    typeof err.stderr === 'string'
      ? err.stderr.trim()
      : Buffer.isBuffer(err.stderr)
        ? err.stderr.toString('utf-8').trim()
        : '';
  if (stderr) {
    parts.push(stderr.slice(0, 400));
  }
  return parts.join(': ') || 'agentapi command failed';
}

export function extractConversationIdFromOutput(raw, stdoutText) {
  const candidates = [
    raw?.response?.newConversation?.conversationId,
    raw?.response?.newConversation?.conversation_id,
    raw?.response?.newConversation?.id,
    raw?.response?.new_conversation?.conversationId,
    raw?.response?.new_conversation?.conversation_id,
    raw?.response?.new_conversation?.id,
    raw?.newConversation?.conversationId,
    raw?.newConversation?.conversation_id,
    raw?.newConversation?.id,
    raw?.new_conversation?.conversationId,
    raw?.new_conversation?.conversation_id,
    raw?.new_conversation?.id,
    raw?.conversationId,
    raw?.conversation_id,
    raw?.id,
    raw?.response?.conversationId,
    raw?.response?.conversation_id,
    raw?.response?.id,
    raw?.conversation?.conversationId,
    raw?.conversation?.conversation_id,
    raw?.conversation?.id,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && CONV_ID_RE.test(candidate.trim())) {
      return candidate.trim();
    }
  }
  // Never regex-scan structured JSON output (whose echoed prompt may contain SourceSession <OLD-UUID>)
  if ((!raw || typeof raw !== 'object') && typeof stdoutText === 'string') {
    const match = stdoutText.match(UUID_RE);
    if (match) return match[0];
  }
  return '';
}

/**
 * Build a validated Antigravity `conversation://<id>` deep link (plain URI or Markdown link).
 *
 * @param {string} conversationId
 * @param {string} [label]
 * @returns {string}
 */
export function buildConversationLink(conversationId, label = '') {
  const cleanId = safeStr(conversationId);
  if (!CONV_ID_RE.test(cleanId)) return '';
  const uri = `conversation://${cleanId}`;
  const cleanLabel = safeStr(label).replace(/[\[\]\r\n]/g, ' ').trim();
  return cleanLabel ? `[${cleanLabel}](${uri})` : uri;
}

/**
 * Read-only parser for Antigravity `agentapi` wrapper shims (`.bat` on Windows,
 * POSIX shell script on macOS/Linux) to extract the native executable path without
 * ever executing the shim script itself.
 *
 * @param {string} content
 * @param {string} [platform]
 * @returns {string}
 */
export function extractBinaryFromShim(content, platform = process.platform) {
  if (typeof content !== 'string') return '';
  const cleaned = content.replace(/^\uFEFF/, '');
  if (!cleaned.trim()) return '';

  const lines = cleaned.split(/\r?\n/);

  if (platform === 'win32') {
    const winPatterns = [
      /^\s*(?:call\s+)?"([^"\r\n]+\.exe)"\s+agentapi(?:\s|$)/i,
      /"([^"\r\n]+\.exe)"\s+agentapi(?:\s|$)/i,
      /"([^"\r\n]+\.exe)"/i,
    ];
    for (const pattern of winPatterns) {
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || /^(?:@?echo\b|rem\b|::)/i.test(line)) continue;
        const match = line.match(pattern);
        if (!match || !match[1]) continue;
        const candidate = match[1].trim();
        if (!candidate || /[\0\r\n&|<>;"'`%]/.test(candidate)) continue;
        if (!/\.exe$/i.test(candidate) || UNSAFE_SCRIPT_EXT_RE.test(candidate)) continue;
        return candidate;
      }
    }
    return '';
  }

  const posixPatterns = [
    /\bexec\s+"([^"\r\n]+)"\s+agentapi(?:\s|$)/,
    /\bexec\s+'([^'\r\n]+)'\s+agentapi(?:\s|$)/,
    /\bexec\s+([^\s"'`\r\n;&|<>]+)\s+agentapi(?:\s|$)/,
    /^\s*"([^"\r\n]+)"\s+agentapi(?:\s|$)/,
    /^\s*'([^'\r\n]+)'\s+agentapi(?:\s|$)/,
  ];
  for (const pattern of posixPatterns) {
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const match = line.match(pattern);
      if (!match || !match[1]) continue;
      const candidate = match[1].trim();
      if (!candidate || /[\0\r\n&|<>;"'`$]/.test(candidate)) continue;
      if (UNSAFE_SCRIPT_EXT_RE.test(candidate)) continue;
      return candidate;
    }
  }

  return '';
}

/**
 * Resolve the native Antigravity AgentAPI binary path without ever invoking a shell shim.
 *
 * @param {object} [options]
 */
export function resolveAgentApiExecutable(options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const hasCustomExists = typeof options.existsSync === 'function';
  const checkExists = hasCustomExists ? options.existsSync : existsSync;
  const checkNotSymlink =
    typeof options.isNotSymlink === 'function'
      ? options.isNotSymlink
      : hasCustomExists
        ? () => true
        : isNotSymlink;
  const readText = typeof options.readFileSync === 'function' ? options.readFileSync : readFileSync;
  const home = typeof options.homedir === 'function' ? options.homedir() : homedir();

  const tryCandidate = (candidatePath, { prefixArgs = ['agentapi'], requireExeOnWin = false } = {}) => {
    const trimmed = safeStr(candidatePath);
    if (!trimmed || trimmed.includes('\0') || UNSAFE_SCRIPT_EXT_RE.test(trimmed)) return null;
    if (requireExeOnWin && platform === 'win32' && !/\.exe$/i.test(trimmed)) return null;
    try {
      if (!checkExists(trimmed)) return null;
      if (!checkNotSymlink(trimmed)) return null;
      if (!hasCustomExists) {
        const st = safeStat(trimmed);
        if (!st || !st.isFile()) return null;
      }
    } catch {
      return null;
    }
    return { available: true, file: trimmed, prefixArgs };
  };

  if (options.file || options.executable) {
    const customPrefix = Array.isArray(options.prefixArgs) ? options.prefixArgs : ['agentapi'];
    const explicit = tryCandidate(options.file || options.executable, { prefixArgs: customPrefix });
    if (explicit) return explicit;
  }

  const sidecarExe = tryCandidate(env?.ANTIGRAVITY_AGENTAPI_EXE);
  if (sidecarExe) return sidecarExe;

  const envExe = tryCandidate(env?.ANTIGRAVITY_EXECUTABLE);
  if (envExe) return envExe;

  // Traverse legitimate NTFS junctions on ~/.gemini safely before reading the shim leaf.
  const rawGeminiDir = join(home, '.gemini');
  const effectiveGeminiDir = hasCustomExists ? rawGeminiDir : tryRealPath(rawGeminiDir) || rawGeminiDir;
  const binDir = join(effectiveGeminiDir, 'antigravity', 'bin');
  const shimPath = platform === 'win32' ? join(binDir, 'agentapi.bat') : join(binDir, 'agentapi');

  try {
    if (checkExists(shimPath) && checkNotSymlink(shimPath)) {
      let canReadShim = true;
      if (!hasCustomExists) {
        const st = safeStat(shimPath);
        if (!st || !st.isFile() || st.size > MAX_SHIM_BYTES) {
          canReadShim = false;
        }
      }
      if (canReadShim) {
        const shimContent = readText(shimPath, 'utf-8');
        const extracted = extractBinaryFromShim(shimContent, platform);
        if (extracted) {
          const fromShim = tryCandidate(extracted, { requireExeOnWin: true });
          if (fromShim) return fromShim;
        }
      }
    }
  } catch {
    // Fall back to standard installation paths below
  }

  const fallbackCandidates = [];
  if (platform === 'win32') {
    const localAppData = safeStr(env?.LOCALAPPDATA);
    if (localAppData) {
      fallbackCandidates.push(
        join(localAppData, 'Programs', 'antigravity', 'resources', 'bin', 'language_server.exe'),
      );
    }
    fallbackCandidates.push(
      join(binDir, 'language_server_windows_x64.exe'),
      join(binDir, 'language_server.exe'),
    );
  } else {
    fallbackCandidates.push(
      join(binDir, 'language_server_macos_arm64'),
      join(binDir, 'language_server_macos_x64'),
      join(binDir, 'language_server_linux_x64'),
      join(binDir, 'language_server'),
    );
  }

  for (const candidate of fallbackCandidates) {
    const resolved = tryCandidate(candidate);
    if (resolved) return resolved;
  }

  return {
    available: false,
    reason: DEFAULT_UNAVAILABLE_REASON,
  };
}

/**
 * Normalize metadata returned by `agentapi get-conversation-metadata`.
 *
 * @param {string | object} raw
 */
export function parseMetadataPayload(raw) {
  const payload = typeof raw === 'string' ? parseJsonLenient(raw) : raw;
  const obj = payload && typeof payload === 'object' ? payload : {};
  const meta =
    obj?.response?.conversationMetadata?.metadata ||
    obj?.response?.conversation_metadata?.metadata ||
    obj?.conversationMetadata?.metadata ||
    obj?.conversation_metadata?.metadata ||
    obj?.metadata ||
    {};

  const projectId =
    safeStr(meta?.projectId) ||
    safeStr(meta?.project_id) ||
    safeStr(obj?.response?.conversationMetadata?.projectId) ||
    safeStr(obj?.response?.conversation_metadata?.project_id) ||
    safeStr(obj?.projectId) ||
    safeStr(obj?.project_id);

  const rawWorkspaces = Array.isArray(meta?.workspaces)
    ? meta.workspaces
    : Array.isArray(meta?.workspace)
      ? meta.workspace
      : [];

  const workspaces = rawWorkspaces
    .filter((ws) => ws && typeof ws === 'object')
    .map((ws) => {
      const workspaceFolderAbsoluteUri =
        safeStr(ws.workspaceFolderAbsoluteUri) ||
        safeStr(ws.workspace_folder_absolute_uri) ||
        safeStr(ws.uri) ||
        safeStr(ws.folderUri);
      const gitRootAbsoluteUri =
        safeStr(ws.gitRootAbsoluteUri) || safeStr(ws.git_root_absolute_uri);
      const branchName =
        safeStr(ws.branchName) ||
        safeStr(ws.branch_name) ||
        safeStr(ws.repository?.branchName) ||
        safeStr(ws.repository?.branch_name);
      return {
        ...ws,
        workspaceFolderAbsoluteUri,
        gitRootAbsoluteUri,
        branchName,
        path: safeUriToPath(workspaceFolderAbsoluteUri),
        gitRoot: safeUriToPath(gitRootAbsoluteUri),
      };
    });

  const uriSet = new Set();
  const rawUris = Array.isArray(meta?.workspaceUris)
    ? meta.workspaceUris
    : Array.isArray(meta?.workspace_uris)
      ? meta.workspace_uris
      : [];
  for (const uri of rawUris) {
    const cleaned = safeStr(uri);
    if (cleaned) uriSet.add(cleaned);
  }
  for (const ws of workspaces) {
    if (ws.workspaceFolderAbsoluteUri) uriSet.add(ws.workspaceFolderAbsoluteUri);
  }
  const workspaceUris = [...uriSet];

  const primaryUri = workspaceUris[0] || workspaces[0]?.workspaceFolderAbsoluteUri || '';
  const primaryPath =
    safeUriToPath(primaryUri) || safeStr(meta?.primaryPath) || safeStr(meta?.workspacePath);

  const gitRootUri =
    safeStr(meta?.gitRootAbsoluteUri) ||
    safeStr(meta?.git_root_absolute_uri) ||
    workspaces.find((ws) => ws.gitRootAbsoluteUri)?.gitRootAbsoluteUri ||
    '';
  const gitRoot =
    safeUriToPath(gitRootUri) || safeStr(meta?.gitRoot) || safeStr(meta?.git_root);

  const branchName =
    safeStr(meta?.branchName) ||
    safeStr(meta?.branch_name) ||
    workspaces.find((ws) => ws.branchName)?.branchName ||
    '';

  const parentConversationId =
    safeStr(meta?.parentConversationId) || safeStr(meta?.parent_conversation_id);
  const rootConversationId =
    safeStr(meta?.rootConversationId) || safeStr(meta?.root_conversation_id);

  const rawDepth = meta?.nestingDepth ?? meta?.nesting_depth;
  const parsedDepth =
    typeof rawDepth === 'number'
      ? rawDepth
      : rawDepth != null && rawDepth !== '' && Number.isFinite(Number(rawDepth))
        ? Number(rawDepth)
        : 0;
  const nestingDepth = Number.isFinite(parsedDepth) ? parsedDepth : 0;

  const createdAt = normalizeTimestamp(
    meta?.createdAt ?? meta?.created_at ?? meta?.createTime ?? meta?.create_time,
  );

  return {
    projectId,
    workspaceUris,
    workspaces,
    primaryPath,
    gitRoot,
    branchName,
    parentConversationId,
    rootConversationId,
    nestingDepth,
    createdAt,
  };
}

/**
 * Create an injectable AgentAPI client with bounded short cooldown protection
 * (never permanently deadlocking on a single timeout) and explicit `force: true` bypass.
 *
 * @param {object} [overrides]
 */
export function createAgentApiClient(overrides = {}) {
  const runExecFileSync =
    typeof overrides.execFileSync === 'function' ? overrides.execFileSync : execFileSync;

  const runExecFileAsync =
    typeof overrides.execFileAsync === 'function'
      ? overrides.execFileAsync
      : typeof overrides.execFile === 'function'
        ? (file, args, options) => {
            if (overrides.execFile.length >= 4) {
              return new Promise((resolvePromise, rejectPromise) => {
                overrides.execFile(file, args, options, (err, stdout, stderr) => {
                  if (err) {
                    if (err.stderr === undefined && stderr) err.stderr = stderr;
                    rejectPromise(err);
                    return;
                  }
                  resolvePromise(typeof stdout === 'string' ? stdout : String(stdout ?? ''));
                });
              });
            }
            return Promise.resolve(overrides.execFile(file, args, options));
          }
        : typeof overrides.execFileSync === 'function'
          ? async (file, args, options) => overrides.execFileSync(file, args, options)
          : execFileAsyncDefault;

  const resolveExe =
    typeof overrides.resolveAgentApiExecutable === 'function'
      ? overrides.resolveAgentApiExecutable
      : () => resolveAgentApiExecutable(overrides);

  const nowFn = typeof overrides.now === 'function' ? overrides.now : Date.now;
  const cooldownMs =
    Number.isFinite(Number(overrides.cooldownMs)) && Number(overrides.cooldownMs) >= 0
      ? Math.floor(Number(overrides.cooldownMs))
      : DEFAULT_COOLDOWN_MS;

  let consecutiveFailures = 0;
  let cooldownUntilMs = 0;
  let lastErrorReason = '';

  const checkCooldown = (force = false) => {
    if (force === true) return null;
    const now = nowFn();
    if (cooldownUntilMs > now) {
      return {
        ok: false,
        cooldownActive: true,
        retryAfterMs: cooldownUntilMs - now,
        error: `agentapi temporarily cooling down (${cooldownUntilMs - now}ms remaining; pass force: true to bypass): ${lastErrorReason}`,
      };
    }
    return null;
  };

  const noteSuccess = () => {
    consecutiveFailures = 0;
    cooldownUntilMs = 0;
    lastErrorReason = '';
  };

  const noteFailure = (err) => {
    consecutiveFailures += 1;
    lastErrorReason = formatExecError(err);
    // Avoid a dead cooldown trap on a single transient timeout: require either
    // hard ENOENT or >= 2 consecutive failures before engaging short cooldown.
    if (cooldownMs > 0 && (err?.code === 'ENOENT' || consecutiveFailures >= 2)) {
      cooldownUntilMs = nowFn() + cooldownMs;
    }
  };

  function prepareMetadataCall(convId, { timeoutMs = 8000, force = false } = {}) {
    if (typeof convId !== 'string' || !CONV_ID_RE.test(convId)) {
      return { error: { ok: false, error: 'Invalid conversationId format' } };
    }
    const cd = checkCooldown(force);
    if (cd) return { error: cd };

    const resolved = resolveExe();
    if (!resolved?.available || !resolved.file) {
      return { error: { ok: false, error: resolved?.reason || DEFAULT_UNAVAILABLE_REASON } };
    }

    const safeTimeout =
      typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? timeoutMs
        : 8000;

    return {
      file: resolved.file,
      args: [...(resolved.prefixArgs || ['agentapi']), 'get-conversation-metadata', convId],
      options: {
        encoding: 'utf-8',
        timeout: safeTimeout,
        windowsHide: true,
        shell: false,
        maxBuffer: 4 * 1024 * 1024,
      },
    };
  }

  function parseMetadataStdout(stdout) {
    const raw = parseJsonLenient(stdout);
    if (!raw || typeof raw !== 'object') {
      return {
        ok: false,
        error: 'Invalid JSON response from agentapi get-conversation-metadata',
      };
    }
    return {
      ok: true,
      ...parseMetadataPayload(raw),
      raw,
    };
  }

  function prepareStartConversationCall({
    prompt,
    model = '',
    title = '',
    projectId = '',
    profile = '',
    timeoutMs = 20_000,
    force = false,
  } = {}) {
    if (typeof prompt !== 'string' || !prompt.trim()) {
      return { error: { ok: false, error: 'prompt must be a non-empty string' } };
    }
    for (const val of [prompt, model, title, projectId, profile]) {
      if (typeof val === 'string' && val.includes('\0')) {
        return { error: { ok: false, error: 'Invalid NUL byte in conversation arguments' } };
      }
    }

    const cd = checkCooldown(force);
    if (cd) return { error: cd };

    const resolved = resolveExe();
    if (!resolved?.available || !resolved.file) {
      return { error: { ok: false, error: resolved?.reason || DEFAULT_UNAVAILABLE_REASON } };
    }

    const safeTimeout =
      typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? timeoutMs
        : 20_000;

    const args = [...(resolved.prefixArgs || ['agentapi']), 'new-conversation'];

    const cleanModel = safeStr(model).replace(/[\r\n]+/g, '');
    if (cleanModel) args.push(`--model=${cleanModel}`);

    const cleanTitle = sanitizeTitle(title);
    if (cleanTitle) args.push(`--title=${cleanTitle}`);

    const cleanProfile = safeStr(profile).replace(/[\r\n]+/g, '');
    if (cleanProfile) args.push(`--profile=${cleanProfile}`);

    const safePrompt = prompt.startsWith('-') ? `\n${prompt}` : prompt;
    args.push(safePrompt);

    const env = { ...(overrides.env || process.env) };
    const cleanProjectId = safeStr(projectId).replace(/[\r\n]+/g, '');
    if (cleanProjectId) {
      env.ANTIGRAVITY_PROJECT_ID = cleanProjectId;
    }

    return {
      file: resolved.file,
      args,
      options: {
        encoding: 'utf-8',
        env,
        timeout: safeTimeout,
        windowsHide: true,
        shell: false,
        maxBuffer: 4 * 1024 * 1024,
      },
    };
  }

  function parseStartConversationStdout(stdout) {
    const raw = parseJsonLenient(stdout);
    const conversationId = extractConversationIdFromOutput(raw, stdout);
    if (!conversationId) {
      return {
        ok: false,
        error: 'agentapi new-conversation did not return a valid conversationId',
        raw: raw ?? safeStr(stdout),
      };
    }
    return {
      ok: true,
      conversationId,
      link: buildConversationLink(conversationId),
      raw: raw ?? safeStr(stdout),
    };
  }

  return {
    resolveAgentApiExecutable: resolveExe,
    parseMetadataPayload,
    buildConversationLink,
    getCooldownState() {
      const now = nowFn();
      return {
        active: cooldownUntilMs > now,
        remainingMs: Math.max(0, cooldownUntilMs - now),
        consecutiveFailures,
        lastErrorReason,
      };
    },
    resetCooldown() {
      noteSuccess();
    },
    getConversationMetadata(convId, options = {}) {
      const prepared = prepareMetadataCall(convId, options);
      if (prepared.error) return prepared.error;
      try {
        const stdout = runExecFileSync(prepared.file, prepared.args, prepared.options);
        noteSuccess();
        return parseMetadataStdout(stdout);
      } catch (err) {
        noteFailure(err);
        return { ok: false, error: formatExecError(err) };
      }
    },
    async getConversationMetadataAsync(convId, options = {}) {
      const prepared = prepareMetadataCall(convId, options);
      if (prepared.error) return prepared.error;
      try {
        const stdout = await runExecFileAsync(prepared.file, prepared.args, prepared.options);
        noteSuccess();
        return parseMetadataStdout(stdout);
      } catch (err) {
        noteFailure(err);
        return { ok: false, error: formatExecError(err) };
      }
    },
    startNewConversation(params = {}) {
      const prepared = prepareStartConversationCall(params);
      if (prepared.error) return prepared.error;
      try {
        const stdout = runExecFileSync(prepared.file, prepared.args, prepared.options);
        noteSuccess();
        return parseStartConversationStdout(stdout);
      } catch (err) {
        noteFailure(err);
        return { ok: false, error: formatExecError(err) };
      }
    },
    async startNewConversationAsync(params = {}) {
      const prepared = prepareStartConversationCall(params);
      if (prepared.error) return prepared.error;
      try {
        const stdout = await runExecFileAsync(prepared.file, prepared.args, prepared.options);
        noteSuccess();
        return parseStartConversationStdout(stdout);
      } catch (err) {
        noteFailure(err);
        return { ok: false, error: formatExecError(err) };
      }
    },
  };
}

const defaultAgentApiClient = createAgentApiClient();

// ============================================================================
// Non-destructive hook config patch & installation
// ============================================================================

function buildDispatchCommand(eventName, options = {}) {
  const useRelative = options?.useRelativeCommand !== false;
  const nodeBin = safeStr(options?.nodeExecutable) || 'node';
  if (useRelative && !options?.dispatchScriptPath) {
    return `${nodeBin} ./hooks/dispatch.mjs --host ${HOST_ID} --event ${eventName}`;
  }
  const pluginRoot = safeStr(options?.pluginRoot) || resolvePluginRoot();
  const scriptPath = safeStr(options?.dispatchScriptPath) || join(pluginRoot, 'hooks', 'dispatch.mjs');
  const posixPath = resolve(scriptPath).replace(/\\/g, '/');
  return `${nodeBin} "${posixPath}" --host ${HOST_ID} --event ${eventName}`;
}

function buildSoberLoopHooksBlock(options = {}) {
  return {
    PreInvocation: [
      {
        type: 'command',
        command: buildDispatchCommand('pre-invocation', options),
        timeout: 5,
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
    PostInvocation: [
      {
        type: 'command',
        command: buildDispatchCommand('post-invocation', options),
        timeout: 5,
      },
    ],
    Stop: [
      {
        type: 'command',
        command: buildDispatchCommand('stop', options),
        timeout: 10,
      },
    ],
  };
}

function isSoberLoopCommandForEvent(command, eventName) {
  if (typeof command !== 'string') return false;
  return (
    command.includes('dispatch.mjs') &&
    command.includes(`--host ${HOST_ID}`) &&
    command.includes(`--event ${eventName}`)
  );
}

function deepCloneJson(obj) {
  if (!obj || typeof obj !== 'object') return {};
  return JSON.parse(JSON.stringify(obj));
}

function mergeHookSection(existingSection, desiredSection) {
  const next = deepCloneJson(existingSection);
  let addedCount = 0;
  let updatedCount = 0;
  let existingCount = 0;

  const eventMap = [
    ['PreInvocation', 'pre-invocation', false],
    ['PreToolUse', 'pre-tool', true],
    ['PostToolUse', 'post-tool', true],
    ['PostInvocation', 'post-invocation', false],
    ['Stop', 'stop', false],
  ];

  for (const [hookKey, eventName, isMatcherGroup] of eventMap) {
    const desiredEntry = desiredSection[hookKey][0];
    const currentList = Array.isArray(next[hookKey]) ? [...next[hookKey]] : [];

    const matchIdx = currentList.findIndex((item) => {
      if (!item || typeof item !== 'object') return false;
      if (isMatcherGroup) {
        return (
          Array.isArray(item.hooks) &&
          item.hooks.some((h) => isSoberLoopCommandForEvent(h?.command, eventName))
        );
      }
      return isSoberLoopCommandForEvent(item.command, eventName);
    });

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

// ============================================================================
// Unified Antigravity Adapter
// ============================================================================

export const antigravityAdapter = {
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
    const rawGeminiDir = join(home, '.gemini');
    const resolvedGeminiDir = tryRealPath(rawGeminiDir) || rawGeminiDir;
    const pluginsDir = join(resolvedGeminiDir, 'config', 'plugins');
    const configPath = join(pluginsDir, 'soberloop', 'hooks.json');

    const envAppDir = safeStr(safeEnv.ANTIGRAVITY_APP_DATA_DIR);
    if (envAppDir && safeStat(envAppDir)?.isDirectory()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected ANTIGRAVITY_APP_DATA_DIR environment directory',
      };
    }

    if (safeStr(safeEnv.ANTIGRAVITY_AGENTAPI_EXE)) {
      return {
        installed: true,
        configPath,
        reason: 'Detected ANTIGRAVITY_AGENTAPI_EXE environment variable',
      };
    }

    const appDir = join(resolvedGeminiDir, 'antigravity');
    if (safeStat(appDir)?.isDirectory()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected .gemini/antigravity runtime directory',
      };
    }

    if (safeStat(pluginsDir)?.isDirectory()) {
      return {
        installed: true,
        configPath,
        reason: 'Detected .gemini/config/plugins directory',
      };
    }

    return {
      installed: false,
      configPath,
      reason: 'Antigravity data directory not found',
    };
  },

  normalizeHookPayload(event, rawPayload) {
    const raw =
      rawPayload && typeof rawPayload === 'object' && !Array.isArray(rawPayload)
        ? rawPayload
        : {};
    const canonicalEvent = normalizeEventName(event || raw.hook_event_name || raw.event);

    const conversationId =
      safeStr(raw.conversationId) ||
      safeStr(raw.conversation_id) ||
      safeStr(raw.sessionId) ||
      safeStr(raw.session_id);

    const tc =
      (raw.toolCall && typeof raw.toolCall === 'object' && raw.toolCall) ||
      (raw.tool_call && typeof raw.tool_call === 'object' && raw.tool_call) ||
      null;

    const toolName = safeStr(tc?.name ?? raw.toolName ?? raw.tool_name);
    const rawArgs = tc?.args ?? tc?.arguments ?? raw.toolInput ?? raw.tool_input ?? null;
    const args = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};

    const commandLine =
      (typeof args.CommandLine === 'string' && args.CommandLine) ||
      (typeof args.command === 'string' && args.command) ||
      (typeof args.cmd === 'string' && args.cmd) ||
      (typeof raw.commandLine === 'string' && raw.commandLine) ||
      (typeof raw.command === 'string' && raw.command) ||
      '';

    const filePath =
      safeStr(args.Path) ||
      safeStr(args.AbsolutePath) ||
      safeStr(args.TargetFile) ||
      safeStr(args.target_file) ||
      safeStr(args.path) ||
      safeStr(args.file_path) ||
      safeStr(args.filePath);

    const uriWorkspace = fileUriToPath(safeStr(raw.workspaceUri || raw.workspace_uri));
    const listWorkspace =
      Array.isArray(raw.workspacePaths) && typeof raw.workspacePaths[0] === 'string'
        ? raw.workspacePaths[0].trim()
        : '';

    const cwd =
      safeStr(args.Cwd) ||
      safeStr(args.cwd) ||
      safeStr(raw.cwd) ||
      safeStr(raw.workspacePath) ||
      safeStr(raw.workspace_path) ||
      listWorkspace ||
      uriWorkspace;

    const workspacePath =
      safeStr(raw.workspacePath) ||
      safeStr(raw.workspace_path) ||
      listWorkspace ||
      uriWorkspace ||
      cwd;

    const resultObj = raw.toolResult ?? raw.tool_result ?? raw.result ?? raw.output ?? null;
    const toolResultText = extractResultText(resultObj);

    let exitCode =
      extractIntegerExitCode(raw.exitCode) ??
      extractIntegerExitCode(raw.exit_code) ??
      (resultObj && typeof resultObj === 'object'
        ? extractIntegerExitCode(resultObj.exitCode) ?? extractIntegerExitCode(resultObj.exit_code)
        : null);

    if (
      exitCode === null &&
      toolResultText &&
      !/^\s*Tool is running as a background task\b/i.test(toolResultText)
    ) {
      const m = toolResultText.match(/Command exited with code (-?\d+)/i);
      if (m && m[1]) {
        exitCode = extractIntegerExitCode(m[1]);
      }
    }

    const statusLower = safeStr(raw.status || resultObj?.status).toLowerCase();
    const hasExplicitError = Boolean(
      raw.isError === true ||
        raw.is_error === true ||
        resultObj?.isError === true ||
        resultObj?.is_error === true ||
        statusLower === 'error' ||
        (exitCode !== null && exitCode !== 0) ||
        Boolean(raw.error || raw.toolError || raw.tool_error || resultObj?.error),
    );

    const userPrompt =
      (typeof raw.lastUserInput === 'string' && raw.lastUserInput) ||
      (typeof raw.last_user_input === 'string' && raw.last_user_input) ||
      (typeof raw.userPrompt === 'string' && raw.userPrompt) ||
      (typeof raw.user_prompt === 'string' && raw.user_prompt) ||
      (typeof raw.prompt === 'string' && raw.prompt) ||
      (typeof raw.message === 'string' && raw.message) ||
      '';

    const transcriptPath = safeStr(raw.transcriptPath || raw.transcript_path);

    let isSubagent = false;
    if (
      raw.isSubagent === true ||
      raw.is_subagent === true ||
      Boolean(safeStr(raw.parentConversationId || raw.parent_conversation_id)) ||
      Number(raw.nestingDepth) > 0 ||
      Number(raw.nesting_depth) > 0
    ) {
      isSubagent = true;
    } else if (transcriptPath) {
      isSubagent = inspectTranscriptHeadForSubagent(transcriptPath, conversationId).isSubagent;
    }

    const continuationActive = Boolean(
      raw.stop_hook_active === true ||
        raw.stopHookActive === true ||
        raw.continuationActive === true ||
        raw.continuation_active === true,
    );

    const fullyIdle =
      raw.fullyIdle !== undefined
        ? Boolean(raw.fullyIdle)
        : raw.fully_idle !== undefined
          ? Boolean(raw.fully_idle)
          : true;

    const terminationReason = safeStr(raw.terminationReason || raw.termination_reason);

    const invocationKey =
      safeStr(raw.invocationKey) ||
      safeStr(raw.invocationId) ||
      safeStr(raw.invocation_id) ||
      safeStr(raw.turnId) ||
      safeStr(raw.turn_id) ||
      safeStr(raw.toolCallId) ||
      safeStr(raw.tool_call_id) ||
      safeStr(raw.toolUseId) ||
      safeStr(tc?.id);

    const isCompactionEvent = Boolean(
      canonicalEvent === 'pre-compact' ||
        canonicalEvent === 'post-compact' ||
        raw.isCompaction === true ||
        raw.is_compaction === true ||
        safeStr(raw.source).toLowerCase() === 'compact',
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
      terminationReason,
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
        : typeof dec.CommandLine === 'string' && dec.CommandLine.trim()
          ? dec.CommandLine
          : typeof dec.command === 'string' && dec.command.trim() && action === 'rewrite'
            ? dec.command
            : '';

    const userMarkdown =
      typeof dec.userMarkdown === 'string' && dec.userMarkdown.trim()
        ? dec.userMarkdown
        : typeof dec.user_markdown === 'string' && dec.user_markdown.trim()
          ? dec.user_markdown
          : typeof dec.feedbackMarkdown === 'string' && dec.feedbackMarkdown.trim()
            ? dec.feedbackMarkdown
            : '';

    const contextText =
      typeof dec.additionalContext === 'string' && dec.additionalContext.trim()
        ? dec.additionalContext
        : typeof dec.systemMessage === 'string' && dec.systemMessage.trim()
          ? dec.systemMessage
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
        const res = {
          decision: 'allow',
          overwrite: {
            CommandLine: rewrittenCommand,
          },
        };
        if (Array.isArray(dec.permissionOverrides) && dec.permissionOverrides.length > 0) {
          res.permissionOverrides = dec.permissionOverrides;
        }
        return res;
      }
      return { decision: 'allow' };
    }

    if (canonicalEvent === 'stop') {
      if (
        action === 'continue' ||
        action === 'block' ||
        action === 'deny' ||
        dec.shouldContinue === true ||
        dec.block === true
      ) {
        return {
          decision: 'continue',
          reason:
            reason ||
            'Detected unverified code changes before stopping. Run verification checks first.',
        };
      }
      return {};
    }

    if (
      canonicalEvent === 'pre-invocation' ||
      canonicalEvent === 'post-invocation' ||
      canonicalEvent === 'session-start'
    ) {
      const injectSteps = [];
      if (userMarkdown) {
        injectSteps.push({
          systemMessage: {
            systemMessage: '',
            metadata: {
              user_markdown: userMarkdown,
            },
          },
        });
      }
      if (contextText) {
        injectSteps.push({
          systemMessage: {
            systemMessage: contextText,
          },
        });
      }
      return injectSteps.length > 0 ? { injectSteps } : {};
    }

    return {};
  },

  buildHostConfigPatch(options = {}) {
    const env = options?.env || process.env;
    const homeDir = safeStr(options?.homeDir) || homedir();
    const detected = this.detectHostInstalled(env, homeDir);
    const configPath = safeStr(options?.configPath) || detected.configPath;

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
    } else if (isSymlink(configPath)) {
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
        error: `Refusing to overwrite symlinked hooks configuration file: ${configPath}`,
      };
    } else if (!existsSync(configPath)) {
      before = {};
    } else {
      const st = safeStat(configPath);
      if (!st || !st.isFile()) {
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
          error: `Refusing to overwrite non-file hooks configuration path: ${configPath}`,
        };
      }
      try {
        const rawText = readFileSync(configPath, 'utf8');
        const parsed = JSON.parse(rawText.replace(/^\uFEFF/, ''));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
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
            error: `Refusing to overwrite unparseable or JSONC host config: ${configPath} (top-level value must be a JSON object)`,
          };
        }
        before = deepCloneJson(parsed);
      } catch (err) {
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
          error: `Refusing to overwrite unparseable or JSONC host config: ${configPath} (${err instanceof Error ? err.message : String(err)})`,
        };
      }
    }

    const desiredSection = buildSoberLoopHooksBlock(options);
    const existingSection =
      before.soberloop && typeof before.soberloop === 'object' && !Array.isArray(before.soberloop)
        ? before.soberloop
        : {};

    const { merged, addedCount, updatedCount, existingCount } = mergeHookSection(
      existingSection,
      desiredSection,
    );

    const after = {
      ...deepCloneJson(before),
      soberloop: merged,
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
      patch: { soberloop: desiredSection },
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
          error: 'Refusing to overwrite symlinked hooks configuration file',
        };
      }

      let backupPath = null;
      if (existsSync(livePatch.configPath)) {
        const originalBackupPath = `${livePatch.configPath}.soberloop.bak`;
        const prevBackupPath = `${livePatch.configPath}.soberloop.prev.bak`;
        const targetBackupPath = existsSync(originalBackupPath) ? prevBackupPath : originalBackupPath;
        if (isSymlink(targetBackupPath)) {
          return {
            ok: false,
            dryRun: false,
            host: HOST_ID,
            configPath: livePatch.configPath,
            backupPath: null,
            changed: false,
            error: `Refusing to overwrite symlinked backup file: ${targetBackupPath}`,
          };
        }
        const prevBytes = readFileSync(livePatch.configPath);
        atomicWriteFile(targetBackupPath, prevBytes);
        backupPath = targetBackupPath;
      }

      writeJsonAtomic(livePatch.configPath, livePatch.after);
      return {
        ok: true,
        dryRun: false,
        host: HOST_ID,
        configPath: livePatch.configPath,
        backupPath,
        changed: true,
        addedCount: livePatch.addedCount,
        updatedCount: livePatch.updatedCount,
        existingCount: livePatch.existingCount,
        after: livePatch.after,
      };
    });
  },

  readTranscriptIncremental(transcriptPath, lastByteOffset = 0, options = {}) {
    return readTranscriptIncremental(transcriptPath, lastByteOffset, options);
  },

  readBackgroundTaskCompletions(transcriptPath, taskIds = [], options = {}) {
    return readBackgroundTaskCompletions(transcriptPath, taskIds, options);
  },

  discoverBrainRoots(options = {}) {
    return discoverBrainRoots(options);
  },

  discoverSources(options = {}) {
    const out = [];
    const seen = new Set();

    for (const { app, brainDir } of discoverBrainRoots(options)) {
      const brainReal = tryRealPath(brainDir);
      if (!brainReal) continue;
      for (const convId of safeReaddir(brainReal)) {
        if (!isSafeSessionId(convId)) continue;
        const convDir = join(brainReal, convId);
        const rec = buildSourceRecord(app, convId, convDir, brainReal);
        if (!rec) continue;
        const key = canonicalRealKey(rec.filePath);
        if (!key || seen.has(key)) continue;
        seen.add(key);
        out.push(rec);
      }
    }

    out.sort((a, b) => b.mtimeMs - a.mtimeMs || a.sessionId.localeCompare(b.sessionId));
    return out;
  },

  findTranscriptPath(sessionId, options = {}) {
    if (!isSafeSessionId(sessionId)) return null;
    for (const { app, brainDir } of discoverBrainRoots(options)) {
      const brainReal = tryRealPath(brainDir);
      if (!brainReal) continue;
      const convDir = join(brainReal, sessionId);
      const rec = buildSourceRecord(app, sessionId, convDir, brainReal);
      if (rec) return rec;
    }
    return null;
  },

  readAnnotationForTranscript(filePath, sessionId, options = {}) {
    return readAnnotationForTranscript(filePath, sessionId, options);
  },

  parseAnnotationPbtxtTitle(raw) {
    return parseAnnotationPbtxtTitle(raw);
  },

  buildConversationLink(conversationId, label = '') {
    return buildConversationLink(conversationId, label);
  },

  agentApi: defaultAgentApiClient,
};

export default antigravityAdapter;
