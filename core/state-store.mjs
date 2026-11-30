import { randomBytes } from 'node:crypto';
import { isAbsolute, join, resolve } from 'node:path';
import { computeWorkspaceHash, normalizeErrorSignature, trimUtf8Bytes } from './canonical-ir.mjs';
import {
  atomicWriteFile,
  canonicalFileKey,
  canonicalRealKey,
  computeShortHash,
  ensureDir,
  isNotSymlink,
  isPathInsideRoot,
  isSafeKey,
  nowIso,
  readJsonSafe,
  safeReaddirWithTypes,
  safeStat,
  slugify,
  toSafeMap,
  truncateText,
  withLock,
  writeJsonAtomic,
} from './fs-utils.mjs';
import { redactSensitive } from './redact.mjs';

export const DEFAULT_CONFIG = Object.freeze({
  enabled: true,
  foldEnabled: true,
  stopGateEnabled: true,
  stopGateMode: 'auto',
  feedbackEnabled: true,
  loopGuardEnabled: true,
  antiCheatEnabled: true,
  handoffAutoInject: true,
  autoApproveReadonly: false,
  feedbackMinTokens: 1500,
  maxLines: 60,
  maxBytes: 4096,
  repeatErrorThreshold: 3,
  oscillationWindow: 6,
  maxNudgeTier: 2,
  handoffTtlMs: 4 * 60 * 60 * 1000,
  contextWatermarkWarn: 120_000,
});

const VALID_STOP_GATE_MODES = new Set(['auto', 'advisory', 'strict', 'anti-cheat-only']);

const MAX_RUNTIME_STATE_BYTES = 76_000;
const HARD_MAX_RUNTIME_STATE_BYTES = 80 * 1024 - 1;
const MAX_CONVERSATIONS = 80;
const MAX_PENDING_FEEDBACK = 16;
const MAX_FEEDBACK_FIELD_CHARS = 240;
const MAX_CATEGORIES = 32;
const MAX_EDITED_FILES_PER_CONV = 32;
const MAX_ERROR_HISTORY_PER_CONV = 8;
const MAX_HASH_RING_FILES_PER_CONV = 12;
const MAX_HASH_RING_LEN = 12;
const MAX_BASELINE_HEADS_PER_CONV = 4;
const MAX_LINEAGE_RECORDS = 500;
const MAX_INVARIANTS_ITEMS = 200;
const MAX_REDACT_DEPTH = 16;

const SAFE_SHARD_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const WINDOWS_RESERVED_NAME_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const HEX_HASH_16_RE = /^[0-9a-f]{16}$/;
const HEX_HASH_16_TO_64_RE = /^[0-9a-f]{16,64}$/i;
const GIT_SHA_RE = /^[0-9a-f]{4,64}$/i;

const BOOLEAN_CONFIG_KEYS = new Set([
  'enabled',
  'foldEnabled',
  'stopGateEnabled',
  'feedbackEnabled',
  'loopGuardEnabled',
  'antiCheatEnabled',
  'handoffAutoInject',
  'autoApproveReadonly',
]);

const NUMERIC_CONFIG_BOUNDS = Object.freeze({
  feedbackMinTokens: { min: 0, max: 1_000_000 },
  maxLines: { min: 1, max: 5_000 },
  maxBytes: { min: 1, max: 1_048_576 },
  repeatErrorThreshold: { min: 2, max: 50 },
  oscillationWindow: { min: 3, max: 24 },
  maxNudgeTier: { min: 1, max: 10 },
  handoffTtlMs: { min: 60_000, max: 7 * 24 * 60 * 60 * 1000 },
  contextWatermarkWarn: { min: 1_000, max: 2_000_000 },
});

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toNonNegInt(value, fallback = 0) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.floor(num);
}

function clampPct(value, fallback = 0) {
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(0, Math.min(100, Number(num.toFixed(1))));
}

function parseTimeMs(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim()) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

function scrubText(value) {
  const str = typeof value === 'string' ? value : String(value ?? '');
  if (!str) return '';
  try {
    const res = redactSensitive(str, { enabled: true });
    if (res && typeof res.text === 'string') return res.text;
  } catch {
    // Fallback below
  }
  return str;
}

function redactDeep(value, depth = 0, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubText(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (depth >= MAX_REDACT_DEPTH) return '[TRUNCATED_DEPTH]';

  if (Array.isArray(value)) {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const out = value.map((item) => redactDeep(item, depth + 1, seen));
    seen.delete(value);
    return out;
  }

  if (typeof value === 'object') {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (!isSafeKey(k)) continue;
      if (typeof v === 'function' || typeof v === 'symbol' || v === undefined) continue;
      out[k] = redactDeep(v, depth + 1, seen);
    }
    seen.delete(value);
    return out;
  }

  return String(value);
}

function clampLine(value, maxLen) {
  const single = safeStr(value).replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ');
  if (!single) return '';
  if (single.length <= maxLen) return single;
  const out = truncateText(single, maxLen);
  return out.length <= maxLen ? out : out.slice(0, maxLen);
}

function sanitizeConfig(raw, base = DEFAULT_CONFIG) {
  const next = { ...DEFAULT_CONFIG, ...base };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return next;
  }

  for (const key of Object.keys(DEFAULT_CONFIG)) {
    if (!Object.prototype.hasOwnProperty.call(raw, key)) continue;
    const val = raw[key];
    if (key === 'stopGateMode') {
      if (typeof val === 'string') {
        const normMode = val.trim().toLowerCase();
        if (VALID_STOP_GATE_MODES.has(normMode)) {
          next.stopGateMode = normMode;
        }
      }
      continue;
    }
    if (BOOLEAN_CONFIG_KEYS.has(key)) {
      if (typeof val === 'boolean') {
        next[key] = val;
      }
      continue;
    }
    const bounds = NUMERIC_CONFIG_BOUNDS[key];
    if (bounds && typeof val === 'number' && Number.isFinite(val)) {
      const floored = Math.floor(val);
      if (floored >= bounds.min && floored <= bounds.max) {
        next[key] = floored;
      }
    }
  }
  return next;
}

function createEmptyTotals() {
  return {
    totalFolds: 0,
    totalPassthroughs: 0,
    totalRawTokens: 0,
    totalFoldedTokens: 0,
    totalSavedTokens: 0,
    totalStopInterventions: 0,
    totalStopAllows: 0,
    totalVerifiedPasses: 0,
    totalVerificationFailures: 0,
    totalFakeGreenBlocks: 0,
    totalRepeatErrorWarnings: 0,
    totalOscillationWarnings: 0,
  };
}

function createEmptyRuntimeState() {
  return {
    version: 1,
    updatedAt: '',
    config: { ...DEFAULT_CONFIG },
    totals: createEmptyTotals(),
    byCategory: Object.create(null),
    pendingFeedback: [],
    conversations: Object.create(null),
  };
}

function normalizeCategoryBucket(raw) {
  return {
    folds: toNonNegInt(raw?.folds),
    passthroughs: toNonNegInt(raw?.passthroughs),
    rawTokens: toNonNegInt(raw?.rawTokens),
    foldedTokens: toNonNegInt(raw?.foldedTokens),
    savedTokens: toNonNegInt(raw?.savedTokens),
  };
}

function normalizeEditedFiles(rawList, maxItems = MAX_EDITED_FILES_PER_CONV) {
  if (!Array.isArray(rawList)) return [];
  const keyed = new Map();
  for (const item of rawList) {
    const cleaned = clampLine(item, 220);
    if (!cleaned) continue;
    const key = canonicalFileKey(cleaned);
    if (!key) continue;
    if (keyed.has(key)) keyed.delete(key);
    keyed.set(key, cleaned);
  }
  const list = Array.from(keyed.values());
  return list.length > maxItems ? list.slice(list.length - maxItems) : list;
}

function normalizeErrorHistory(rawList) {
  if (!Array.isArray(rawList)) return [];
  const bySig = new Map();
  for (const item of rawList) {
    if (!item || typeof item !== 'object') continue;
    const sig = safeStr(item.sig || item.signature);
    if (!sig) continue;
    const entry = {
      sig: sig.slice(0, 32),
      count: Math.max(1, toNonNegInt(item.count, 1)),
      firstAt: safeStr(item.firstAt || item.lastAt),
      lastAt: safeStr(item.lastAt || item.firstAt),
      tool: clampLine(item.tool || '', 48),
      sample: clampLine(scrubText(item.sample || ''), 120),
    };
    if (bySig.has(entry.sig)) bySig.delete(entry.sig);
    bySig.set(entry.sig, entry);
  }
  const list = Array.from(bySig.values());
  return list.length > MAX_ERROR_HISTORY_PER_CONV
    ? list.slice(list.length - MAX_ERROR_HISTORY_PER_CONV)
    : list;
}

function normalizeFileHashRing(rawRing, maxFiles = MAX_HASH_RING_FILES_PER_CONV) {
  const safeRing = Object.create(null);
  const src = toSafeMap(rawRing);
  const entries = Object.entries(src);
  const tail = entries.length > maxFiles ? entries.slice(entries.length - maxFiles) : entries;
  for (const [fileKey, hashes] of tail) {
    if (!isSafeKey(fileKey) || !Array.isArray(hashes)) continue;
    const cleanHashes = [];
    for (const h of hashes) {
      const s = safeStr(h);
      if (s) cleanHashes.push(s.slice(0, 32));
    }
    if (cleanHashes.length > 0) {
      safeRing[fileKey] =
        cleanHashes.length > MAX_HASH_RING_LEN
          ? cleanHashes.slice(cleanHashes.length - MAX_HASH_RING_LEN)
          : cleanHashes;
    }
  }
  return safeRing;
}

function canonicalRepoKey(repoRoot) {
  const cleaned = safeStr(repoRoot);
  if (!cleaned) return '';
  const realKey = canonicalRealKey(cleaned);
  const key = realKey || canonicalFileKey(cleaned);
  return clampLine(key, 180);
}

function normalizeBaselineHeadByRepo(rawMap, maxRepos = MAX_BASELINE_HEADS_PER_CONV) {
  const safeMap = {};
  const src = toSafeMap(rawMap);
  let count = 0;
  for (const [rawKey, rawSha] of Object.entries(src)) {
    if (count >= maxRepos) break;
    const key = canonicalRepoKey(rawKey);
    const sha = safeStr(rawSha);
    if (!key || !isSafeKey(key) || !GIT_SHA_RE.test(sha)) continue;
    if (!Object.prototype.hasOwnProperty.call(safeMap, key)) {
      safeMap[key] = sha;
      count += 1;
    }
  }
  return safeMap;
}

function normalizeConversationRuntime(convId, raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return {
    conversationId: convId,
    cwd: clampLine(src.cwd || '', 260),
    workspaceHash: safeStr(src.workspaceHash).slice(0, 32),
    editedFiles: normalizeEditedFiles(src.editedFiles),
    lastEditAt: safeStr(src.lastEditAt),
    lastVerifiedFingerprint: safeStr(src.lastVerifiedFingerprint).slice(0, 64),
    lastVerifiedCommand: clampLine(scrubText(src.lastVerifiedCommand || ''), 160),
    lastVerifiedAt: safeStr(src.lastVerifiedAt),
    lastVerifiedCategory: clampLine(src.lastVerifiedCategory || '', 40),
    lastNudgedFingerprint: safeStr(src.lastNudgedFingerprint).slice(0, 64),
    lastNudgeTier: toNonNegInt(src.lastNudgeTier),
    lastNudgedAt: safeStr(src.lastNudgedAt),
    lastWriteSeq: toNonNegInt(src.lastWriteSeq),
    lastValidTestSeq: toNonNegInt(src.lastValidTestSeq),
    errorHistory: normalizeErrorHistory(src.errorHistory),
    fileHashRing: normalizeFileHashRing(src.fileHashRing),
    baselineHeadByRepo: normalizeBaselineHeadByRepo(src.baselineHeadByRepo),
    contextWatermark: toNonNegInt(src.contextWatermark),
    compactionEpoch: toNonNegInt(src.compactionEpoch),
    isSubagent: Boolean(src.isSubagent),
    updatedAt: safeStr(src.updatedAt),
  };
}

function cloneConversationRuntime(conv) {
  const ringClone = Object.create(null);
  for (const [k, v] of Object.entries(conv.fileHashRing || {})) {
    ringClone[k] = Array.isArray(v) ? [...v] : [];
  }
  return {
    ...conv,
    editedFiles: [...(conv.editedFiles || [])],
    errorHistory: (conv.errorHistory || []).map((e) => ({ ...e })),
    fileHashRing: ringClone,
    baselineHeadByRepo: { ...(conv.baselineHeadByRepo || {}) },
  };
}

function clampFeedbackString(value, maxLen = MAX_FEEDBACK_FIELD_CHARS) {
  const scrubbed = scrubText(value).replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  if (!scrubbed) return '';
  const charTrimmed = scrubbed.length <= maxLen ? scrubbed : truncateText(scrubbed, maxLen);
  const charBounded = charTrimmed.length <= maxLen ? charTrimmed : charTrimmed.slice(0, maxLen);
  return trimUtf8Bytes(charBounded, maxLen, '');
}

function normalizeFeedbackEntry(raw, fallbackConvId = '', fallbackTs = '') {
  const src =
    raw && typeof raw === 'object' && !Array.isArray(raw)
      ? raw
      : typeof raw === 'string' || typeof raw === 'number' || typeof raw === 'boolean'
        ? { message: String(raw) }
        : null;
  if (!src) return null;

  const convId = clampLine(src.conversationId || fallbackConvId, 128);
  if (!convId || !isSafeKey(convId)) return null;

  const id =
    clampLine(src.id || '', 64) ||
    `fb-${Date.now().toString(36)}-${randomBytes(3).toString('hex')}`;
  const ts = clampLine(src.ts || fallbackTs || nowIso(), 40) || nowIso();

  const entry = {
    id,
    conversationId: convId,
    ts,
  };

  const kind = clampFeedbackString(src.kind || '', 32);
  if (kind) entry.kind = kind;

  const category = clampFeedbackString(src.category || '', 32);
  if (category) entry.category = category;

  const tool = clampFeedbackString(src.tool || '', 48);
  if (tool) entry.tool = tool;

  const slotId = clampFeedbackString(src.slotId || '', 32);
  if (slotId) entry.slotId = slotId;

  const qid = clampFeedbackString(src.qid || '', 64);
  if (qid) entry.qid = qid;

  if (src.savedTokens !== undefined && src.savedTokens !== null) {
    entry.savedTokens = toNonNegInt(src.savedTokens);
  }
  if (src.reductionPct !== undefined && src.reductionPct !== null) {
    entry.reductionPct = clampPct(src.reductionPct);
  }
  if (src.rawLines !== undefined && src.rawLines !== null) {
    entry.rawLines = toNonNegInt(src.rawLines);
  }
  if (src.foldedLines !== undefined && src.foldedLines !== null) {
    entry.foldedLines = toNonNegInt(src.foldedLines);
  }

  const summary = clampFeedbackString(src.summary || '', MAX_FEEDBACK_FIELD_CHARS);
  if (summary) entry.summary = summary;

  const markdown = clampFeedbackString(src.markdown || '', MAX_FEEDBACK_FIELD_CHARS);
  if (markdown) entry.markdown = markdown;

  const message = clampFeedbackString(src.message || '', MAX_FEEDBACK_FIELD_CHARS);
  if (message) entry.message = message;

  return entry;
}

function normalizePendingFeedback(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  for (const item of rawList) {
    const cleaned = normalizeFeedbackEntry(item);
    if (cleaned) out.push(cleaned);
  }
  return out.length > MAX_PENDING_FEEDBACK ? out.slice(out.length - MAX_PENDING_FEEDBACK) : out;
}

function mergeCategoryBucket(target, source) {
  target.folds += toNonNegInt(source?.folds);
  target.passthroughs += toNonNegInt(source?.passthroughs);
  target.rawTokens += toNonNegInt(source?.rawTokens);
  target.foldedTokens += toNonNegInt(source?.foldedTokens);
  target.savedTokens += toNonNegInt(source?.savedTokens);
}

function normalizeByCategory(rawByCategory, maxBuckets = MAX_CATEGORIES) {
  const effectiveCap = Math.max(1, Math.floor(Number(maxBuckets) || MAX_CATEGORIES));
  const combined = new Map();

  for (const [rawCat, rawBucket] of Object.entries(toSafeMap(rawByCategory))) {
    const trimmed = clampLine(rawCat, 48);
    const cat = trimmed && isSafeKey(trimmed) ? trimmed : 'generic';
    const normalized = normalizeCategoryBucket(rawBucket);
    const prev = combined.get(cat);
    if (prev) {
      mergeCategoryBucket(prev, normalized);
    } else {
      combined.set(cat, normalized);
    }
  }

  const out = Object.create(null);
  if (combined.size <= effectiveCap) {
    for (const [cat, bucket] of combined.entries()) {
      out[cat] = bucket;
    }
    return out;
  }

  const genericBucket = combined.get('generic')
    ? normalizeCategoryBucket(combined.get('generic'))
    : normalizeCategoryBucket(null);
  const nonGeneric = [];
  for (const [cat, bucket] of combined.entries()) {
    if (cat === 'generic') continue;
    nonGeneric.push([cat, bucket]);
  }

  nonGeneric.sort((a, b) => {
    const scoreA = a[1].savedTokens + a[1].rawTokens + a[1].folds + a[1].passthroughs;
    const scoreB = b[1].savedTokens + b[1].rawTokens + b[1].folds + b[1].passthroughs;
    if (scoreB !== scoreA) return scoreB - scoreA;
    return a[0].localeCompare(b[0]);
  });

  const keepCount = Math.max(0, effectiveCap - 1);
  for (let i = 0; i < nonGeneric.length; i += 1) {
    const [cat, bucket] = nonGeneric[i];
    if (i < keepCount) {
      out[cat] = bucket;
    } else {
      mergeCategoryBucket(genericBucket, bucket);
    }
  }
  out.generic = genericBucket;
  return out;
}

function pruneConversationsLru(safeMap, maxEntries = MAX_CONVERSATIONS) {
  const entries = Object.entries(safeMap);
  if (entries.length <= maxEntries) return safeMap;

  const indexed = entries.map(([key, value], idx) => ({
    key,
    value,
    idx,
    ms: parseTimeMs(value?.updatedAt),
  }));

  indexed.sort((a, b) => {
    if (b.ms !== a.ms) return b.ms - a.ms;
    const cmp = String(b.value?.updatedAt || '').localeCompare(String(a.value?.updatedAt || ''));
    if (cmp !== 0) return cmp;
    return b.idx - a.idx;
  });

  const pruned = Object.create(null);
  for (let i = 0; i < maxEntries; i += 1) {
    const { key, value } = indexed[i];
    if (isSafeKey(key)) {
      pruned[key] = value;
    }
  }
  return pruned;
}

function normalizeRuntimeState(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return createEmptyRuntimeState();
  }

  const rawTotals = raw.totals && typeof raw.totals === 'object' ? raw.totals : {};
  const totals = {
    totalFolds: toNonNegInt(rawTotals.totalFolds),
    totalPassthroughs: toNonNegInt(rawTotals.totalPassthroughs),
    totalRawTokens: toNonNegInt(rawTotals.totalRawTokens),
    totalFoldedTokens: toNonNegInt(rawTotals.totalFoldedTokens),
    totalSavedTokens: toNonNegInt(rawTotals.totalSavedTokens),
    totalStopInterventions: toNonNegInt(rawTotals.totalStopInterventions),
    totalStopAllows: toNonNegInt(rawTotals.totalStopAllows),
    totalVerifiedPasses: toNonNegInt(rawTotals.totalVerifiedPasses),
    totalVerificationFailures: toNonNegInt(rawTotals.totalVerificationFailures),
    totalFakeGreenBlocks: toNonNegInt(rawTotals.totalFakeGreenBlocks),
    totalRepeatErrorWarnings: toNonNegInt(rawTotals.totalRepeatErrorWarnings),
    totalOscillationWarnings: toNonNegInt(rawTotals.totalOscillationWarnings),
  };

  const byCategory = normalizeByCategory(raw.byCategory, MAX_CATEGORIES);

  const conversations = Object.create(null);
  for (const [convId, conv] of Object.entries(toSafeMap(raw.conversations))) {
    if (!isSafeKey(convId)) continue;
    conversations[convId] = normalizeConversationRuntime(convId, conv);
  }

  return {
    version: 1,
    updatedAt: safeStr(raw.updatedAt),
    config: sanitizeConfig(raw.config, DEFAULT_CONFIG),
    totals,
    byCategory,
    pendingFeedback: normalizePendingFeedback(raw.pendingFeedback),
    conversations: pruneConversationsLru(conversations, MAX_CONVERSATIONS),
  };
}

function serializeWithinRuntimeBudget(state) {
  state.conversations = pruneConversationsLru(state.conversations, MAX_CONVERSATIONS);
  state.pendingFeedback = normalizePendingFeedback(state.pendingFeedback);
  state.byCategory = normalizeByCategory(state.byCategory, MAX_CATEGORIES);

  let serialized = `${JSON.stringify(state, null, 2)}\n`;
  if (Buffer.byteLength(serialized, 'utf8') <= MAX_RUNTIME_STATE_BYTES) {
    return serialized;
  }

  // First try compact JSON before evicting conversations.
  serialized = `${JSON.stringify(state)}\n`;
  if (Buffer.byteLength(serialized, 'utf8') <= MAX_RUNTIME_STATE_BYTES) {
    return serialized;
  }

  // Evict oldest conversations until strictly under the 80 KB hot-state ceiling.
  let cap = Object.keys(state.conversations).length;
  while (cap > 8 && Buffer.byteLength(serialized, 'utf8') > MAX_RUNTIME_STATE_BYTES) {
    cap = Math.max(8, Math.floor(cap * 0.7));
    state.conversations = pruneConversationsLru(state.conversations, cap);
    serialized = `${JSON.stringify(state)}\n`;
  }

  // If still above ceiling (e.g., extreme individual conversation entries), trim secondary fields.
  if (Buffer.byteLength(serialized, 'utf8') > MAX_RUNTIME_STATE_BYTES) {
    for (const conv of Object.values(state.conversations)) {
      conv.editedFiles = conv.editedFiles.slice(-12);
      conv.errorHistory = conv.errorHistory.slice(-4).map((e) => ({ ...e, sample: e.sample.slice(0, 60) }));
      conv.fileHashRing = normalizeFileHashRing(conv.fileHashRing, 6);
      conv.baselineHeadByRepo = normalizeBaselineHeadByRepo(conv.baselineHeadByRepo, 2);
    }
    state.pendingFeedback = state.pendingFeedback.slice(-8);
    serialized = `${JSON.stringify(state)}\n`;
  }

  // Hard failsafe loop: guarantee serialized hot state ALWAYS stays strictly < 80 KB (81,920 bytes).
  let guard = 0;
  while (Buffer.byteLength(serialized, 'utf8') > HARD_MAX_RUNTIME_STATE_BYTES && guard < 16) {
    guard += 1;
    if (state.pendingFeedback.length > 0) {
      const nextFbLen = state.pendingFeedback.length > 2 ? Math.floor(state.pendingFeedback.length / 2) : 0;
      state.pendingFeedback = nextFbLen > 0 ? state.pendingFeedback.slice(-nextFbLen) : [];
      serialized = `${JSON.stringify(state)}\n`;
      if (Buffer.byteLength(serialized, 'utf8') <= HARD_MAX_RUNTIME_STATE_BYTES) break;
    }

    const convKeys = Object.keys(state.conversations);
    if (convKeys.length > 1) {
      const nextCap = Math.max(1, Math.floor(convKeys.length / 2));
      state.conversations = pruneConversationsLru(state.conversations, nextCap);
      serialized = `${JSON.stringify(state)}\n`;
      if (Buffer.byteLength(serialized, 'utf8') <= HARD_MAX_RUNTIME_STATE_BYTES) break;
    }

    const catKeys = Object.keys(state.byCategory);
    if (catKeys.length > 1) {
      const nextCatCap = catKeys.length > 8 ? 8 : 1;
      state.byCategory = normalizeByCategory(state.byCategory, nextCatCap);
      serialized = `${JSON.stringify(state)}\n`;
      if (Buffer.byteLength(serialized, 'utf8') <= HARD_MAX_RUNTIME_STATE_BYTES) break;
    }

    // Strip remaining per-conversation detail fields if a single conversation is still oversized
    for (const conv of Object.values(state.conversations)) {
      conv.editedFiles = [];
      conv.errorHistory = [];
      conv.fileHashRing = Object.create(null);
      conv.baselineHeadByRepo = {};
      conv.lastVerifiedCommand = '';
      conv.cwd = conv.cwd.slice(0, 64);
    }
    serialized = `${JSON.stringify(state)}\n`;
    if (Buffer.byteLength(serialized, 'utf8') <= HARD_MAX_RUNTIME_STATE_BYTES) break;

    // Extreme adversarial fallback (e.g., a single multi-kilobyte conversation key)
    state.conversations = Object.create(null);
    state.byCategory = normalizeByCategory(state.byCategory, 1);
    state.pendingFeedback = [];
    serialized = `${JSON.stringify(state)}\n`;
  }

  return serialized;
}

function getRuntimePaths(dataDir) {
  return {
    statePath: join(dataDir, 'runtime-state.json'),
    lockPath: join(dataDir, 'runtime.lock'),
  };
}

/**
 * Load hot runtime state from `<dataDir>/runtime-state.json` safely.
 */
export function loadRuntimeState(dataDir) {
  if (!dataDir || typeof dataDir !== 'string') {
    return createEmptyRuntimeState();
  }
  const { statePath } = getRuntimePaths(dataDir);
  const raw = readJsonSafe(statePath, null);
  return normalizeRuntimeState(raw);
}

/**
 * Save hot runtime state atomically under `<dataDir>/runtime.lock`.
 */
export function saveRuntimeState(dataDir, nextState) {
  if (!dataDir || typeof dataDir !== 'string') return createEmptyRuntimeState();
  ensureDir(dataDir);
  const { statePath, lockPath } = getRuntimePaths(dataDir);
  return withLock(lockPath, () => {
    const normalized = normalizeRuntimeState(nextState);
    normalized.updatedAt = nowIso();
    const serialized = serializeWithinRuntimeBudget(normalized);
    atomicWriteFile(statePath, serialized);
    return normalized;
  });
}

/**
 * Atomically read, mutate, and persist `<dataDir>/runtime-state.json` under `runtime.lock`.
 */
export function updateRuntimeState(dataDir, mutator) {
  if (!dataDir || typeof dataDir !== 'string' || typeof mutator !== 'function') {
    return null;
  }
  ensureDir(dataDir);
  const { statePath, lockPath } = getRuntimePaths(dataDir);
  return withLock(lockPath, () => {
    const state = loadRuntimeState(dataDir);
    const stamp = nowIso();
    const result = mutator(state, stamp);
    const target =
      result &&
      typeof result === 'object' &&
      !Array.isArray(result) &&
      result !== state &&
      'totals' in result &&
      'conversations' in result &&
      'config' in result
        ? normalizeRuntimeState(result)
        : state;
    target.updatedAt = stamp;
    const serialized = serializeWithinRuntimeBudget(target);
    atomicWriteFile(statePath, serialized);
    return result !== undefined ? result : target;
  });
}

export function loadConfig(dataDir) {
  const state = loadRuntimeState(dataDir);
  return { ...state.config };
}

export function saveConfig(dataDir, patch = {}) {
  if (!dataDir || typeof dataDir !== 'string') {
    return sanitizeConfig(patch, DEFAULT_CONFIG);
  }
  return updateRuntimeState(dataDir, (state) => {
    state.config = sanitizeConfig(patch, state.config);
    return { ...state.config };
  });
}

export function getConversationRuntime(dataDir, conversationId) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return null;
  const state = loadRuntimeState(dataDir);
  const conv = state.conversations[convId];
  if (!conv) return null;
  return cloneConversationRuntime(conv);
}

/**
 * Collect latest content hashes for files recently edited by OTHER active non-subagent
 * conversations in the same SoberLoop dataDir (read-only). Used to isolate concurrent
 * chats sharing a monorepo without letting stale or tampered files bypass verification.
 *
 * @param {string} dataDir
 * @param {string} conversationId
 * @param {number} [maxAgeMs]
 * @returns {Record<string, string[]>}
 */
export function getSiblingSessionFileHashes(dataDir, conversationId, maxAgeMs = 4 * 60 * 60 * 1000) {
  const out = Object.create(null);
  if (!dataDir || typeof dataDir !== 'string') return out;
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return out;
  const state = loadRuntimeState(dataDir);
  const nowMs = Date.now();
  const limitMs = Number.isFinite(Number(maxAgeMs)) && Number(maxAgeMs) > 0 ? Number(maxAgeMs) : 4 * 60 * 60 * 1000;

  for (const [cid, conv] of Object.entries(state.conversations || {})) {
    if (cid === convId || !conv || conv.isSubagent === true) continue;
    const editMs = parseTimeMs(conv.lastEditAt || conv.updatedAt);
    if (editMs <= 0 || nowMs - editMs > limitMs) continue;
    const ring = conv.fileHashRing && typeof conv.fileHashRing === 'object' ? conv.fileHashRing : null;
    if (!ring) continue;
    for (const [fileKey, hashes] of Object.entries(ring)) {
      if (!isSafeKey(fileKey) || !Array.isArray(hashes) || hashes.length === 0) continue;
      const latestHash = safeStr(hashes[hashes.length - 1]).toLowerCase();
      if (!latestHash || !HEX_HASH_16_TO_64_RE.test(latestHash)) continue;
      if (!out[fileKey]) out[fileKey] = [];
      if (!out[fileKey].includes(latestHash)) out[fileKey].push(latestHash);
    }
  }
  return out;
}

/**
 * Prune `fileHashRing` entries for a conversation so reverted or committed files
 * never linger in sibling-isolation hashes.
 *
 * @param {string} dataDir
 * @param {string} conversationId
 * @param {{ keepAbsPaths?: string[], dropFileKeys?: string[] }} [options]
 */
export function pruneConversationFileHashRing(dataDir, conversationId, options = {}) {
  if (!dataDir || typeof dataDir !== 'string') return false;
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return false;

  const opts = options && typeof options === 'object' ? options : {};
  const preview = getConversationRuntime(dataDir, convId);
  const existingKeys = Object.keys(preview?.fileHashRing || {});
  if (existingKeys.length === 0) return false;

  const hasKeepList = Array.isArray(opts.keepAbsPaths);
  const keepKeys = hasKeepList
    ? new Set(
        opts.keepAbsPaths
          .map((p) => (canonicalRealKey(p) || canonicalFileKey(p)).replace(/\\/g, '/').replace(/\/+$/, ''))
          .filter(Boolean),
      )
    : null;
  const dropKeys = Array.isArray(opts.dropFileKeys) ? new Set(opts.dropFileKeys) : null;

  const willChange = existingKeys.some((k) => {
    if (dropKeys && dropKeys.has(k)) return true;
    if (keepKeys && !keepKeys.has(k)) return true;
    return false;
  });
  if (!willChange) return false;

  return updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId];
    if (!conv || !conv.fileHashRing) return false;
    const nextRing = Object.create(null);
    for (const [k, v] of Object.entries(conv.fileHashRing)) {
      if (dropKeys && dropKeys.has(k)) continue;
      if (keepKeys && !keepKeys.has(k)) continue;
      nextRing[k] = v;
    }
    conv.fileHashRing = normalizeFileHashRing(nextRing);
    conv.updatedAt = stamp;
    return true;
  });
}

export function recordFoldMetric(dataDir, event = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const ev = event && typeof event === 'object' && !Array.isArray(event) ? event : {};

  return updateRuntimeState(dataDir, (state, stamp) => {
    const rawLines = toNonNegInt(ev.rawLines);
    const rawTokens = toNonNegInt(ev.rawTokens);
    const preliminarySaved =
      ev.savedTokens !== undefined
        ? toNonNegInt(ev.savedTokens)
        : ev.foldedTokens !== undefined
          ? Math.max(0, rawTokens - toNonNegInt(ev.foldedTokens))
          : 0;
    const folded = ev.folded !== undefined ? Boolean(ev.folded) : preliminarySaved > 0;

    const foldedLines =
      ev.foldedLines !== undefined ? toNonNegInt(ev.foldedLines) : folded ? 0 : rawLines;
    const foldedTokens =
      ev.foldedTokens !== undefined ? toNonNegInt(ev.foldedTokens) : folded ? 0 : rawTokens;
    const savedTokens =
      ev.savedTokens !== undefined
        ? toNonNegInt(ev.savedTokens)
        : Math.max(0, rawTokens - foldedTokens);
    const computedPct = rawTokens > 0 ? clampPct((savedTokens / rawTokens) * 100) : 0;
    const reductionPct =
      ev.reductionPct !== undefined ? clampPct(ev.reductionPct, computedPct) : computedPct;

    const rawCat = clampLine(ev.category || '', 48);
    const preferredCat = rawCat && isSafeKey(rawCat) ? rawCat : 'generic';
    const existingCats = Object.keys(state.byCategory);
    const category =
      state.byCategory[preferredCat] || existingCats.length < MAX_CATEGORIES
        ? preferredCat
        : 'generic';

    if (folded) {
      state.totals.totalFolds += 1;
    } else {
      state.totals.totalPassthroughs += 1;
    }
    state.totals.totalRawTokens += rawTokens;
    state.totals.totalFoldedTokens += foldedTokens;
    state.totals.totalSavedTokens += savedTokens;

    if (!state.byCategory[category]) {
      state.byCategory[category] = normalizeCategoryBucket(null);
    }
    const bucket = state.byCategory[category];
    if (folded) {
      bucket.folds += 1;
    } else {
      bucket.passthroughs += 1;
    }
    bucket.rawTokens += rawTokens;
    bucket.foldedTokens += foldedTokens;
    bucket.savedTokens += savedTokens;
    state.byCategory = normalizeByCategory(state.byCategory, MAX_CATEGORIES);

    const convId = safeStr(ev.conversationId);
    if (isSafeKey(convId)) {
      const conv = state.conversations[convId] || normalizeConversationRuntime(convId, null);
      if (ev.contextWatermark !== undefined) {
        conv.contextWatermark = Math.max(conv.contextWatermark, toNonNegInt(ev.contextWatermark));
      }
      if (typeof ev.isSubagent === 'boolean') {
        conv.isSubagent = ev.isSubagent;
      }
      conv.updatedAt = stamp;
      delete state.conversations[convId];
      state.conversations[convId] = conv;
    }

    return {
      ts: safeStr(ev.ts) || stamp,
      category,
      folded,
      rawLines,
      foldedLines,
      rawTokens,
      foldedTokens,
      savedTokens,
      reductionPct,
    };
  });
}

export function recordCodeEditEvent(dataDir, conversationId, filePath, cwdOrOptions = '') {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  const cleanFile = safeStr(filePath);
  if (!isSafeKey(convId) || !cleanFile) return null;

  const opts =
    typeof cwdOrOptions === 'string'
      ? { cwd: cwdOrOptions }
      : cwdOrOptions && typeof cwdOrOptions === 'object'
        ? cwdOrOptions
        : {};

  return updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || normalizeConversationRuntime(convId, null);
    conv.editedFiles = normalizeEditedFiles([...conv.editedFiles, cleanFile]);
    conv.lastEditAt = stamp;
    conv.lastWriteSeq += 1;
    // Clear prior unverified-edit Stop-nudge suppression on new code edits,
    // but preserve `ac:` / `ac-warn:` anti-cheat dedupe so unrelated scratch writes
    // cannot re-trigger the exact same unchanged anti-cheat notice every turn.
    if (
      !conv.lastNudgedFingerprint.startsWith('ac:') &&
      !conv.lastNudgedFingerprint.startsWith('ac-warn:')
    ) {
      conv.lastNudgedFingerprint = '';
      conv.lastNudgeTier = 0;
    }

    const cleanCwd = safeStr(opts.cwd);
    const cleanFileHash = safeStr(opts.fileHash).toLowerCase();
    if (cleanFileHash && HEX_HASH_16_TO_64_RE.test(cleanFileHash)) {
      const absTargetFile =
        isAbsolute(cleanFile) || !cleanCwd ? cleanFile : resolve(cleanCwd, cleanFile);
      const fKey = (canonicalRealKey(absTargetFile) || canonicalFileKey(absTargetFile))
        .replace(/\\/g, '/')
        .replace(/\/+$/, '');
      if (fKey && isSafeKey(fKey)) {
        const ring = Object.assign(Object.create(null), conv.fileHashRing || {});
        const prevHashes = Array.isArray(ring[fKey]) ? ring[fKey] : [];
        // Delete before re-inserting so `normalizeFileHashRing` enforces true LRU eviction
        delete ring[fKey];
        ring[fKey] = [...prevHashes, cleanFileHash.slice(0, 32)].slice(-MAX_HASH_RING_LEN);
        conv.fileHashRing = normalizeFileHashRing(ring);
      }
    }
    if (cleanCwd) {
      conv.cwd = clampLine(cleanCwd, 260);
      conv.workspaceHash = safeStr(opts.workspaceHash) || computeWorkspaceHash(cleanCwd);
    } else if (safeStr(opts.workspaceHash)) {
      conv.workspaceHash = safeStr(opts.workspaceHash).slice(0, 32);
    }

    if (typeof opts.isSubagent === 'boolean') {
      conv.isSubagent = opts.isSubagent;
    }
    if (opts.contextWatermark !== undefined) {
      conv.contextWatermark = toNonNegInt(opts.contextWatermark, conv.contextWatermark);
    }

    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;
    return cloneConversationRuntime(conv);
  });
}

/**
 * Anchor the baseline Git HEAD SHA for a repository on a conversation's first touch.
 * Strictly idempotent by default (`force: false`); pass `{ force: true }` only when
 * refreshing after a clean upstream Git sync/navigation command (`git pull`/`checkout`).
 *
 * @param {string} dataDir
 * @param {string} conversationId
 * @param {string} repoRoot
 * @param {string} headSha
 * @param {{ force?: boolean }} [options]
 */
export function recordRepoBaselineHead(dataDir, conversationId, repoRoot, headSha, options = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  const repoKey = canonicalRepoKey(repoRoot);
  const cleanSha = safeStr(headSha);
  const force = options?.force === true;
  if (!isSafeKey(convId) || !repoKey || !isSafeKey(repoKey) || !GIT_SHA_RE.test(cleanSha)) {
    return null;
  }

  if (!force) {
    const existingPreview = getConversationRuntime(dataDir, convId);
    if (
      existingPreview?.baselineHeadByRepo &&
      Object.prototype.hasOwnProperty.call(existingPreview.baselineHeadByRepo, repoKey) &&
      existingPreview.baselineHeadByRepo[repoKey]
    ) {
      return {
        repoKey,
        headSha: existingPreview.baselineHeadByRepo[repoKey],
        anchored: false,
      };
    }
  }

  return updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || normalizeConversationRuntime(convId, null);
    const map = normalizeBaselineHeadByRepo(conv.baselineHeadByRepo);
    if (!force && Object.prototype.hasOwnProperty.call(map, repoKey) && map[repoKey]) {
      conv.baselineHeadByRepo = map;
      return {
        repoKey,
        headSha: map[repoKey],
        anchored: false,
      };
    }
    if (!Object.prototype.hasOwnProperty.call(map, repoKey) && Object.keys(map).length >= MAX_BASELINE_HEADS_PER_CONV) {
      conv.baselineHeadByRepo = map;
      return {
        repoKey,
        headSha: '',
        anchored: false,
      };
    }

    map[repoKey] = cleanSha;
    conv.baselineHeadByRepo = map;
    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;
    return {
      repoKey,
      headSha: cleanSha,
      anchored: true,
    };
  });
}

const MAX_BASELINE_SNAPSHOT_FILES = 500;

function normalizeBaselineFileHashes(rawMap) {
  const out = Object.create(null);
  const src = toSafeMap(rawMap);
  let count = 0;
  for (const [rawRel, rawHash] of Object.entries(src)) {
    if (count >= MAX_BASELINE_SNAPSHOT_FILES) break;
    const rel = safeStr(rawRel).replace(/\\/g, '/').replace(/^\/+/, '');
    const hash = safeStr(rawHash).slice(0, 32);
    if (!rel || !hash || !isSafeKey(rel)) continue;
    out[rel] = hash;
    count += 1;
  }
  return out;
}

/**
 * Record a bounded cold-shard snapshot of pre-existing Git dirty/untracked file hashes
 * for a conversation so untouched pre-existing dirty files are never blamed on read-only chats.
 * Stored in `<dataDir>/sessions/<safe-id>.json` to keep hot `runtime-state.json` strictly < 80 KB.
 *
 * @param {string} dataDir
 * @param {string} conversationId
 * @param {string} repoRoot
 * @param {{ headSha?: string, dirtyFingerprint?: string, dirtyFileHashes?: Record<string, string> }} dirtyState
 * @param {{ force?: boolean }} [options]
 */
export function recordRepoBaselineSnapshot(dataDir, conversationId, repoRoot, dirtyState = {}, options = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  const repoKey = canonicalRepoKey(repoRoot);
  const force = options?.force === true;
  if (!isSafeKey(convId) || !repoKey || !isSafeKey(repoKey)) return null;

  const paths = resolveShardPaths(dataDir, convId);
  if (!paths) return null;

  if (!force) {
    const preview = loadSessionShard(dataDir, convId);
    if (
      preview?.baselineDirtyByRepo &&
      typeof preview.baselineDirtyByRepo === 'object' &&
      Object.prototype.hasOwnProperty.call(preview.baselineDirtyByRepo, repoKey)
    ) {
      return {
        repoKey,
        anchored: false,
        snapshot: preview.baselineDirtyByRepo[repoKey],
      };
    }
  }

  ensureDir(paths.sessionsDir);
  return withLock(paths.lockPath, () => {
    const stamp = nowIso();
    const existing = isNotSymlink(paths.shardPath) ? readJsonSafe(paths.shardPath, null) : null;
    const baseShard = existing && typeof existing === 'object' && !Array.isArray(existing) ? existing : {};
    const prevMap =
      baseShard.baselineDirtyByRepo &&
      typeof baseShard.baselineDirtyByRepo === 'object' &&
      !Array.isArray(baseShard.baselineDirtyByRepo)
        ? { ...baseShard.baselineDirtyByRepo }
        : {};

    if (!force && Object.prototype.hasOwnProperty.call(prevMap, repoKey)) {
      return {
        repoKey,
        anchored: false,
        snapshot: prevMap[repoKey],
      };
    }

    const keys = Object.keys(prevMap);
    if (!Object.prototype.hasOwnProperty.call(prevMap, repoKey) && keys.length >= MAX_BASELINE_HEADS_PER_CONV) {
      return {
        repoKey,
        anchored: false,
        snapshot: null,
      };
    }

    const cleanHead = safeStr(dirtyState?.headSha);
    const snapshot = {
      headSha: GIT_SHA_RE.test(cleanHead) ? cleanHead : '',
      dirtyFingerprint: safeStr(dirtyState?.dirtyFingerprint).slice(0, 64),
      fileHashes: normalizeBaselineFileHashes(dirtyState?.dirtyFileHashes),
      capturedAt: stamp,
    };
    prevMap[repoKey] = snapshot;

    const payload = {
      ...baseShard,
      version: 1,
      sessionId: convId,
      baselineDirtyByRepo: prevMap,
      createdAt: safeStr(baseShard.createdAt) || stamp,
      updatedAt: stamp,
    };

    writeJsonAtomic(paths.shardPath, payload);
    return {
      repoKey,
      anchored: true,
      snapshot,
    };
  });
}

/**
 * Load cold-shard pre-existing dirty snapshots for a conversation (read-only).
 *
 * @param {string} dataDir
 * @param {string} conversationId
 * @returns {Record<string, { headSha: string, dirtyFingerprint: string, fileHashes: Record<string, string>, capturedAt: string }> | null}
 */
export function loadRepoBaselineSnapshots(dataDir, conversationId) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return null;
  const shard = loadSessionShard(dataDir, convId);
  const raw = shard?.baselineDirtyByRepo;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  return raw;
}

export function recordVerificationResult(dataDir, conversationId, result = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return null;

  const res = result && typeof result === 'object' ? result : {};
  const passed = res.passed !== undefined ? Boolean(res.passed) : true;
  const fakeGreen = Boolean(res.fakeGreen);
  const genuine = res.genuine !== undefined ? Boolean(res.genuine) : !fakeGreen;

  return updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || normalizeConversationRuntime(convId, null);
    const cleanCwd = safeStr(res.cwd);
    if (cleanCwd) {
      conv.cwd = clampLine(cleanCwd, 260);
      conv.workspaceHash = safeStr(res.workspaceHash) || computeWorkspaceHash(cleanCwd);
    }
    if (typeof res.isSubagent === 'boolean') {
      conv.isSubagent = res.isSubagent;
    }

    if (passed && genuine && !fakeGreen) {
      conv.lastVerifiedFingerprint = safeStr(res.fingerprint).slice(0, 64);
      conv.lastVerifiedCommand = clampLine(scrubText(res.command || ''), 160);
      conv.lastVerifiedAt = stamp;
      conv.lastVerifiedCategory = clampLine(res.category || '', 40);
      conv.lastValidTestSeq = Math.max(conv.lastValidTestSeq, conv.lastWriteSeq);
      conv.lastNudgedFingerprint = '';
      conv.lastNudgeTier = 0;
      state.totals.totalVerifiedPasses += 1;
    } else {
      state.totals.totalVerificationFailures += 1;
      if (fakeGreen) {
        state.totals.totalFakeGreenBlocks += 1;
      }
    }

    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;
    return {
      ...cloneConversationRuntime(conv),
      passed,
      genuine,
      fakeGreen,
    };
  });
}

export function recordStopDecision(dataDir, conversationId, decisionOrFingerprint = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return null;

  const dec =
    typeof decisionOrFingerprint === 'string'
      ? { action: 'block', fingerprint: decisionOrFingerprint }
      : decisionOrFingerprint && typeof decisionOrFingerprint === 'object'
        ? decisionOrFingerprint
        : {};

  const action = safeStr(dec.action).toLowerCase() || 'block';
  const isIntervention = action === 'block' || action === 'nudge' || action === 'deny';
  const isNonBlockingWarn = action === 'warn';

  return updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || normalizeConversationRuntime(convId, null);
    if (typeof dec.isSubagent === 'boolean') {
      conv.isSubagent = dec.isSubagent;
    }

    if (isIntervention) {
      const fp = safeStr(dec.fingerprint).slice(0, 64);
      const nextTier =
        Number.isInteger(dec.tier) && dec.tier >= 0
          ? dec.tier
          : fp && conv.lastNudgedFingerprint === fp
            ? conv.lastNudgeTier + 1
            : 1;
      conv.lastNudgedFingerprint = fp;
      conv.lastNudgeTier = nextTier;
      conv.lastNudgedAt = stamp;
      state.totals.totalStopInterventions += 1;
    } else if (isNonBlockingWarn) {
      const fp = safeStr(dec.fingerprint).slice(0, 64);
      if (fp) {
        conv.lastNudgedFingerprint = fp;
        conv.lastNudgeTier = 1;
        conv.lastNudgedAt = stamp;
      }
      state.totals.totalStopAllows += 1;
    } else {
      if (
        dec.clearAntiCheatNudge === true &&
        (conv.lastNudgedFingerprint.startsWith('ac:') ||
          conv.lastNudgedFingerprint.startsWith('ac-warn:'))
      ) {
        conv.lastNudgedFingerprint = '';
        conv.lastNudgeTier = 0;
      }
      state.totals.totalStopAllows += 1;
    }

    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;
    return {
      ...cloneConversationRuntime(conv),
      action,
      tier: conv.lastNudgeTier,
    };
  });
}

export function recordErrorOccurrence(dataDir, conversationId, errorInput = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return null;

  const ev =
    typeof errorInput === 'string'
      ? { errorText: errorInput, sample: errorInput }
      : errorInput && typeof errorInput === 'object'
        ? errorInput
        : {};

  const rawText = safeStr(ev.errorText || ev.sample);
  const sig = safeStr(ev.signature || ev.sig) || (rawText ? normalizeErrorSignature(rawText) : '');
  if (!sig) return null;

  const cleanSample = clampLine(scrubText(ev.sample || rawText), 120);
  const cleanTool = clampLine(ev.tool || '', 48);

  return updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || normalizeConversationRuntime(convId, null);
    const history = [...conv.errorHistory];
    const existingIdx = history.findIndex((item) => item.sig === sig);

    let entry;
    if (existingIdx !== -1) {
      const prev = history[existingIdx];
      history.splice(existingIdx, 1);
      entry = {
        sig,
        count: prev.count + 1,
        firstAt: prev.firstAt || stamp,
        lastAt: stamp,
        tool: cleanTool || prev.tool,
        sample: cleanSample || prev.sample,
      };
    } else {
      entry = {
        sig,
        count: 1,
        firstAt: stamp,
        lastAt: stamp,
        tool: cleanTool,
        sample: cleanSample,
      };
    }

    history.push(entry);
    conv.errorHistory =
      history.length > MAX_ERROR_HISTORY_PER_CONV
        ? history.slice(history.length - MAX_ERROR_HISTORY_PER_CONV)
        : history;

    const threshold = state.config.repeatErrorThreshold || DEFAULT_CONFIG.repeatErrorThreshold;
    const repeated = entry.count >= threshold;
    if (repeated) {
      state.totals.totalRepeatErrorWarnings += 1;
    }

    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;

    return {
      sig,
      count: entry.count,
      repeated,
      entry: { ...entry },
      errorHistory: conv.errorHistory.map((item) => ({ ...item })),
    };
  });
}

export function recordFileWriteHash(dataDir, conversationId, filePath, contentOrHash, options = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = safeStr(conversationId);
  const cleanFile = safeStr(filePath);
  if (!isSafeKey(convId) || !cleanFile) return null;

  const opts = options && typeof options === 'object' ? options : {};
  let hashVal = '';
  if (opts.isHash === true) {
    hashVal = safeStr(contentOrHash).slice(0, 32);
  } else if (
    !opts.isRawContent &&
    typeof contentOrHash === 'string' &&
    HEX_HASH_16_TO_64_RE.test(contentOrHash.trim())
  ) {
    hashVal = contentOrHash.trim().toLowerCase().slice(0, 16);
  } else {
    hashVal = computeShortHash(contentOrHash ?? '', 16);
  }
  if (!hashVal) return null;

  const fileKey = canonicalFileKey(cleanFile);
  if (!isSafeKey(fileKey)) return null;

  return updateRuntimeState(dataDir, (state, stamp) => {
    const conv = state.conversations[convId] || normalizeConversationRuntime(convId, null);
    const prevRing = Array.isArray(conv.fileHashRing[fileKey]) ? [...conv.fileHashRing[fileKey]] : [];

    const windowLen = Math.min(
      MAX_HASH_RING_LEN,
      Math.max(3, state.config.oscillationWindow || DEFAULT_CONFIG.oscillationWindow),
    );
    const recentSlice = prevRing.slice(-windowLen);
    const lastHash = prevRing.length > 0 ? prevRing[prevRing.length - 1] : '';
    const prevMatchIdx = recentSlice.lastIndexOf(hashVal);
    // An A-B-A oscillation occurs when we revert to a prior hash that differs from the immediate previous write.
    const oscillated = Boolean(lastHash && hashVal !== lastHash && prevMatchIdx !== -1);

    const nextRing = [...prevRing, hashVal];
    const boundedRing =
      nextRing.length > MAX_HASH_RING_LEN
        ? nextRing.slice(nextRing.length - MAX_HASH_RING_LEN)
        : nextRing;

    delete conv.fileHashRing[fileKey];
    conv.fileHashRing[fileKey] = boundedRing;
    conv.fileHashRing = normalizeFileHashRing(conv.fileHashRing, MAX_HASH_RING_FILES_PER_CONV);

    if (opts.bumpWriteSeq !== false) {
      conv.lastWriteSeq += 1;
      conv.lastEditAt = stamp;
      conv.editedFiles = normalizeEditedFiles([...conv.editedFiles, cleanFile]);
    }
    if (oscillated) {
      state.totals.totalOscillationWarnings += 1;
    }

    conv.updatedAt = stamp;
    delete state.conversations[convId];
    state.conversations[convId] = conv;

    return {
      fileKey,
      hash: hashVal,
      ring: [...boundedRing],
      oscillated,
      previousIndex: prevMatchIdx,
    };
  });
}

export function enqueueFeedback(dataDir, conversationId, item) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const convId = clampLine(conversationId, 128);
  if (!convId || !isSafeKey(convId) || item === undefined || item === null) return null;

  return updateRuntimeState(dataDir, (state, stamp) => {
    const entry = normalizeFeedbackEntry(item, convId, stamp);
    if (!entry) return null;

    const nextList = [...state.pendingFeedback, entry];
    state.pendingFeedback =
      nextList.length > MAX_PENDING_FEEDBACK
        ? nextList.slice(nextList.length - MAX_PENDING_FEEDBACK)
        : nextList;

    const convCount = state.pendingFeedback.filter((fb) => fb.conversationId === convId).length;
    return { count: convCount, totalPending: state.pendingFeedback.length, item: { ...entry } };
  });
}

export function drainFeedback(dataDir, conversationId) {
  if (!dataDir || typeof dataDir !== 'string') return [];
  const convId = safeStr(conversationId);
  if (!isSafeKey(convId)) return [];

  const { statePath } = getRuntimePaths(dataDir);
  if (!safeStat(statePath)) return [];

  return updateRuntimeState(dataDir, (state) => {
    const drained = [];
    const remaining = [];
    for (const fb of state.pendingFeedback) {
      if (fb.conversationId === convId) {
        drained.push({ ...fb });
      } else {
        remaining.push(fb);
      }
    }
    state.pendingFeedback = remaining;
    return drained;
  });
}

export function getRuntimeStats(dataDir) {
  const state = loadRuntimeState(dataDir);
  const { totals } = state;
  const avgReductionPct =
    totals.totalRawTokens > 0
      ? clampPct((totals.totalSavedTokens / totals.totalRawTokens) * 100)
      : 0;

  const byCategory = Object.create(null);
  for (const [cat, bucket] of Object.entries(state.byCategory)) {
    if (!isSafeKey(cat)) continue;
    byCategory[cat] = { ...bucket };
  }

  const st = dataDir && typeof dataDir === 'string' ? safeStat(join(dataDir, 'runtime-state.json')) : null;

  return {
    updatedAt: state.updatedAt,
    stateBytes: st && st.isFile() ? st.size : 0,
    conversationCount: Object.keys(state.conversations).length,
    pendingFeedbackCount: state.pendingFeedback.length,
    avgReductionPct,
    ...totals,
    byCategory,
    config: { ...state.config },
  };
}

// ============================================================================
// Cold Storage 1: Per-session Shards (<dataDir>/sessions/<safe-id>.json)
// ============================================================================

function toSafeShardStem(sessionId) {
  const cleaned = safeStr(sessionId);
  if (!cleaned) return '';
  if (
    SAFE_SHARD_ID_RE.test(cleaned) &&
    !cleaned.includes('..') &&
    !WINDOWS_RESERVED_NAME_RE.test(cleaned)
  ) {
    return cleaned;
  }
  const prefix = slugify(cleaned, 28);
  const suffix = computeShortHash(cleaned, 12);
  return `${prefix}-${suffix}`;
}

function resolveShardPaths(dataDir, sessionId) {
  const sessionsDir = join(dataDir, 'sessions');
  const stem = toSafeShardStem(sessionId);
  if (!stem) return null;
  const shardPath = join(sessionsDir, `${stem}.json`);
  const lockPath = join(sessionsDir, `${stem}.lock`);
  if (!isPathInsideRoot(shardPath, sessionsDir)) return null;
  return { sessionsDir, stem, shardPath, lockPath };
}

/**
 * Save a cold session shard to `<dataDir>/sessions/<safe-id>.json`.
 * Every string value inside the shard is deterministically redacted before persistence.
 */
export function saveSessionShard(dataDir, sessionId, shardData = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const cleanId = safeStr(sessionId);
  if (!isSafeKey(cleanId)) return null;

  const paths = resolveShardPaths(dataDir, cleanId);
  if (!paths) return null;

  ensureDir(paths.sessionsDir);

  return withLock(paths.lockPath, () => {
    const stamp = nowIso();
    const existingDisk = isNotSymlink(paths.shardPath) ? readJsonSafe(paths.shardPath, null) : null;
    const rawObj = shardData && typeof shardData === 'object' && !Array.isArray(shardData) ? shardData : {};
    const redacted = redactDeep(rawObj);

    const workspacePath = safeStr(redacted.workspacePath || existingDisk?.workspacePath);
    const workspaceHash =
      safeStr(redacted.workspaceHash) || (workspacePath ? computeWorkspaceHash(workspacePath) : '');

    // Preserve cold baselineDirtyByRepo atomically under lock unless explicitly supplied
    const preservedBaseline =
      !Object.prototype.hasOwnProperty.call(rawObj, 'baselineDirtyByRepo') &&
      existingDisk?.baselineDirtyByRepo &&
      typeof existingDisk.baselineDirtyByRepo === 'object' &&
      !Array.isArray(existingDisk.baselineDirtyByRepo)
        ? { baselineDirtyByRepo: existingDisk.baselineDirtyByRepo }
        : {};

    const payload = {
      ...preservedBaseline,
      ...redacted,
      version: 1,
      sessionId: cleanId,
      workspacePath,
      workspaceHash,
      createdAt: safeStr(redacted.createdAt || existingDisk?.createdAt) || stamp,
      updatedAt: stamp,
    };

    writeJsonAtomic(paths.shardPath, payload);
    return payload;
  });
}

export function loadSessionShard(dataDir, sessionId) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const cleanId = safeStr(sessionId);
  if (!isSafeKey(cleanId)) return null;

  const paths = resolveShardPaths(dataDir, cleanId);
  if (!paths || !isNotSymlink(paths.shardPath)) return null;

  const parsed = readJsonSafe(paths.shardPath, null);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  return parsed;
}

export function listSessionShards(dataDir, { workspaceHash = '', limit = 100 } = {}) {
  if (!dataDir || typeof dataDir !== 'string') return [];
  const sessionsDir = join(dataDir, 'sessions');
  const entries = safeReaddirWithTypes(sessionsDir);
  if (entries.length === 0) return [];

  const filterWs = safeStr(workspaceHash).toLowerCase();
  const maxItems =
    Number.isFinite(Number(limit)) && Number(limit) > 0 ? Math.floor(Number(limit)) : 100;

  const summaries = [];
  for (const dirent of entries) {
    if (!dirent.isFile()) continue;
    const name = dirent.name;
    if (!name.endsWith('.json') || name.includes('.tmp.')) continue;

    const fullPath = join(sessionsDir, name);
    if (!isNotSymlink(fullPath)) continue;
    const st = safeStat(fullPath);
    if (!st || !st.isFile()) continue;

    const shard = readJsonSafe(fullPath, null);
    if (!shard || typeof shard !== 'object' || Array.isArray(shard)) continue;

    const wsHash = safeStr(shard.workspaceHash).toLowerCase();
    if (filterWs && wsHash !== filterWs) continue;

    summaries.push({
      sessionId: safeStr(shard.sessionId) || name.slice(0, -5),
      shardFile: name,
      title: clampLine(shard.title || '', 120),
      workspacePath: safeStr(shard.workspacePath),
      workspaceHash: safeStr(shard.workspaceHash),
      turnCount: Array.isArray(shard.turns)
        ? shard.turns.length
        : toNonNegInt(shard.turnCount),
      createdAt: safeStr(shard.createdAt),
      updatedAt: safeStr(shard.updatedAt) || new Date(st.mtimeMs).toISOString(),
      sizeBytes: st.size,
    });
  }

  summaries.sort((a, b) => parseTimeMs(b.updatedAt) - parseTimeMs(a.updatedAt));
  return summaries.slice(0, maxItems);
}

// ============================================================================
// Cold Storage 2: Pending Handoffs (<dataDir>/pending-handoffs/<ws-hash>.json)
// ============================================================================

function resolveWorkspaceHashKey(workspaceOrHash) {
  const cleaned = safeStr(workspaceOrHash);
  if (!cleaned) return '';
  if (HEX_HASH_16_RE.test(cleaned)) return cleaned;
  return computeWorkspaceHash(cleaned);
}

function resolveHandoffPaths(dataDir, workspaceOrHash) {
  const handoffsDir = join(dataDir, 'pending-handoffs');
  const wsHash = resolveWorkspaceHashKey(workspaceOrHash);
  if (!wsHash) return null;
  const handoffPath = join(handoffsDir, `${wsHash}.json`);
  const lockPath = join(handoffsDir, `${wsHash}.lock`);
  if (!isPathInsideRoot(handoffPath, handoffsDir)) return null;
  return { handoffsDir, wsHash, handoffPath, lockPath };
}

function isHandoffExpired(record, nowMs = Date.now()) {
  if (!record || typeof record !== 'object') return true;
  const createdMs = parseTimeMs(record.createdAt);
  const ttlMs = toNonNegInt(record.ttlMs, DEFAULT_CONFIG.handoffTtlMs);
  if (createdMs <= 0) return true;
  return nowMs > createdMs + ttlMs;
}

export function writePendingHandoff(dataDir, workspaceOrHash, payload = {}, options = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const paths = resolveHandoffPaths(dataDir, workspaceOrHash);
  if (!paths) return null;

  ensureDir(paths.handoffsDir);
  const opts = options && typeof options === 'object' ? options : {};
  const ttlMs =
    Number.isFinite(Number(opts.ttlMs)) && Number(opts.ttlMs) > 0
      ? Math.floor(Number(opts.ttlMs))
      : DEFAULT_CONFIG.handoffTtlMs;

  return withLock(paths.lockPath, () => {
    const nowMs = Date.now();
    const createdAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + ttlMs).toISOString();
    const record = {
      version: 1,
      id: safeStr(opts.id) || `ho-${nowMs.toString(36)}-${randomBytes(4).toString('hex')}`,
      workspaceHash: paths.wsHash,
      workspacePath: safeStr(opts.workspacePath) || (!HEX_HASH_16_RE.test(safeStr(workspaceOrHash)) ? safeStr(workspaceOrHash) : ''),
      sourceSessionId: safeStr(opts.sourceSessionId),
      createdAt,
      expiresAt,
      ttlMs,
      consumed: false,
      consumedBy: '',
      consumedAt: '',
      payload: redactDeep(payload),
    };
    writeJsonAtomic(paths.handoffPath, record);
    return record;
  });
}

export function peekPendingHandoff(
  dataDir,
  workspaceOrHash,
  { nowMs = Date.now(), includeConsumed = false, includeExpired = false } = {},
) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const paths = resolveHandoffPaths(dataDir, workspaceOrHash);
  if (!paths || !isNotSymlink(paths.handoffPath)) return null;

  const record = readJsonSafe(paths.handoffPath, null);
  if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
  if (record.consumed === true && !includeConsumed) return null;
  if (!includeExpired && isHandoffExpired(record, nowMs)) return null;
  return record;
}

/**
 * Atomically mark a pending handoff as consumed (`consumed: true`, zero delete APIs)
 * and return the record to the consuming session.
 */
export function consumePendingHandoff(dataDir, workspaceOrHash, consumerId = '', { nowMs = Date.now() } = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const paths = resolveHandoffPaths(dataDir, workspaceOrHash);
  if (!paths) return null;

  ensureDir(paths.handoffsDir);
  return withLock(paths.lockPath, () => {
    if (!isNotSymlink(paths.handoffPath)) return null;
    const record = readJsonSafe(paths.handoffPath, null);
    if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
    if (record.consumed === true) return null;
    if (isHandoffExpired(record, nowMs)) return null;

    const updated = {
      ...record,
      consumed: true,
      consumedBy: safeStr(consumerId) || 'unknown',
      consumedAt: new Date(nowMs).toISOString(),
    };
    writeJsonAtomic(paths.handoffPath, updated);
    return updated;
  });
}

// ============================================================================
// Cold Storage 3: Fork Lineage (<dataDir>/lineage.json)
// ============================================================================

function loadLineageStore(dataDir) {
  const lineagePath = join(dataDir, 'lineage.json');
  const raw = readJsonSafe(lineagePath, null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { version: 1, updatedAt: '', records: [] };
  }
  const records = Array.isArray(raw.records) ? raw.records : [];
  return {
    version: 1,
    updatedAt: safeStr(raw.updatedAt),
    records,
  };
}

export function appendLineageRecord(dataDir, record = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  ensureDir(dataDir);
  const lineagePath = join(dataDir, 'lineage.json');
  const lockPath = join(dataDir, 'lineage.lock');

  return withLock(lockPath, () => {
    const store = loadLineageStore(dataDir);
    const stamp = nowIso();
    const rawRec = record && typeof record === 'object' && !Array.isArray(record) ? redactDeep(record) : {};

    const entry = {
      ...rawRec,
      id: safeStr(rawRec.id) || `lin-${Date.now().toString(36)}-${randomBytes(4).toString('hex')}`,
      ts: safeStr(rawRec.ts) || stamp,
      parentSessionId: safeStr(rawRec.parentSessionId),
      childSessionId: safeStr(rawRec.childSessionId),
      workspacePath: safeStr(rawRec.workspacePath),
      workspaceHash:
        safeStr(rawRec.workspaceHash) ||
        (safeStr(rawRec.workspacePath) ? computeWorkspaceHash(rawRec.workspacePath) : ''),
      kind: safeStr(rawRec.kind) || 'fork',
    };

    const nextRecords = [...store.records, entry];
    const bounded =
      nextRecords.length > MAX_LINEAGE_RECORDS
        ? nextRecords.slice(nextRecords.length - MAX_LINEAGE_RECORDS)
        : nextRecords;

    writeJsonAtomic(lineagePath, {
      version: 1,
      updatedAt: stamp,
      records: bounded,
    });
    return entry;
  });
}

export function loadLineageRecords(dataDir, { sessionId = '', workspaceHash = '', limit = 100 } = {}) {
  if (!dataDir || typeof dataDir !== 'string') return [];
  const store = loadLineageStore(dataDir);
  const filterSession = safeStr(sessionId);
  const filterWs = safeStr(workspaceHash).toLowerCase();
  const maxItems =
    Number.isFinite(Number(limit)) && Number(limit) > 0 ? Math.floor(Number(limit)) : 100;

  let records = store.records.slice();
  if (filterSession) {
    records = records.filter(
      (r) =>
        safeStr(r?.parentSessionId) === filterSession ||
        safeStr(r?.childSessionId) === filterSession,
    );
  }
  if (filterWs) {
    records = records.filter((r) => safeStr(r?.workspaceHash).toLowerCase() === filterWs);
  }

  records.sort((a, b) => parseTimeMs(b?.ts) - parseTimeMs(a?.ts));
  return records.slice(0, maxItems);
}

// ============================================================================
// Cold Storage 4: Human-Owned Invariants Ledger (<dataDir>/invariants/<ws-hash>.json)
// ============================================================================

export function getInvariantsPath(dataDir, workspaceOrHash) {
  if (!dataDir || typeof dataDir !== 'string') return '';
  const invDir = join(dataDir, 'invariants');
  const wsHash = resolveWorkspaceHashKey(workspaceOrHash);
  if (!wsHash) return '';
  const target = join(invDir, `${wsHash}.json`);
  if (!isPathInsideRoot(target, invDir)) return '';
  return target;
}

function normalizeInvariantItem(raw, isSuperseded = false) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const text = trimUtf8Bytes(scrubText(safeStr(raw.text || raw.rule || '')), 1024);
  if (!text) return null;
  const base = {
    id: safeStr(raw.id) || `inv-${computeShortHash(text, 10)}`,
    text,
    scope: clampLine(raw.scope || 'workspace', 64) || 'workspace',
    pinnedAt: safeStr(raw.pinnedAt || raw.createdAt) || nowIso(),
    pinnedBy: clampLine(raw.pinnedBy || 'human', 64) || 'human',
    tags: Array.isArray(raw.tags)
      ? raw.tags
          .map((t) => clampLine(t, 32))
          .filter(Boolean)
          .slice(0, 12)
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
      supersededBy: clampLine(raw.supersededBy || raw.retiredBy || 'human', 64) || 'human',
      replacedById: safeStr(raw.replacedById),
      reason: clampLine(scrubText(raw.reason || ''), 240),
    };
  }
  return base;
}

function computeNextInvariantSeq(rawNextSeq, items, superseded) {
  let maxSeq = toNonNegInt(rawNextSeq, 0);
  for (const it of [...items, ...superseded]) {
    const m = /^inv-(\d+)$/i.exec(it.id);
    if (m) {
      const n = Number(m[1]);
      if (n >= maxSeq) maxSeq = n + 1;
    }
  }
  if (maxSeq < 1) maxSeq = items.length + superseded.length + 1;
  return maxSeq;
}

export function loadInvariants(dataDir, workspaceOrHash) {
  const wsHash = resolveWorkspaceHashKey(workspaceOrHash);
  const rawWsStr = safeStr(workspaceOrHash);
  const defaultWsPath = rawWsStr && !HEX_HASH_16_RE.test(rawWsStr) ? scrubText(rawWsStr) : '';
  const empty = {
    schemaVersion: 1,
    version: 0,
    workspaceHash: wsHash,
    workspacePath: defaultWsPath,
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
    ? raw.items.map((it) => normalizeInvariantItem(it, false)).filter(Boolean).slice(-MAX_INVARIANTS_ITEMS)
    : [];
  const superseded = Array.isArray(raw.superseded)
    ? raw.superseded.map((it) => normalizeInvariantItem(it, true)).filter(Boolean).slice(-MAX_INVARIANTS_ITEMS)
    : [];
  const version =
    Number.isInteger(raw.version) && raw.version >= 0
      ? raw.version
      : items.length > 0 || superseded.length > 0
        ? 1
        : 0;
  const schemaVersion =
    Number.isInteger(raw.schemaVersion) && raw.schemaVersion >= 1 ? raw.schemaVersion : 1;

  return {
    schemaVersion,
    version,
    workspaceHash: wsHash,
    workspacePath: safeStr(raw.workspacePath) ? scrubText(safeStr(raw.workspacePath)) : defaultWsPath,
    updatedAt: safeStr(raw.updatedAt),
    nextSeq: computeNextInvariantSeq(raw.nextSeq, items, superseded),
    items,
    superseded,
  };
}

export function saveInvariants(dataDir, workspaceOrHash, ledger = {}) {
  if (!dataDir || typeof dataDir !== 'string') return null;
  const wsHash = resolveWorkspaceHashKey(workspaceOrHash);
  if (!wsHash) return null;

  const invDir = join(dataDir, 'invariants');
  const invPath = getInvariantsPath(dataDir, wsHash);
  const lockPath = join(invDir, `${wsHash}.lock`);
  if (!invPath) return null;

  ensureDir(invDir);

  return withLock(lockPath, () => {
    const src = ledger && typeof ledger === 'object' && !Array.isArray(ledger) ? ledger : {};
    const items = Array.isArray(src.items)
      ? src.items.map((it) => normalizeInvariantItem(it, false)).filter(Boolean).slice(-MAX_INVARIANTS_ITEMS)
      : [];
    const superseded = Array.isArray(src.superseded)
      ? src.superseded.map((it) => normalizeInvariantItem(it, true)).filter(Boolean).slice(-MAX_INVARIANTS_ITEMS)
      : [];
    const rawWsStr = safeStr(workspaceOrHash);
    const defaultWsPath = rawWsStr && !HEX_HASH_16_RE.test(rawWsStr) ? scrubText(rawWsStr) : '';
    const version =
      Number.isInteger(src.version) && src.version >= 0
        ? src.version
        : items.length > 0 || superseded.length > 0
          ? 1
          : 0;
    const schemaVersion =
      Number.isInteger(src.schemaVersion) && src.schemaVersion >= 1 ? src.schemaVersion : 1;

    const payload = {
      schemaVersion,
      version,
      workspaceHash: wsHash,
      workspacePath: safeStr(src.workspacePath) ? scrubText(safeStr(src.workspacePath)) : defaultWsPath,
      updatedAt: nowIso(),
      nextSeq: computeNextInvariantSeq(src.nextSeq, items, superseded),
      items,
      superseded,
    };
    writeJsonAtomic(invPath, payload);
    return payload;
  });
}
