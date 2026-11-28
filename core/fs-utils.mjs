import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const RENAME_RETRIES = 8;
const IO_RETRIES = 6;
const READ_JSON_RETRIES = 4;
const EMPTY_LOCK_GRACE_MS = 300;
const SUBAGENT_HEAD_BYTES = 512 * 1024;
const ATOMIC_TMP_SLOTS = 8;
const DEFAULT_STDIN_MAX_BYTES = 8 * 1024 * 1024;
const DEFAULT_STDIN_TIMEOUT_MS = 5_000;
const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));
const PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ZERO_WIDTH_MARK_RE = /^(?:\p{Mn}|\p{Me})$/u;

let atomicWriteSeq = 0;

const activeLocks = new Set();
const activeLockPromises = new Map();
const asyncLockQueues = new Map();

function isWindowsTransientIoError(err) {
  return Boolean(err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES'));
}

function realPathNative(targetPath) {
  if (typeof realpathSync.native === 'function') {
    return realpathSync.native(targetPath);
  }
  return realpathSync(targetPath);
}

function sleepAsync(ms) {
  const n = Number(ms);
  const delay = Number.isFinite(n) ? Math.max(1, Math.trunc(n)) : 1;
  return new Promise((resolvePromise) => {
    setTimeout(resolvePromise, delay);
  });
}

function waitWithTimeout(promise, ms) {
  return new Promise((resolvePromise) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolvePromise(false);
    }, Math.max(0, ms));
    promise.then(
      () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolvePromise(true);
      },
      () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolvePromise(true);
      },
    );
  });
}

function writeFileWithRetry(filePath, content) {
  let lastErr = null;
  for (let attempt = 0; attempt < IO_RETRIES; attempt += 1) {
    try {
      if (Buffer.isBuffer(content)) {
        writeFileSync(filePath, content);
      } else {
        writeFileSync(filePath, String(content ?? ''), { encoding: 'utf-8' });
      }
      return;
    } catch (err) {
      lastErr = err;
      if (isWindowsTransientIoError(err)) {
        sleepMs(15 * (attempt + 1));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

function renameWithRetry(fromPath, toPath, retries = RENAME_RETRIES) {
  let lastErr = null;
  for (let attempt = 0; attempt < retries; attempt += 1) {
    try {
      renameSync(fromPath, toPath);
      return;
    } catch (err) {
      lastErr = err;
      if (isWindowsTransientIoError(err)) {
        sleepMs(15 * (attempt + 1));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export function nowIso() {
  return new Date().toISOString();
}

export function sha256Hex(input) {
  const hash = createHash('sha256');
  if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    hash.update(input);
  } else {
    hash.update(String(input ?? ''), 'utf8');
  }
  return hash.digest('hex');
}

export function computeShortHash(input, length = 16) {
  const parsed = Number(length);
  const len = Number.isFinite(parsed) && parsed > 0 ? Math.min(64, Math.floor(parsed)) : 16;
  return sha256Hex(input).slice(0, len);
}

export function resolvePluginRoot() {
  return PLUGIN_ROOT;
}

export function getPluginRoot() {
  return resolvePluginRoot();
}

export function readLocalConfig(pluginRoot = resolvePluginRoot()) {
  const root =
    typeof pluginRoot === 'string' && pluginRoot.trim()
      ? resolve(pluginRoot.trim())
      : resolvePluginRoot();
  const cfgPath = join(root, '.local-config.json');
  const raw = readJsonSafe(cfgPath, null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }
  return Object.assign({}, toSafeMap(raw));
}

export function writeLocalConfig(configOrRoot, rootOrConfig = resolvePluginRoot(), options = {}) {
  let pluginRoot = resolvePluginRoot();
  let incoming = null;

  if (typeof configOrRoot === 'string' && configOrRoot.trim()) {
    pluginRoot = resolve(configOrRoot.trim());
    incoming = rootOrConfig && typeof rootOrConfig === 'object' && !Array.isArray(rootOrConfig)
      ? rootOrConfig
      : {};
  } else {
    incoming = configOrRoot && typeof configOrRoot === 'object' && !Array.isArray(configOrRoot)
      ? configOrRoot
      : {};
    if (typeof rootOrConfig === 'string' && rootOrConfig.trim()) {
      pluginRoot = resolve(rootOrConfig.trim());
    }
  }

  ensureDir(pluginRoot);
  const cfgPath = join(pluginRoot, '.local-config.json');
  const lockPath = join(pluginRoot, '.local-config.lock');

  return withLock(lockPath, () => {
    const base = options?.replace === true ? {} : readLocalConfig(pluginRoot);
    const next = { ...base };
    for (const [k, v] of Object.entries(toSafeMap(incoming))) {
      next[k] = v;
    }
    writeJsonAtomic(cfgPath, next);
    return next;
  });
}

export function resolveDefaultDataDir(overrideDir = '') {
  if (typeof overrideDir === 'string' && overrideDir.trim()) {
    return resolve(overrideDir.trim());
  }

  const envDataDir = process.env.SOBERLOOP_DATA_DIR;
  if (typeof envDataDir === 'string' && envDataDir.trim()) {
    return resolve(envDataDir.trim());
  }

  const root = resolvePluginRoot();
  const localCfg = readLocalConfig(root);
  if (typeof localCfg.dataDir === 'string' && localCfg.dataDir.trim()) {
    return resolve(root, localCfg.dataDir.trim());
  }

  const pluginData = process.env.PLUGIN_DATA;
  if (typeof pluginData === 'string' && pluginData.trim()) {
    return resolve(pluginData.trim());
  }

  return join(homedir(), '.soberloop');
}

export function getDataDir(overrideDir = '') {
  return resolveDefaultDataDir(overrideDir);
}

export function ensureDir(dir) {
  mkdirSync(dir, { recursive: true });
  return dir;
}

export function sleepMs(ms) {
  const n = Number(ms);
  const delay = Number.isFinite(n) ? Math.max(1, Math.trunc(n)) : 1;
  Atomics.wait(SLEEP_BUF, 0, 0, delay);
}

export function isPidDead(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return err?.code === 'ESRCH';
  }
}

export function canonicalFileKey(filePath) {
  const abs = resolve(String(filePath || ''));
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

export function canonicalRealKey(filePath) {
  const raw = String(filePath || '');
  if (!raw.trim()) return '';
  let target = raw;
  try {
    target = realPathNative(raw);
  } catch {
    const nearest = resolveNearestRealPath(raw);
    target = nearest.ok && nearest.realPath ? nearest.realPath : resolve(raw);
  }
  return process.platform === 'win32' ? target.toLowerCase() : target;
}

export function isPathInsideRoot(filePath, rootDir) {
  if (!filePath || !rootDir) return false;
  const target = canonicalFileKey(filePath);
  const root = canonicalFileKey(rootDir);
  const prefix = root.endsWith(sep) ? root : root + sep;
  return target.startsWith(prefix);
}

export function isSymlink(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim()) return false;
  try {
    return lstatSync(filePath).isSymbolicLink();
  } catch {
    return false;
  }
}

export function isNotSymlink(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim()) return false;
  try {
    return !lstatSync(filePath).isSymbolicLink();
  } catch {
    return false;
  }
}

/**
 * Walk upward from `resolve(targetPath)` to find the nearest existing ancestor,
 * check every path segment from that ancestor up to the filesystem root for
 * symbolic links or junctions, and join any non-existing trailing segments back
 * onto `fs.realpathSync.native(existingAncestor)` for Windows NTFS junction compatibility.
 *
 * @param {string} targetPath
 * @returns {{ ok: boolean, realPath: string, existingAncestor: string, hasSymlinkAncestor: boolean, symlinkPath: string | null }}
 */
export function resolveNearestRealPath(targetPath) {
  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    return {
      ok: false,
      realPath: '',
      existingAncestor: '',
      hasSymlinkAncestor: false,
      symlinkPath: null,
    };
  }

  const abs = resolve(targetPath.trim());
  const missingSegments = [];
  let cur = abs;
  let existingAncestor = '';

  while (true) {
    let st = null;
    try {
      st = lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        const parent = dirname(cur);
        if (parent === cur) {
          return {
            ok: false,
            realPath: abs,
            existingAncestor: '',
            hasSymlinkAncestor: false,
            symlinkPath: null,
          };
        }
        missingSegments.push(basename(cur));
        cur = parent;
        continue;
      }
      return {
        ok: false,
        realPath: abs,
        existingAncestor: '',
        hasSymlinkAncestor: false,
        symlinkPath: null,
      };
    }

    if (st) {
      existingAncestor = cur;
      break;
    }
  }

  let hasSymlinkAncestor = false;
  let symlinkPath = null;
  let probe = existingAncestor;
  while (true) {
    try {
      if (lstatSync(probe).isSymbolicLink()) {
        hasSymlinkAncestor = true;
        if (!symlinkPath) symlinkPath = probe;
      }
    } catch {
      // Ignore stat error on root volume if any
    }
    const parent = dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }

  let realAncestor = existingAncestor;
  try {
    realAncestor = realPathNative(existingAncestor);
  } catch {
    realAncestor = existingAncestor;
  }

  const tail = missingSegments.reverse();
  const realPath = tail.length > 0 ? join(realAncestor, ...tail) : realAncestor;

  return {
    ok: true,
    realPath,
    existingAncestor,
    hasSymlinkAncestor,
    symlinkPath,
  };
}

/**
 * Determine whether the current module is being executed directly as the CLI/hook entrypoint,
 * safely resolving Windows NTFS junctions and POSIX symlinks via `resolveNearestRealPath`
 * (`realpathSync.native`) and comparing case-insensitively on Windows.
 *
 * @param {string} importMetaUrl
 * @param {string} [argv1]
 * @returns {boolean}
 */
export function isDirectCliEntry(importMetaUrl, argv1 = process.argv[1]) {
  if (typeof importMetaUrl !== 'string' || !importMetaUrl.trim()) return false;
  if (typeof argv1 !== 'string' || !argv1.trim()) return false;

  let metaPath;
  try {
    metaPath = importMetaUrl.trim().startsWith('file:')
      ? fileURLToPath(importMetaUrl.trim())
      : resolve(importMetaUrl.trim());
  } catch {
    return false;
  }

  const argvInfo = resolveNearestRealPath(argv1);
  const metaInfo = resolveNearestRealPath(metaPath);
  const resolvedArgv = argvInfo.ok && argvInfo.realPath ? argvInfo.realPath : resolve(argv1.trim());
  const resolvedMeta = metaInfo.ok && metaInfo.realPath ? metaInfo.realPath : resolve(metaPath);

  if (process.platform === 'win32') {
    return resolvedArgv.toLowerCase() === resolvedMeta.toLowerCase();
  }
  return resolvedArgv === resolvedMeta;
}

export function safeStat(filePath) {
  try {
    return statSync(filePath);
  } catch {
    return null;
  }
}

export function safeReaddir(dir) {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

export function safeReaddirWithTypes(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
}

export function readJsonSafe(filePath, fallback = null) {
  for (let attempt = 0; attempt < READ_JSON_RETRIES; attempt += 1) {
    try {
      const raw = readFileSync(filePath, 'utf-8').replace(/^\uFEFF/, '');
      return JSON.parse(raw);
    } catch (err) {
      if (isWindowsTransientIoError(err) && attempt + 1 < READ_JSON_RETRIES) {
        sleepMs(15 * (attempt + 1));
        continue;
      }
      return fallback;
    }
  }
  return fallback;
}

export function readJsonFile(filePath, fallback = null) {
  return readJsonSafe(filePath, fallback);
}

/**
 * Atomic UTF-8 (no BOM) file write using a bounded 8-slot `.tmp.<slot>` pool with
 * contention-spread slot selection and atomic `renameSync` retry protection.
 */
export function atomicWriteFile(filePath, content) {
  const dir = dirname(filePath);
  ensureDir(dir);
  atomicWriteSeq = (atomicWriteSeq + 1) & 0x7fffffff;
  const baseSlot = ((process.pid ^ Date.now() ^ atomicWriteSeq) >>> 0) & (ATOMIC_TMP_SLOTS - 1);
  let lastErr = null;
  for (let offset = 0; offset < ATOMIC_TMP_SLOTS; offset += 1) {
    const slot = (baseSlot + offset) & (ATOMIC_TMP_SLOTS - 1);
    const tmpPath = `${filePath}.tmp.${slot}`;
    try {
      writeFileWithRetry(tmpPath, content);
      renameWithRetry(tmpPath, filePath, RENAME_RETRIES);
      return;
    } catch (err) {
      lastErr = err;
      if (
        err &&
        (isWindowsTransientIoError(err) || err.code === 'ENOENT') &&
        offset + 1 < ATOMIC_TMP_SLOTS
      ) {
        sleepMs(10 * (offset + 1));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export function writeJsonAtomic(filePath, payload) {
  const serialized = payload === undefined ? 'null\n' : `${JSON.stringify(payload, null, 2)}\n`;
  atomicWriteFile(filePath, serialized);
}

function inspectLockSlot(slotPath) {
  let raw;
  try {
    raw = readFileSync(slotPath, 'utf-8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return { status: 'missing', holder: null };
    if (isWindowsTransientIoError(err)) return { status: 'busy', holder: null };
    return { status: 'corrupt', holder: null };
  }

  const trimmed = raw.replace(/^\uFEFF/, '').trim();
  if (!trimmed) return { status: 'empty', holder: null };

  try {
    const obj = JSON.parse(trimmed);
    if (!obj || typeof obj !== 'object') return { status: 'corrupt', holder: null };
    const pid = Number(obj.pid);
    const ts = Number(obj.ts);
    const token = typeof obj.token === 'string' ? obj.token : '';
    const abandoned = obj.abandoned === true;
    if (!Number.isInteger(pid) || pid <= 0 || !Number.isFinite(ts)) {
      return { status: 'corrupt', holder: null };
    }
    return { status: 'valid', holder: { pid, ts, token, abandoned } };
  } catch {
    return { status: 'corrupt', holder: null };
  }
}

function isHolderReclaimable(holder, staleMs) {
  if (!holder) return false;
  if (holder.abandoned) return true;
  if (Date.now() - holder.ts > staleMs) return true;
  if (holder.pid !== process.pid && isPidDead(holder.pid)) return true;
  return false;
}

function clearOrMarkAbandonedSlot(slotPath, donePath, token) {
  try {
    renameSync(slotPath, donePath);
    return;
  } catch {
    // Fall back to overwriting with an abandoned expired marker so peers do not wait 30s
  }
  try {
    writeFileSync(
      slotPath,
      `${JSON.stringify({ pid: process.pid, ts: 0, token, abandoned: true })}\n`,
      { encoding: 'utf-8' },
    );
  } catch {
    // best-effort marker overwrite
  }
}

function tryAcquireHeld(heldPath, donePath, token) {
  const payload = JSON.stringify({ pid: process.pid, ts: Date.now(), token }) + '\n';
  let fd;
  try {
    fd = openSync(heldPath, 'wx', 0o600);
  } catch (err) {
    const retryable =
      err &&
      (err.code === 'EEXIST' ||
        (process.platform === 'win32' && isWindowsTransientIoError(err)));
    if (retryable) return { acquired: false, code: err.code };
    throw err;
  }

  try {
    writeSync(fd, payload);
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
    clearOrMarkAbandonedSlot(heldPath, donePath, token);
    throw err;
  }

  closeSync(fd);
  return { acquired: true, code: null };
}

function releaseHeldSync(heldPath, donePath, token) {
  for (let attempt = 0; attempt < RENAME_RETRIES; attempt += 1) {
    const info = inspectLockSlot(heldPath);
    if (info.status === 'missing') return;
    if (info.status === 'busy') {
      sleepMs(15 * (attempt + 1));
      continue;
    }
    if (info.status !== 'valid' || info.holder.token !== token) {
      return;
    }
    try {
      renameSync(heldPath, donePath);
      return;
    } catch (err) {
      if (err && err.code === 'ENOENT') return;
      if (isWindowsTransientIoError(err)) {
        sleepMs(15 * (attempt + 1));
        continue;
      }
      return;
    }
  }
}

async function releaseHeldAsync(heldPath, donePath, token) {
  for (let attempt = 0; attempt < RENAME_RETRIES; attempt += 1) {
    const info = inspectLockSlot(heldPath);
    if (info.status === 'missing') return;
    if (info.status === 'busy') {
      await sleepAsync(15 * (attempt + 1));
      continue;
    }
    if (info.status !== 'valid' || info.holder.token !== token) {
      return;
    }
    try {
      renameSync(heldPath, donePath);
      return;
    } catch (err) {
      if (err && err.code === 'ENOENT') return;
      if (isWindowsTransientIoError(err)) {
        await sleepAsync(15 * (attempt + 1));
        continue;
      }
      return;
    }
  }
}

function clearReclaimSlotSync(reclaimPath, donePath, reclaimToken) {
  for (let attempt = 0; attempt < RENAME_RETRIES; attempt += 1) {
    const info = inspectLockSlot(reclaimPath);
    if (info.status === 'missing') return;
    if (info.status === 'busy') {
      sleepMs(15 * (attempt + 1));
      continue;
    }
    if (info.status === 'valid' && info.holder.token && info.holder.token !== reclaimToken) {
      return;
    }
    try {
      renameSync(reclaimPath, donePath);
      return;
    } catch (err) {
      if (err && err.code === 'ENOENT') return;
      if (isWindowsTransientIoError(err)) {
        sleepMs(15 * (attempt + 1));
        continue;
      }
      return;
    }
  }
}

async function clearReclaimSlotAsync(reclaimPath, donePath, reclaimToken) {
  for (let attempt = 0; attempt < RENAME_RETRIES; attempt += 1) {
    const info = inspectLockSlot(reclaimPath);
    if (info.status === 'missing') return;
    if (info.status === 'busy') {
      await sleepAsync(15 * (attempt + 1));
      continue;
    }
    if (info.status === 'valid' && info.holder.token && info.holder.token !== reclaimToken) {
      return;
    }
    try {
      renameSync(reclaimPath, donePath);
      return;
    } catch (err) {
      if (err && err.code === 'ENOENT') return;
      if (isWindowsTransientIoError(err)) {
        await sleepAsync(15 * (attempt + 1));
        continue;
      }
      return;
    }
  }
}

function checkHeldStaleCandidate(heldPath, effectiveStaleMs, state) {
  const info = inspectLockSlot(heldPath);
  if (info.status === 'missing') {
    state.firstSeenIncompleteHeldAt = 0;
    return { action: 'retry_now', expectedToken: null };
  }
  if (info.status === 'busy') {
    return { action: 'wait', expectedToken: null };
  }
  if (info.status === 'valid') {
    state.firstSeenIncompleteHeldAt = 0;
    if (isHolderReclaimable(info.holder, effectiveStaleMs)) {
      return { action: 'reclaim', expectedToken: info.holder.token };
    }
    return { action: 'wait', expectedToken: null };
  }

  // Empty or corrupt `.held`: wait at least 300ms write grace period for in-flight openSync+writeSync
  const now = Date.now();
  if (!state.firstSeenIncompleteHeldAt) state.firstSeenIncompleteHeldAt = now;
  const st = safeStat(heldPath);
  const agedLocally = now - state.firstSeenIncompleteHeldAt >= EMPTY_LOCK_GRACE_MS;
  const agedOnDisk = Boolean(st && now - st.mtimeMs >= Math.max(EMPTY_LOCK_GRACE_MS, effectiveStaleMs));
  if (agedLocally || agedOnDisk) {
    return { action: 'reclaim', expectedToken: null };
  }
  return { action: 'wait', expectedToken: null };
}

function maybeClearStaleReclaimSlot(reclaimPath, donePath, effectiveStaleMs) {
  const recInfo = inspectLockSlot(reclaimPath);
  if (recInfo.status === 'missing' || recInfo.status === 'busy') return;
  let stale = false;
  if (recInfo.status === 'valid') {
    stale = isHolderReclaimable(recInfo.holder, effectiveStaleMs);
  } else {
    const st = safeStat(reclaimPath);
    if (st && Date.now() - st.mtimeMs >= EMPTY_LOCK_GRACE_MS) {
      stale = true;
    }
  }
  if (stale) {
    try {
      renameSync(reclaimPath, donePath);
    } catch {
      // Another worker already cleared reclaimPath
    }
  }
}

function tryReclaimStaleHeldSync(heldPath, donePath, reclaimPath, expectedToken, effectiveStaleMs) {
  const reclaimToken = `${process.pid}-${Date.now()}-${randomBytes(6).toString('hex')}`;
  let fd;
  try {
    fd = openSync(reclaimPath, 'wx', 0o600);
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      maybeClearStaleReclaimSlot(reclaimPath, donePath, effectiveStaleMs);
      return false;
    }
    if (process.platform === 'win32' && isWindowsTransientIoError(err)) {
      return false;
    }
    throw err;
  }

  try {
    writeSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now(), token: reclaimToken }) + '\n');
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
    clearOrMarkAbandonedSlot(reclaimPath, donePath, reclaimToken);
    throw err;
  }
  closeSync(fd);

  try {
    for (let attempt = 0; attempt < RENAME_RETRIES; attempt += 1) {
      const recheck = inspectLockSlot(heldPath);
      if (recheck.status === 'missing') return true;
      if (recheck.status === 'busy') {
        sleepMs(15 * (attempt + 1));
        continue;
      }
      const sameStaleLock =
        expectedToken !== null
          ? recheck.status === 'valid' && recheck.holder.token === expectedToken
          : recheck.status === 'empty' || recheck.status === 'corrupt';
      if (!sameStaleLock) {
        return false;
      }
      try {
        renameSync(heldPath, donePath);
        return true;
      } catch (err) {
        if (err && err.code === 'ENOENT') return true;
        if (isWindowsTransientIoError(err)) {
          sleepMs(15 * (attempt + 1));
          continue;
        }
        return false;
      }
    }
    return false;
  } finally {
    clearReclaimSlotSync(reclaimPath, donePath, reclaimToken);
  }
}

async function tryReclaimStaleHeldAsync(heldPath, donePath, reclaimPath, expectedToken, effectiveStaleMs) {
  const reclaimToken = `${process.pid}-${Date.now()}-${randomBytes(6).toString('hex')}`;
  let fd;
  try {
    fd = openSync(reclaimPath, 'wx', 0o600);
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      maybeClearStaleReclaimSlot(reclaimPath, donePath, effectiveStaleMs);
      return false;
    }
    if (process.platform === 'win32' && isWindowsTransientIoError(err)) {
      return false;
    }
    throw err;
  }

  try {
    writeSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now(), token: reclaimToken }) + '\n');
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
    clearOrMarkAbandonedSlot(reclaimPath, donePath, reclaimToken);
    throw err;
  }
  closeSync(fd);

  try {
    for (let attempt = 0; attempt < RENAME_RETRIES; attempt += 1) {
      const recheck = inspectLockSlot(heldPath);
      if (recheck.status === 'missing') return true;
      if (recheck.status === 'busy') {
        await sleepAsync(15 * (attempt + 1));
        continue;
      }
      const sameStaleLock =
        expectedToken !== null
          ? recheck.status === 'valid' && recheck.holder.token === expectedToken
          : recheck.status === 'empty' || recheck.status === 'corrupt';
      if (!sameStaleLock) {
        return false;
      }
      try {
        renameSync(heldPath, donePath);
        return true;
      } catch (err) {
        if (err && err.code === 'ENOENT') return true;
        if (isWindowsTransientIoError(err)) {
          await sleepAsync(15 * (attempt + 1));
          continue;
        }
        return false;
      }
    }
    return false;
  } finally {
    await clearReclaimSlotAsync(reclaimPath, donePath, reclaimToken);
  }
}

/**
 * Synchronous cross-process exclusive lock backed by kernel-atomic `openSync(..., 'wx')`
 * (`CREATE_NEW` on Windows / `O_CREAT|O_EXCL` on POSIX) and zero-delete release via
 * `renameSync(.held -> .done)`. Rejects same-process re-entrancy with `ELOCK_REENTRANT`.
 */
export function withLock(lockPath, fn, { staleMs = 30_000, waitMs = 6_000 } = {}) {
  const dir = dirname(lockPath);
  ensureDir(dir);

  const lockKey = canonicalFileKey(lockPath);
  if (activeLocks.has(lockKey)) {
    const err = new Error(
      `Reentrant or concurrent synchronous lock acquisition in same process: ${lockPath}. Use withLockAsync for async callers.`,
    );
    err.code = 'ELOCK_REENTRANT';
    throw err;
  }

  const effectiveStaleMs =
    Number.isFinite(Number(staleMs)) && Number(staleMs) >= 0 ? Number(staleMs) : 30_000;
  const effectiveWaitMs =
    Number.isFinite(Number(waitMs)) && Number(waitMs) >= 0 ? Number(waitMs) : 6_000;

  const heldPath = `${lockPath}.held`;
  const donePath = `${lockPath}.done`;
  const reclaimPath = `${lockPath}.reclaim`;

  const token = `${process.pid}-${Date.now()}-${randomBytes(6).toString('hex')}`;
  const deadline = Date.now() + effectiveWaitMs;
  const staleState = { firstSeenIncompleteHeldAt: 0 };

  let acquired = false;

  do {
    const attempt = tryAcquireHeld(heldPath, donePath, token);
    if (attempt.acquired) {
      acquired = true;
      break;
    }

    if (attempt.code === 'EEXIST') {
      const decision = checkHeldStaleCandidate(heldPath, effectiveStaleMs, staleState);
      if (decision.action === 'retry_now') {
        continue;
      }
      if (decision.action === 'reclaim') {
        const reclaimed = tryReclaimStaleHeldSync(
          heldPath,
          donePath,
          reclaimPath,
          decision.expectedToken,
          effectiveStaleMs,
        );
        if (reclaimed) {
          continue;
        }
      }
    }

    if (Date.now() >= deadline) break;
    sleepMs(15 + Math.floor(Math.random() * 25));
  } while (Date.now() < deadline);

  if (!acquired) {
    const err = new Error(`Lock acquisition timeout: ${lockPath}`);
    err.code = 'ELOCKED';
    throw err;
  }

  activeLocks.add(lockKey);

  let released = false;
  let resolveActivePromise = null;
  let activePromise = null;

  const release = () => {
    if (released) return;
    released = true;
    try {
      releaseHeldSync(heldPath, donePath, token);
    } finally {
      activeLocks.delete(lockKey);
      if (activePromise && activeLockPromises.get(lockKey) === activePromise) {
        activeLockPromises.delete(lockKey);
      }
      if (resolveActivePromise) resolveActivePromise();
    }
  };

  try {
    const result = fn();
    if (result && typeof result.then === 'function') {
      activePromise = new Promise((r) => {
        resolveActivePromise = r;
      });
      activeLockPromises.set(lockKey, activePromise);
      return result.finally(release);
    }
    release();
    return result;
  } catch (err) {
    release();
    throw err;
  }
}

/**
 * Non-blocking asynchronous cross-process exclusive lock.
 * Serializes concurrent callers in the same process via an in-process Promise queue
 * and polls cross-process lock slots with non-blocking timers (`setTimeout`).
 */
export async function withLockAsync(lockPath, fn, { staleMs = 30_000, waitMs = 6_000 } = {}) {
  const dir = dirname(lockPath);
  ensureDir(dir);

  const effectiveStaleMs =
    Number.isFinite(Number(staleMs)) && Number(staleMs) >= 0 ? Number(staleMs) : 30_000;
  const effectiveWaitMs =
    Number.isFinite(Number(waitMs)) && Number(waitMs) >= 0 ? Number(waitMs) : 6_000;

  const lockKey = canonicalFileKey(lockPath);
  const deadline = Date.now() + effectiveWaitMs;

  const prevQueue = asyncLockQueues.get(lockKey) || Promise.resolve();
  let releaseTurn;
  const myTurnDone = new Promise((resolvePromise) => {
    releaseTurn = resolvePromise;
  });
  const nextTail = prevQueue.then(() => myTurnDone);
  asyncLockQueues.set(lockKey, nextTail);
  nextTail.then(() => {
    if (asyncLockQueues.get(lockKey) === nextTail) {
      asyncLockQueues.delete(lockKey);
    }
  });

  const finishTurn = () => {
    releaseTurn();
  };

  const remainingForQueue = Math.max(0, deadline - Date.now());
  const gotQueueTurn = await waitWithTimeout(prevQueue, remainingForQueue);
  if (!gotQueueTurn) {
    finishTurn();
    const err = new Error(`Lock acquisition timeout: ${lockPath}`);
    err.code = 'ELOCKED';
    throw err;
  }

  try {
    const inflightSyncPromise = activeLockPromises.get(lockKey);
    if (inflightSyncPromise) {
      const rem = Math.max(0, deadline - Date.now());
      const done = await waitWithTimeout(inflightSyncPromise, rem);
      if (!done || activeLocks.has(lockKey)) {
        const err = new Error(`Lock acquisition timeout: ${lockPath}`);
        err.code = 'ELOCKED';
        throw err;
      }
    }

    const heldPath = `${lockPath}.held`;
    const donePath = `${lockPath}.done`;
    const reclaimPath = `${lockPath}.reclaim`;

    const token = `${process.pid}-${Date.now()}-${randomBytes(6).toString('hex')}`;
    const staleState = { firstSeenIncompleteHeldAt: 0 };

    let acquired = false;

    do {
      if (!activeLocks.has(lockKey)) {
        const attempt = tryAcquireHeld(heldPath, donePath, token);
        if (attempt.acquired) {
          acquired = true;
          break;
        }

        if (attempt.code === 'EEXIST') {
          const decision = checkHeldStaleCandidate(heldPath, effectiveStaleMs, staleState);
          if (decision.action === 'retry_now') {
            continue;
          }
          if (decision.action === 'reclaim') {
            const reclaimed = await tryReclaimStaleHeldAsync(
              heldPath,
              donePath,
              reclaimPath,
              decision.expectedToken,
              effectiveStaleMs,
            );
            if (reclaimed) {
              continue;
            }
          }
        }
      }

      if (Date.now() >= deadline) break;
      await sleepAsync(15 + Math.floor(Math.random() * 25));
    } while (Date.now() < deadline);

    if (!acquired) {
      const err = new Error(`Lock acquisition timeout: ${lockPath}`);
      err.code = 'ELOCKED';
      throw err;
    }

    activeLocks.add(lockKey);
    try {
      return await fn();
    } finally {
      try {
        await releaseHeldAsync(heldPath, donePath, token);
      } finally {
        activeLocks.delete(lockKey);
      }
    }
  } finally {
    finishTurn();
  }
}

/**
 * Read and parse a JSON payload from stdin (or an injectable readable stream)
 * with byte-cap and timeout protection. Fail-open returns `fallback`.
 *
 * @param {{ stream?: NodeJS.ReadableStream, maxBytes?: number, timeoutMs?: number, fallback?: unknown }} [options]
 * @returns {Promise<any>}
 */
export function readStdinJson({
  stream = process.stdin,
  maxBytes = DEFAULT_STDIN_MAX_BYTES,
  timeoutMs = DEFAULT_STDIN_TIMEOUT_MS,
  fallback = null,
} = {}) {
  if (!stream || (stream === process.stdin && process.stdin.isTTY)) {
    return Promise.resolve(fallback);
  }
  if (stream.readableEnded) {
    return Promise.resolve(fallback);
  }

  const byteLimit =
    Number.isFinite(Number(maxBytes)) && Number(maxBytes) > 0
      ? Math.floor(Number(maxBytes))
      : DEFAULT_STDIN_MAX_BYTES;
  const effectiveTimeout =
    Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0
      ? Math.floor(Number(timeoutMs))
      : DEFAULT_STDIN_TIMEOUT_MS;

  return new Promise((resolvePromise) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      stream.removeListener('data', onData);
      stream.removeListener('end', onEnd);
      stream.removeListener('error', onError);
    };

    const finish = (value) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(value);
    };

    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      totalBytes += buf.length;
      if (totalBytes > byteLimit) {
        finish(fallback);
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (chunks.length === 0) {
        finish(fallback);
        return;
      }
      try {
        const text = Buffer.concat(chunks, totalBytes)
          .toString('utf8')
          .replace(/^\uFEFF/, '')
          .trim();
        if (!text) {
          finish(fallback);
          return;
        }
        finish(JSON.parse(text));
      } catch {
        finish(fallback);
      }
    };

    const onError = () => {
      finish(fallback);
    };

    const timer = setTimeout(() => {
      finish(fallback);
    }, effectiveTimeout);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('error', onError);
    if (typeof stream.resume === 'function') {
      stream.resume();
    }
  });
}

export function isSafeKey(key) {
  if (typeof key !== 'string') return false;
  const cleaned = key.trim();
  if (!cleaned) return false;
  if (FORBIDDEN_KEYS.has(cleaned)) return false;
  if (key.includes('\0')) return false;
  return true;
}

export function toSafeMap(obj) {
  const map = Object.create(null);
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return map;
  }
  for (const [k, v] of Object.entries(obj)) {
    if (!isSafeKey(k)) continue;
    map[k] = v;
  }
  return map;
}

export function truncateText(text, maxLen = 120) {
  if (text === null || text === undefined) return '';
  const normalized = String(text).replace(/\s+/g, ' ').trim();
  if (!normalized) return '';
  const limit = Number.isFinite(Number(maxLen)) && Number(maxLen) > 0 ? Math.floor(Number(maxLen)) : 120;
  if (normalized.length <= limit) return normalized;
  if (limit <= 1) return '\u2026';
  let cut = normalized.slice(0, limit - 1);
  const lastCode = cut.charCodeAt(cut.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cut = cut.slice(0, -1);
  }
  return `${cut.trimEnd()}\u2026`;
}

function isWideCodePoint(cp) {
  return (
    (cp >= 0x1100 && cp <= 0x115f) ||
    cp === 0x2329 ||
    cp === 0x232a ||
    (cp >= 0x2e80 && cp <= 0x303e) ||
    (cp >= 0x3040 && cp <= 0xa4cf) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe10 && cp <= 0xfe19) ||
    (cp >= 0xfe30 && cp <= 0xfe6f) ||
    (cp >= 0xff01 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x1f300 && cp <= 0x1faff) ||
    (cp >= 0x20000 && cp <= 0x3fffd)
  );
}

function charVisualWidth(ch) {
  const cp = ch.codePointAt(0);
  if (cp === undefined) return 0;
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) return 0;
  if ((cp >= 0x200b && cp <= 0x200f) || cp === 0xfe0e || cp === 0xfe0f || cp === 0xfeff) return 0;
  if (ZERO_WIDTH_MARK_RE.test(ch)) return 0;
  return isWideCodePoint(cp) ? 2 : 1;
}

export function truncateVisual(text, maxCols = 30) {
  if (text === null || text === undefined) return '';
  const normalized = String(text).replace(/\s+/g, ' ').trim();
  if (!normalized) return '';
  const limit = Number.isFinite(Number(maxCols)) && Number(maxCols) > 0 ? Math.floor(Number(maxCols)) : 30;

  let totalCols = 0;
  for (const ch of normalized) {
    totalCols += charVisualWidth(ch);
  }
  if (totalCols <= limit) return normalized;
  if (limit <= 1) return '\u2026';

  const budget = limit - 1;
  let usedCols = 0;
  let out = '';
  for (const ch of normalized) {
    const w = charVisualWidth(ch);
    if (usedCols + w > budget) break;
    out += ch;
    usedCols += w;
  }
  return `${out.trimEnd()}\u2026`;
}

export function estimateTokens(text) {
  if (text === null || text === undefined) return 0;
  const str = String(text);
  if (!str) return 0;

  let asciiCount = 0;
  let nonAsciiCount = 0;
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code <= 0x7f) {
      asciiCount += 1;
    } else {
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          i += 1;
        }
      }
      nonAsciiCount += 1;
    }
  }

  return Math.ceil(asciiCount / 4 + nonAsciiCount / 1.5);
}

function safeDecodePercent(input) {
  try {
    return decodeURIComponent(input);
  } catch {
    return input.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        return seq;
      }
    });
  }
}

export function fileUriToPath(uri) {
  if (typeof uri !== 'string') return '';
  const trimmed = uri.trim();
  if (!/^file:\/\//i.test(trimmed)) return uri;

  let rest = trimmed.slice(7);
  const cutIdx = rest.search(/[?#]/);
  if (cutIdx !== -1) rest = rest.slice(0, cutIdx);

  let host = '';
  if (!rest.startsWith('/')) {
    const slashIdx = rest.indexOf('/');
    if (slashIdx === -1) {
      host = rest;
      rest = '';
    } else {
      host = rest.slice(0, slashIdx);
      rest = rest.slice(slashIdx);
    }
    if (host.toLowerCase() === 'localhost') {
      host = '';
    }
  }

  const decoded = safeDecodePercent(rest);

  if (!host && /^\/[a-zA-Z]:(?:[\\/]|$)/.test(decoded)) {
    let winPath = decoded.slice(1);
    if (winPath.length === 2) winPath += '/';
    return process.platform === 'win32' ? winPath.replace(/\//g, '\\') : winPath;
  }

  if (host) {
    const decodedHost = safeDecodePercent(host);
    if (process.platform === 'win32') {
      return `\\\\${decodedHost}${decoded.replace(/\//g, '\\')}`;
    }
    return `//${decodedHost}${decoded}`;
  }

  return decoded;
}

export function slugify(text, maxLen = 40) {
  const limit = Number.isFinite(Number(maxLen)) && Number(maxLen) > 0 ? Math.floor(Number(maxLen)) : 40;
  let slug = String(text ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (slug.length > limit) {
    slug = slug.slice(0, limit).replace(/-+$/g, '');
  }
  return slug || 'session';
}

function isNonEmptyString(val) {
  return typeof val === 'string' && val.trim().length > 0;
}

function isSessionStartHookContent(content) {
  if (!content) return false;
  return /injected by a SessionStart hook/i.test(content) || /\bSessionStart hook\b/i.test(content);
}

function extractSystemMessageSender(text) {
  if (typeof text !== 'string' || !text) return '';
  const m = /\bsender=([^\s"'\\}\],;]+)/i.exec(text);
  return m ? m[1].trim() : '';
}

function isIgnoredAsyncCallbackSender(senderVal, selfIds) {
  if (!senderVal) return false;
  const lower = senderVal.toLowerCase();
  if (lower === 'self' || lower.startsWith('self/')) return true;
  if (selfIds.has(lower)) return true;
  for (const id of selfIds) {
    if (lower.startsWith(`${id}/`)) return true;
  }
  if (lower === 'task' || /^task[-_:]/i.test(lower)) return true;
  if (/\/task(?:[-_:\d]|$)/i.test(lower)) return true;
  return false;
}

export function isLikelySubagent(payload) {
  if (!payload || typeof payload !== 'object') return false;

  if (payload.isSubagent === true || payload.is_subagent === true) return true;
  if (isNonEmptyString(payload.parentConversationId) || isNonEmptyString(payload.parent_conversation_id)) {
    return true;
  }
  if (Number(payload.nestingDepth) > 0 || Number(payload.nesting_depth) > 0) {
    return true;
  }

  const transcriptPath = isNonEmptyString(payload.transcriptPath)
    ? payload.transcriptPath.trim()
    : isNonEmptyString(payload.transcript_path)
      ? payload.transcript_path.trim()
      : '';

  if (!transcriptPath) return false;

  const selfIds = new Set();
  for (const key of [
    'conversationId',
    'conversation_id',
    'sessionId',
    'session_id',
    'selfConversationId',
  ]) {
    if (isNonEmptyString(payload[key])) {
      selfIds.add(payload[key].trim().toLowerCase());
    }
  }

  let fd;
  try {
    const st = safeStat(transcriptPath);
    if (!st || !st.isFile() || st.size === 0) return false;

    const toRead = Math.min(st.size, SUBAGENT_HEAD_BYTES);
    const buf = Buffer.allocUnsafe(toRead);
    fd = openSync(transcriptPath, 'r');
    const bytesRead = readSync(fd, buf, 0, toRead, 0);
    if (bytesRead <= 0) return false;

    const head = buf.subarray(0, bytesRead).toString('utf8');
    const lines = head.split(/\r?\n/);

    let hasUserInput = false;
    let hasSubagentSystemMsg = false;

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;

      try {
        const entry = JSON.parse(line);
        if (!entry || typeof entry !== 'object') continue;
        if (entry.type === 'USER_INPUT') {
          hasUserInput = true;
          break;
        }
        if (entry.type === 'SYSTEM_MESSAGE') {
          const content = typeof entry.content === 'string' ? entry.content : '';
          if (content.includes('sender=')) {
            const senderVal = extractSystemMessageSender(content);
            if (senderVal && !isIgnoredAsyncCallbackSender(senderVal, selfIds)) {
              hasSubagentSystemMsg = true;
            }
          } else if (content.trim().length > 0 && !isSessionStartHookContent(content)) {
            hasSubagentSystemMsg = true;
          }
        }
      } catch {
        // Fallback for a line truncated at the 512 KB boundary
        if (/"type"\s*:\s*"USER_INPUT"/.test(line)) {
          hasUserInput = true;
          break;
        }
        if (/"type"\s*:\s*"SYSTEM_MESSAGE"/.test(line)) {
          if (line.includes('sender=')) {
            const senderVal = extractSystemMessageSender(line);
            if (senderVal && !isIgnoredAsyncCallbackSender(senderVal, selfIds)) {
              hasSubagentSystemMsg = true;
            }
          } else if (/"content"\s*:\s*"[^"]+/.test(line) && !isSessionStartHookContent(line)) {
            hasSubagentSystemMsg = true;
          }
        }
      }
    }

    if (hasUserInput) return false;
    return hasSubagentSystemMsg;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}
