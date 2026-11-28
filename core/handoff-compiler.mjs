import { join } from 'node:path';
import {
  computeWorkspaceHash,
  createCanonicalTurn,
  normalizeErrorSignature,
  trimUtf8Bytes,
} from './canonical-ir.mjs';
import { readRecentLogs } from './fold-engine.mjs';
import {
  computeShortHash,
  estimateTokens,
  isLikelySubagent,
  isSafeKey,
  nowIso,
  truncateText,
} from './fs-utils.mjs';
import { collectGitAnchorSync, getWorkspaceDirtyStateSync } from './git-anchor.mjs';
import { redactSensitive } from './redact.mjs';
import { listHumanInvariants } from './rot-probes.mjs';
import {
  consumePendingHandoff,
  peekPendingHandoff,
  updateRuntimeState,
  writePendingHandoff,
} from './state-store.mjs';

export const DEFAULT_TOKEN_BUDGET = 6000;
export const HARD_MAX_TOKEN_BUDGET = 8000;
export const HARD_MAX_BYTES = 32 * 1024;
export const DEFAULT_PENDING_HANDOFF_TTL_MS = 10 * 60 * 1000;

const RECENT_TURNS_KEEP = 3;
const MAX_DEAD_ENDS = 16;
const MAX_FAIL_SLOTS_TRACEBACK = 8;

const SECTION_SHARES = Object.freeze({
  invariants: 0.16,
  groundTruth: 0.22,
  deadEnds: 0.24,
  recentTurns: 0.26,
  traceback: 0.12,
});

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toNonNegInt(value, fallback = 0) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.floor(num);
}

function createRedactor() {
  let totalCount = 0;
  return {
    scrub(text) {
      const str = typeof text === 'string' ? text : String(text ?? '');
      if (!str) return '';
      const res = redactSensitive(str, { enabled: true });
      totalCount += res.count;
      return res.text;
    },
    getCount() {
      return totalCount;
    },
  };
}

function cleanSingleLine(redactor, text, maxLen = 180) {
  const scrubbed = redactor.scrub(String(text ?? '')).replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  if (!scrubbed) return '';
  return scrubbed.length <= maxLen ? scrubbed : truncateText(scrubbed, maxLen);
}

function enforceHardHandoffBudget(rawText, maxTokens, maxBytes, redactor = null) {
  const safeMaxBytes = Math.max(64, Math.floor(Number(maxBytes) || HARD_MAX_BYTES));
  const safeMaxTokens = Math.max(16, Math.floor(Number(maxTokens) || HARD_MAX_TOKEN_BUDGET));
  const suffix = safeMaxBytes > 96 ? '\n... [handoff trimmed to hard cap]' : '';

  const scrub = (s) => (redactor ? redactor.scrub(s) : redactSensitive(s, { enabled: true }).text);

  // Always redact BEFORE hard trimming so longer `[REDACTED:...]` placeholders cannot overflow the cap
  let text = scrub(String(rawText ?? ''));
  let truncated = false;

  const trimPass = () => {
    if (Buffer.byteLength(text, 'utf8') > safeMaxBytes) {
      text = trimUtf8Bytes(text, safeMaxBytes, suffix);
      truncated = true;
    }
    let guard = 0;
    while ((estimateTokens(text) > safeMaxTokens || Buffer.byteLength(text, 'utf8') > safeMaxBytes) && guard < 16) {
      guard += 1;
      const curBytes = Buffer.byteLength(text, 'utf8');
      const curTokens = estimateTokens(text);
      let nextBytes = curBytes;
      if (curBytes > safeMaxBytes) {
        nextBytes = safeMaxBytes;
      } else if (curTokens > safeMaxTokens) {
        const ratio = safeMaxTokens / Math.max(1, curTokens);
        nextBytes = Math.min(curBytes - 1, Math.max(32, Math.floor(curBytes * ratio * 0.92)));
      }
      if (nextBytes >= curBytes) nextBytes = Math.max(0, curBytes - Math.max(16, Math.floor(curBytes * 0.1)));
      text = trimUtf8Bytes(text, nextBytes, nextBytes > 96 ? suffix : '');
      truncated = true;
      if (nextBytes === 0) break;
    }
  };

  trimPass();

  // Non-expanding post-trim redaction verification (guards against any boundary-split pattern)
  const verified = scrub(text);
  if (verified !== text) {
    text = verified;
    trimPass();
  }

  return { text, truncated };
}

function buildGateBannerText(inheritedGateState, redactor = null) {
  if (!inheritedGateState?.unverified || !Array.isArray(inheritedGateState.editedFiles) || inheritedGateState.editedFiles.length === 0) {
    return '';
  }
  const fpRaw = safeStr(inheritedGateState.dirtyFingerprint) || 'pending';
  const fp = redactor ? cleanSingleLine(redactor, fpRaw, 64) : fpRaw.slice(0, 64);
  return `[Inherited Verification Gate] ${inheritedGateState.editedFiles.length} modified file(s) remain UNVERIFIED/STALE across fork (dirtyFingerprint=${fp}). Run full verification before claiming completion.`;
}

function buildBoundedInjectionBlock({
  id = '',
  sourceSessionId = '',
  markdown = '',
  gateBanner = '',
  maxTokens = HARD_MAX_TOKEN_BUDGET,
  maxBytes = HARD_MAX_BYTES,
}) {
  const redactor = createRedactor();
  const safeId = cleanSingleLine(redactor, id || 'handoff', 64) || 'handoff';
  const safeFrom = cleanSingleLine(redactor, sourceSessionId || 'previous-session', 128) || 'previous-session';
  const openTag = `[SoberLoop Clean Relay v2 | id=${safeId} | from=${safeFrom}]`;
  const closeTag = '[/SoberLoop Clean Relay v2]';
  const cleanBanner = gateBanner ? cleanSingleLine(redactor, gateBanner, 480) : '';

  const assembleBlock = (body) =>
    [openTag, body, cleanBanner, closeTag].filter(Boolean).join('\n');

  const shellOnly = assembleBlock('');
  const overheadBytes = Buffer.byteLength(shellOnly, 'utf8') + 2;
  const overheadTokens = estimateTokens(shellOnly) + 4;

  let bodyByteCap = Math.max(64, maxBytes - overheadBytes);
  let bodyTokenCap = Math.max(16, maxTokens - overheadTokens);

  let bodyRes = enforceHardHandoffBudget(markdown, bodyTokenCap, bodyByteCap, redactor);
  let body = bodyRes.text;
  let injectionBlock = assembleBlock(body);

  let guard = 0;
  while (
    (Buffer.byteLength(injectionBlock, 'utf8') > maxBytes || estimateTokens(injectionBlock) > maxTokens) &&
    guard < 16
  ) {
    guard += 1;
    const totalBytes = Buffer.byteLength(injectionBlock, 'utf8');
    const totalTokens = estimateTokens(injectionBlock);
    if (totalBytes > maxBytes) {
      const excess = totalBytes - maxBytes;
      bodyByteCap = Math.max(0, Buffer.byteLength(body, 'utf8') - excess - 8);
    }
    if (totalTokens > maxTokens) {
      const ratio = maxTokens / Math.max(1, totalTokens);
      bodyTokenCap = Math.max(0, Math.floor(bodyTokenCap * ratio * 0.9));
      bodyByteCap = Math.min(bodyByteCap, Math.max(0, Math.floor(Buffer.byteLength(body, 'utf8') * ratio * 0.9)));
    }
    if (bodyByteCap <= 0 || bodyTokenCap <= 0) {
      body = '';
      injectionBlock = assembleBlock('');
      break;
    }
    bodyRes = enforceHardHandoffBudget(body, bodyTokenCap, bodyByteCap, redactor);
    body = bodyRes.text;
    injectionBlock = assembleBlock(body);
  }

  if (Buffer.byteLength(injectionBlock, 'utf8') > maxBytes) {
    injectionBlock = trimUtf8Bytes(injectionBlock, maxBytes, '');
  }

  return {
    injectionBlock,
    markdown: body,
    bytes: Buffer.byteLength(injectionBlock, 'utf8'),
    estimatedTokens: estimateTokens(injectionBlock),
  };
}

function clampSectionToBudget(heading, body, maxTokens, maxBytes) {
  const head = `${heading}\n`;
  const full = `${head}${body.trim() || '(none)'}`;
  const targetBytes = Math.min(maxBytes, Math.max(160, Math.floor(maxTokens * 3.6)));

  let current = full;
  let truncated = false;
  if (Buffer.byteLength(current, 'utf8') > targetBytes) {
    current = trimUtf8Bytes(current, targetBytes, '\n... [section trimmed to budget]');
    truncated = true;
  }

  let guard = 0;
  while (estimateTokens(current) > maxTokens && guard < 8) {
    guard += 1;
    const ratio = maxTokens / Math.max(1, estimateTokens(current));
    const nextBytes = Math.max(
      Buffer.byteLength(head, 'utf8') + 64,
      Math.floor(Buffer.byteLength(current, 'utf8') * ratio * 0.92),
    );
    current = trimUtf8Bytes(current, nextBytes, '\n... [section trimmed to budget]');
    truncated = true;
  }

  return {
    text: current,
    tokens: estimateTokens(current),
    bytes: Buffer.byteLength(current, 'utf8'),
    truncated,
  };
}

function normalizeInputTurns(rawTurns) {
  if (!Array.isArray(rawTurns)) return [];
  const out = [];
  for (let i = 0; i < rawTurns.length; i += 1) {
    const raw = rawTurns[i];
    if (!raw || typeof raw !== 'object') continue;
    const idx = Number.isFinite(Number(raw.index)) ? Math.floor(Number(raw.index)) : i + 1;
    const hasCanonical =
      raw.userText !== undefined || raw.assistantText !== undefined || Array.isArray(raw.toolCalls);
    if (hasCanonical) {
      const canonical = createCanonicalTurn({ ...raw, index: idx });
      // Preserve raw error flags from caller toolCalls that createCanonicalToolCall may normalize
      const rawCalls = Array.isArray(raw.toolCalls) ? raw.toolCalls : [];
      canonical.rawToolCalls = rawCalls;
      out.push(canonical);
    } else {
      const role = safeStr(raw.role).toLowerCase();
      const body = safeStr(raw.content || raw.text || raw.message || '');
      const canonical = createCanonicalTurn({
        index: idx,
        turnId: safeStr(raw.turnId || raw.id) || `turn-${idx}`,
        role: role || 'mixed',
        userText: role === 'user' ? body : '',
        assistantText: role === 'assistant' ? body : role === 'user' ? '' : body,
        toolCalls: Array.isArray(raw.toolCalls) ? raw.toolCalls : [],
        filesModified: Array.isArray(raw.filesModified) ? raw.filesModified : [],
        createdAt: safeStr(raw.createdAt || raw.ts || raw.timestamp),
      });
      canonical.rawToolCalls = Array.isArray(raw.toolCalls) ? raw.toolCalls : [];
      out.push(canonical);
    }
  }
  return out;
}

function extractFailureRangesLabel(entry) {
  const ranges = Array.isArray(entry?.failureRanges) ? entry.failureRanges : [];
  if (ranges.length === 0) return '';
  const labels = ranges
    .slice(0, 3)
    .map((r) => {
      if (typeof r === 'string') return r;
      if (r && typeof r.range === 'string' && r.range) return r.range;
      if (r && Number.isFinite(r.startLine)) {
        return r.endLine && r.endLine !== r.startLine ? `L${r.startLine}-L${r.endLine}` : `L${r.startLine}`;
      }
      return '';
    })
    .filter(Boolean);
  return labels.length > 0 ? `[${labels.join(', ')}]` : '';
}

function deriveFileReceipts(input, dirtyState, convState) {
  const explicit = input?.fileReceipts || input?.verificationReceipts;
  const receipts = [];
  const seen = new Set();

  if (Array.isArray(explicit)) {
    for (const item of explicit) {
      if (!item || typeof item !== 'object') continue;
      const p = safeStr(item.file || item.path);
      if (!p) continue;
      const statusRaw = safeStr(item.status).toUpperCase();
      const status =
        statusRaw === 'FRESH' || statusRaw === 'STALE' || statusRaw === 'UNVERIFIED'
          ? statusRaw
          : 'UNVERIFIED';
      const key = p.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      receipts.push({
        file: p,
        status,
        lastCommand: safeStr(item.lastCommand || item.command),
      });
    }
  }

  const conv = convState && typeof convState === 'object' ? convState : {};
  const dirtyFp = safeStr(dirtyState?.dirtyFingerprint || input?.dirtyFingerprint);
  const lastVerifiedFp = safeStr(conv.lastVerifiedFingerprint);
  const lastWriteSeq = toNonNegInt(conv.lastWriteSeq, 0);
  const lastValidTestSeq = toNonNegInt(conv.lastValidTestSeq, 0);

  let derivedStatus = 'UNVERIFIED';
  if (lastVerifiedFp) {
    if ((!dirtyFp || dirtyFp === lastVerifiedFp) && lastValidTestSeq >= lastWriteSeq) {
      derivedStatus = 'FRESH';
    } else {
      derivedStatus = 'STALE';
    }
  } else if (lastValidTestSeq > 0 && lastValidTestSeq >= lastWriteSeq) {
    derivedStatus = 'FRESH';
  } else if (lastValidTestSeq > 0 && lastWriteSeq > lastValidTestSeq) {
    derivedStatus = 'STALE';
  }

  const candidateFiles = [
    ...(Array.isArray(dirtyState?.dirtyFiles) ? dirtyState.dirtyFiles : []),
    ...(Array.isArray(dirtyState?.untrackedFiles) ? dirtyState.untrackedFiles : []),
    ...(Array.isArray(conv.editedFiles) ? conv.editedFiles : []),
    ...(Array.isArray(input?.editedFiles) ? input.editedFiles : []),
  ];

  for (const rawFile of candidateFiles) {
    const p = safeStr(rawFile).replace(/\\/g, '/');
    if (!p) continue;
    const key = p.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    receipts.push({
      file: p,
      status: derivedStatus,
      lastCommand: safeStr(conv.lastVerifiedCommand),
    });
  }

  return {
    receipts: receipts.slice(0, 40),
    overallStatus: receipts.length === 0 ? 'CLEAN' : derivedStatus,
    dirtyFingerprint: dirtyFp,
    lastVerifiedFingerprint: lastVerifiedFp,
    lastVerifiedCommand: safeStr(conv.lastVerifiedCommand),
    lastVerifiedAt: safeStr(conv.lastVerifiedAt),
    lastWriteSeq,
    lastValidTestSeq,
  };
}

function collectDeadEnds(input, normalizedTurns, failLogEntries, redactor) {
  const byKey = new Map();
  const failedTurnIndices = new Set();

  const recordDeadEnd = (item) => {
    const command = cleanSingleLine(redactor, item.command || item.tool || '(unknown command)', 140);
    const rawErr = safeStr(item.errorSummary || item.errorText || item.summary || item.stderr || item.output || '');
    const firstErrorLines = rawErr
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 2)
      .join(' | ');
    const summary = cleanSingleLine(redactor, firstErrorLines || 'Command exited non-zero', 200);
    const exitCode =
      item.exitCode !== undefined && item.exitCode !== null && Number.isFinite(Number(item.exitCode))
        ? Math.trunc(Number(item.exitCode))
        : 1;
    const sig =
      safeStr(item.errorSignature || item.sig) ||
      normalizeErrorSignature(rawErr || summary || command);

    const slotFile = safeStr(item.slotFile || (item.slotId ? `${item.slotId}.txt` : ''));
    const logPath = safeStr(item.logPath);
    const rangeLabel = safeStr(item.rangeLabel) || extractFailureRangesLabel(item);
    const turnIndex = Number.isFinite(Number(item.turnIndex)) ? Math.floor(Number(item.turnIndex)) : null;
    if (turnIndex !== null) failedTurnIndices.add(turnIndex);

    const dedupeKey = `${command.toLowerCase()}|${sig || summary.toLowerCase().slice(0, 48)}`;
    const prev = byKey.get(dedupeKey);
    if (prev) {
      prev.count += Math.max(1, toNonNegInt(item.count, 1));
      if (slotFile && !prev.slotFile) prev.slotFile = slotFile;
      if (logPath && !prev.logPath) prev.logPath = logPath;
      if (rangeLabel && !prev.rangeLabel) prev.rangeLabel = rangeLabel;
      if (turnIndex !== null) prev.turnIndex = turnIndex;
      return;
    }

    byKey.set(dedupeKey, {
      command,
      exitCode,
      signature: sig,
      summary,
      slotFile,
      logPath: logPath ? redactor.scrub(logPath) : '',
      rangeLabel,
      turnIndex,
      count: Math.max(1, toNonNegInt(item.count, 1)),
    });
  };

  // 1. Harvest ALL failed tool calls across ALL turns (reversing old ContextRelay failure-dropping flaw)
  for (const turn of normalizedTurns) {
    const rawCalls = Array.isArray(turn.rawToolCalls) && turn.rawToolCalls.length > 0
      ? turn.rawToolCalls
      : turn.toolCalls || [];
    for (const tc of rawCalls) {
      if (!tc || typeof tc !== 'object') continue;
      const exitCode =
        tc.exitCode !== undefined && tc.exitCode !== null && Number.isFinite(Number(tc.exitCode))
          ? Math.trunc(Number(tc.exitCode))
          : null;
      const isFailure =
        tc.isError === true ||
        safeStr(tc.status).toLowerCase() === 'error' ||
        (exitCode !== null && exitCode !== 0);
      if (!isFailure) continue;
      recordDeadEnd({
        command: tc.command || tc.tool || tc.name,
        exitCode: exitCode !== null ? exitCode : 1,
        errorSignature: tc.errorSignature || tc.sig,
        errorSummary: tc.errorSummary || tc.errorText || tc.stderr || tc.summary || tc.output,
        slotId: tc.slotId,
        slotFile: tc.slotFile,
        logPath: tc.logPath,
        failureRanges: tc.failureRanges,
        rangeLabel: tc.rangeLabel,
        turnIndex: turn.index,
      });
    }
  }

  // 2. Harvest explicitly supplied deadEnds / failedCommands
  const explicitDeadEnds = [
    ...(Array.isArray(input?.deadEnds) ? input.deadEnds : []),
    ...(Array.isArray(input?.failedCommands) ? input.failedCommands : []),
    ...(Array.isArray(input?.failures) ? input.failures : []),
  ];
  for (const item of explicitDeadEnds) {
    if (!item || typeof item !== 'object') continue;
    recordDeadEnd(item);
  }

  // 3. Harvest 64-slot archive fail-XX.txt records (never evicted by normal logs)
  for (const logEntry of failLogEntries) {
    if (!logEntry || typeof logEntry !== 'object') continue;
    const matched = Array.from(byKey.values()).find(
      (d) =>
        d.command &&
        logEntry.command &&
        d.command.toLowerCase() === cleanSingleLine(redactor, logEntry.command, 140).toLowerCase(),
    );
    const rangeLabel = extractFailureRangesLabel(logEntry);
    const slotFile = logEntry.slotId ? `${logEntry.slotId}.txt` : '';
    if (matched) {
      if (!matched.slotFile && slotFile) matched.slotFile = slotFile;
      if (!matched.logPath && logEntry.logPath) matched.logPath = redactor.scrub(logEntry.logPath);
      if (!matched.rangeLabel && rangeLabel) matched.rangeLabel = rangeLabel;
    } else {
      recordDeadEnd({
        command: logEntry.command || logEntry.tool || '(archived failure)',
        exitCode: logEntry.exitCode ?? 1,
        errorSummary: `Archived failure (${logEntry.rawLines || 0} lines, ${logEntry.category || 'generic'})`,
        slotId: logEntry.slotId,
        logPath: logEntry.logPath,
        failureRanges: logEntry.failureRanges,
      });
    }
  }

  // 4. Harvest any remaining repeated error signatures from convState.errorHistory
  const errHist = Array.isArray(input?.convState?.errorHistory) ? input.convState.errorHistory : [];
  for (const eh of errHist) {
    if (!eh || typeof eh !== 'object') continue;
    const sig = safeStr(eh.sig);
    const already = Array.from(byKey.values()).some((d) => sig && d.signature === sig);
    if (!already && (eh.sample || sig)) {
      recordDeadEnd({
        command: eh.tool || '(error history)',
        exitCode: 1,
        errorSignature: sig,
        errorSummary: eh.sample || `Error signature ${sig}`,
        count: eh.count || 1,
      });
    }
  }

  return {
    items: Array.from(byKey.values()).slice(-MAX_DEAD_ENDS),
    failedTurnIndices: Array.from(failedTurnIndices).sort((a, b) => a - b),
  };
}

function buildSection1Invariants(ledger, redactor, tokenBudget, byteBudget) {
  const lines = [];
  if (ledger && ledger.version > 0) {
    lines.push(`Ledger Version: v${ledger.version} (Active: ${ledger.items.length}, Superseded/Retired: ${ledger.superseded.length})`);
    if (ledger.items.length > 0) {
      lines.push('Active Pinned Rules (Authoritative — Human-Owned):');
      for (const item of ledger.items) {
        lines.push(`- [${item.id}] ${cleanSingleLine(redactor, item.text, 240)}`);
      }
    } else {
      lines.push('Active Pinned Rules: (none)');
    }
    if (ledger.superseded.length > 0) {
      lines.push('Superseded / Retired Rules (DO NOT RESURRECT):');
      for (const old of ledger.superseded.slice(-10)) {
        const tag =
          old.status === 'retired'
            ? `RETIRED ${old.id}`
            : `SUPERSEDED ${old.id} -> ${old.replacedById || 'replaced'}`;
        lines.push(`- [${tag}] ${cleanSingleLine(redactor, old.text, 160)}`);
      }
    }
  } else {
    lines.push('No workspace-pinned invariants recorded yet. Use `/pin <rule>` to pin durable constraints.');
  }

  const clamped = clampSectionToBudget(
    '## 1. Active Pinned Invariants & Superseded Rules',
    lines.join('\n'),
    tokenBudget,
    byteBudget,
  );
  return {
    ...clamped,
    version: ledger?.version || 0,
    activeCount: ledger?.items?.length || 0,
    supersededCount: ledger?.superseded?.length || 0,
  };
}

function buildSection2GroundTruth(gitAnchor, receiptInfo, workspaceStateHash, redactor, tokenBudget, byteBudget) {
  const lines = [];
  if (gitAnchor && gitAnchor.isGitRepo) {
    lines.push(
      `Git Repo: branch=${cleanSingleLine(redactor, gitAnchor.branch || 'detached', 64)} | HEAD=${cleanSingleLine(redactor, gitAnchor.headSha || 'unborn', 24)} | dirty=${gitAnchor.dirtyCount || 0} | untracked=${gitAnchor.untrackedCount || 0}`,
    );
    if (gitAnchor.headSubject) {
      lines.push(`HEAD Subject: ${cleanSingleLine(redactor, gitAnchor.headSubject, 140)}`);
    }
  } else {
    lines.push('Git Repo: not a Git repository (using runtime edit tracking only).');
  }

  lines.push(
    `WorkspaceStateHash: ${workspaceStateHash || 'n/a'} | DirtyFingerprint: ${receiptInfo.dirtyFingerprint || 'clean'} | OverallVerification: ${receiptInfo.overallStatus}`,
  );
  if (receiptInfo.lastVerifiedCommand) {
    lines.push(
      `Last Verified Command: \`${cleanSingleLine(redactor, receiptInfo.lastVerifiedCommand, 140)}\` (at ${receiptInfo.lastVerifiedAt || 'unknown'}, fp=${receiptInfo.lastVerifiedFingerprint || 'none'})`,
    );
  } else {
    lines.push('Last Verified Command: (none passed for current edits)');
  }

  if (receiptInfo.receipts.length > 0) {
    lines.push('Modified File Verification Receipts:');
    for (const r of receiptInfo.receipts.slice(0, 20)) {
      lines.push(`- [${r.status}] ${cleanSingleLine(redactor, r.file, 140)}`);
    }
    if (receiptInfo.receipts.length > 20) {
      lines.push(`- ... (${receiptInfo.receipts.length - 20} additional modified files omitted)`);
    }
  }

  if (gitAnchor?.statusShort) {
    const statusLines = redactor.scrub(gitAnchor.statusShort).split(/\r?\n/).slice(0, 15);
    lines.push('Focused Git Status:');
    lines.push('```text');
    lines.push(...statusLines);
    lines.push('```');
  }

  if (gitAnchor?.diffStat) {
    const statLines = redactor.scrub(gitAnchor.diffStat).split(/\r?\n/).slice(0, 12);
    lines.push('Diff Stat:');
    lines.push('```text');
    lines.push(...statLines);
    lines.push('```');
  }

  const clamped = clampSectionToBudget(
    '## 2. Workspace Ground Truth & Verification Receipts',
    lines.join('\n'),
    tokenBudget,
    byteBudget,
  );
  return {
    ...clamped,
    isGitRepo: Boolean(gitAnchor?.isGitRepo),
    dirtyFingerprint: receiptInfo.dirtyFingerprint,
    fileReceipts: receiptInfo.receipts,
  };
}

function buildSection3DeadEnds(deadEndsInfo, redactor, tokenBudget, byteBudget) {
  const lines = [];
  if (deadEndsInfo.items.length === 0) {
    lines.push('No ruled-out failing commands recorded in this session.');
  } else {
    lines.push('Verified failures and dead ends (do NOT re-run identical failing approaches without changing root cause):');
    for (const item of deadEndsInfo.items) {
      const countBadge = item.count > 1 ? ` x${item.count}` : '';
      const sigBadge = item.signature ? ` sig=${item.signature}` : '';
      const slotParts = [];
      if (item.slotFile) slotParts.push(item.slotFile);
      if (item.rangeLabel) slotParts.push(item.rangeLabel);
      const slotRef = slotParts.length > 0 ? ` | log=${slotParts.join(' ')}` : '';
      const pathRef = item.logPath ? ` (${cleanSingleLine(redactor, item.logPath, 120)})` : '';
      const turnRef = item.turnIndex !== null ? ` [turn ${item.turnIndex}]` : '';
      lines.push(
        `- \`${item.command}\` -> exit=${item.exitCode}${countBadge}${sigBadge}${turnRef}${slotRef}${pathRef}`,
      );
      lines.push(`  Error: ${item.summary}`);
    }
  }

  const clamped = clampSectionToBudget(
    '## 3. Ruled-Out Dead Ends (Do Not Repeat)',
    lines.join('\n'),
    tokenBudget,
    byteBudget,
  );
  return {
    ...clamped,
    count: deadEndsInfo.items.length,
    items: deadEndsInfo.items,
  };
}

function buildSection4RecentTurns(normalizedTurns, redactor, tokenBudget, byteBudget) {
  const meaningful = normalizedTurns.filter(
    (t) => t.userText || t.assistantText || (t.toolCalls && t.toolCalls.length > 0),
  );
  const latest = meaningful.slice(-RECENT_TURNS_KEEP);
  const perTurnCharCap = Math.max(240, Math.min(900, Math.floor((tokenBudget * 3.2) / Math.max(1, latest.length))));
  const lines = [];

  if (latest.length === 0) {
    lines.push('No recent conversation turns supplied.');
  } else {
    if (meaningful.length > latest.length) {
      lines.push(
        `Retained latest ${latest.length} of ${meaningful.length} turns (older turns distilled into Dead Ends and Traceback Index).`,
      );
    }
    for (const turn of latest) {
      lines.push(`### Turn ${turn.index} (${turn.turnId})`);
      if (turn.userText) {
        lines.push(`- User: ${cleanSingleLine(redactor, turn.userText, Math.floor(perTurnCharCap * 0.55))}`);
      }
      if (turn.assistantText) {
        lines.push(`- Decision/Outcome: ${cleanSingleLine(redactor, turn.assistantText, Math.floor(perTurnCharCap * 0.55))}`);
      }
      if (turn.filesModified && turn.filesModified.length > 0) {
        lines.push(
          `- Files Modified: ${turn.filesModified.slice(0, 8).map((f) => cleanSingleLine(redactor, f, 80)).join(', ')}`,
        );
      }
      if (turn.toolCalls && turn.toolCalls.length > 0) {
        const summaryCalls = turn.toolCalls
          .slice(-4)
          .map((tc) => `${tc.tool}:${tc.status}${tc.exitCode !== null ? `(exit=${tc.exitCode})` : ''}`)
          .join(', ');
        lines.push(`- Tools: ${cleanSingleLine(redactor, summaryCalls, 180)}`);
      }
    }
  }

  const clamped = clampSectionToBudget(
    '## 4. Recent High-Signal Turns (Latest 3)',
    lines.join('\n'),
    tokenBudget,
    byteBudget,
  );
  return {
    ...clamped,
    includedCount: latest.length,
    totalTurns: meaningful.length,
    omittedTurnsCount: Math.max(0, meaningful.length - latest.length),
  };
}

function buildSection5Traceback(input, failLogEntries, normalizedTurns, failedTurnIndices, redactor, tokenBudget, byteBudget) {
  const lines = [];
  const transcriptPath = safeStr(input?.transcriptPath || input?.convState?.transcriptPath);
  const totalTurns = normalizedTurns.length;
  const keptStart = Math.max(1, totalTurns - RECENT_TURNS_KEEP + 1);

  lines.push('Layer 1 — Failure-Protected 64-Slot Raw Logs:');
  const slotEntries = failLogEntries.slice(0, MAX_FAIL_SLOTS_TRACEBACK);
  if (slotEntries.length > 0) {
    for (const entry of slotEntries) {
      const slotFile = entry.slotId ? `${entry.slotId}.txt` : 'fail-slot.txt';
      const range = extractFailureRangesLabel(entry) || '[L1]';
      const cmd = cleanSingleLine(redactor, entry.command || entry.tool || '(command)', 90);
      const p = entry.logPath ? cleanSingleLine(redactor, entry.logPath, 140) : slotFile;
      lines.push(`- ${slotFile} ${range} | exit=${entry.exitCode ?? 1} | \`${cmd}\` -> ${p}`);
    }
  } else {
    lines.push('- (No archived fail-XX.txt slots found in dataDir)');
  }

  lines.push('Layer 2 — Read-Only Original Transcript Reference:');
  if (transcriptPath) {
    lines.push(`- Transcript (read-only): ${cleanSingleLine(redactor, transcriptPath, 220)}`);
  } else {
    lines.push('- Transcript (read-only): (not provided)');
  }
  if (totalTurns > RECENT_TURNS_KEEP) {
    lines.push(`- Folded Turn Span: turns 1..${keptStart - 1} compacted (latest turns ${keptStart}..${totalTurns} inline above)`);
  } else {
    lines.push(`- Folded Turn Span: ${totalTurns} total turn(s), all inline above`);
  }
  if (failedTurnIndices.length > 0) {
    lines.push(`- Failure Step Indices: turns [${failedTurnIndices.slice(0, 20).join(', ')}]`);
  }

  const clamped = clampSectionToBudget(
    '## 5. Lossless Verbatim Traceback Index',
    lines.join('\n'),
    tokenBudget,
    byteBudget,
  );
  return {
    ...clamped,
    failSlotCount: slotEntries.length,
    transcriptPath: transcriptPath ? redactor.scrub(transcriptPath) : '',
  };
}

/**
 * Compile a constant-budget (default 6,000 tokens, hard cap 8,000 tokens / 32 KB)
 * 5-section Clean Relay v2 handoff bundle in pure English with deterministic secret redaction.
 *
 * @param {Record<string, any>} input
 * @param {{ tokenBudget?: number, maxBytes?: number, dataDir?: string, collectGit?: boolean }} [options]
 */
export function compileCleanHandoff(input = {}, options = {}) {
  const src = input && typeof input === 'object' ? input : {};
  const opts = options && typeof options === 'object' ? options : {};
  const redactor = createRedactor();

  const requestedTokens =
    opts.tokenBudget !== undefined ? Number(opts.tokenBudget) : DEFAULT_TOKEN_BUDGET;
  const tokenBudget = Number.isFinite(requestedTokens)
    ? Math.max(1000, Math.min(HARD_MAX_TOKEN_BUDGET, Math.floor(requestedTokens)))
    : DEFAULT_TOKEN_BUDGET;

  const requestedBytes =
    opts.maxBytes !== undefined ? Number(opts.maxBytes) : Math.min(HARD_MAX_BYTES, tokenBudget * 4);
  const maxBytes = Number.isFinite(requestedBytes)
    ? Math.max(2048, Math.min(HARD_MAX_BYTES, Math.floor(requestedBytes)))
    : HARD_MAX_BYTES;

  const dataDir = safeStr(opts.dataDir || src.dataDir);
  const workspacePath = safeStr(src.workspacePath || src.cwd || src.convState?.cwd);
  const workspaceHash = workspacePath ? computeWorkspaceHash(workspacePath) : safeStr(src.workspaceHash);
  const sourceSessionId = safeStr(src.sourceSessionId || src.sessionId || src.conversationId || src.convState?.conversationId);
  const compiledAt = nowIso();

  // 1. Load invariants
  let ledger = src.invariants && typeof src.invariants === 'object' ? src.invariants : null;
  if (!ledger && dataDir && workspacePath) {
    ledger = listHumanInvariants(dataDir, workspacePath);
  }
  if (!ledger) {
    ledger = { version: 0, items: [], superseded: [] };
  }

  // 2. Collect Git ground truth & dirty fingerprint
  const focusPaths = [
    ...(Array.isArray(src.focusPaths) ? src.focusPaths : []),
    ...(Array.isArray(src.editedFiles) ? src.editedFiles : []),
    ...(Array.isArray(src.convState?.editedFiles) ? src.convState.editedFiles : []),
  ];
  let gitAnchor = src.gitAnchor && typeof src.gitAnchor === 'object' ? src.gitAnchor : null;
  let dirtyState = src.dirtyState && typeof src.dirtyState === 'object' ? src.dirtyState : null;

  if (!gitAnchor && workspacePath && opts.collectGit !== false) {
    gitAnchor = collectGitAnchorSync(workspacePath, {
      focusPaths,
      maxStatusLines: 25,
      maxDiffStatLines: 20,
      includeDiffSnippet: false,
      timeoutMs: 2500,
    });
  }
  if (!dirtyState && workspacePath && opts.collectGit !== false) {
    dirtyState = getWorkspaceDirtyStateSync(workspacePath, { timeoutMs: 2500 });
  }

  const receiptInfo = deriveFileReceipts(src, dirtyState, src.convState);
  const workspaceStateHash =
    safeStr(src.workspaceStateHash) ||
    computeShortHash(
      [
        workspaceHash,
        gitAnchor?.branch || '',
        gitAnchor?.headSha || '',
        receiptInfo.dirtyFingerprint || '',
        ...(dirtyState?.dirtyFiles || []).slice(0, 50),
      ].join('|'),
      16,
    );

  // 3. Load failure-protected 64-slot logs
  const failLogEntries = Array.isArray(src.failLogEntries)
    ? src.failLogEntries
    : dataDir
      ? readRecentLogs(dataDir, 16, { bucket: 'fail' })
      : [];

  // 4. Normalize turns and harvest ALL dead ends across full history
  const normalizedTurns = normalizeInputTurns(src.turns);
  const deadEndsInfo = collectDeadEnds(src, normalizedTurns, failLogEntries, redactor);

  // Header metadata (all fields scrubbed BEFORE assembly & hard budget enforcement)
  const scrubbedWorkspacePath = cleanSingleLine(redactor, workspacePath || '(unspecified)', 160) || '(unspecified)';
  const scrubbedSourceSessionId = cleanSingleLine(redactor, sourceSessionId || 'unknown', 128) || 'unknown';
  const scrubbedTitle = cleanSingleLine(redactor, src.title || '', 160);
  const scrubbedWorkspaceHash = cleanSingleLine(redactor, workspaceHash || 'n/a', 64) || 'n/a';
  const headerLines = [
    '# SoberLoop Clean Relay Handoff (v2)',
    `Workspace: ${scrubbedWorkspacePath} | WorkspaceHash: ${scrubbedWorkspaceHash} | StateHash: ${workspaceStateHash}`,
    `CompiledAt: ${compiledAt} | SourceSession: ${scrubbedSourceSessionId} | Budget: <=${tokenBudget} tokens (${maxBytes} bytes)`,
  ];
  if (scrubbedTitle) {
    headerLines.push(`Title: ${scrubbedTitle}`);
  }
  const headerText = headerLines.join('\n');
  const headerTokens = estimateTokens(headerText) + 20;
  const headerBytes = Buffer.byteLength(headerText, 'utf8') + 64;

  const usableTokens = Math.max(600, tokenBudget - headerTokens);
  const usableBytes = Math.max(1536, maxBytes - headerBytes);

  const alloc = (share) => ({
    tokens: Math.max(100, Math.floor(usableTokens * share)),
    bytes: Math.max(320, Math.floor(usableBytes * share)),
  });

  const b1 = alloc(SECTION_SHARES.invariants);
  const b2 = alloc(SECTION_SHARES.groundTruth);
  const b3 = alloc(SECTION_SHARES.deadEnds);
  const b4 = alloc(SECTION_SHARES.recentTurns);
  const b5 = alloc(SECTION_SHARES.traceback);

  let s1 = buildSection1Invariants(ledger, redactor, b1.tokens, b1.bytes);
  let s2 = buildSection2GroundTruth(gitAnchor, receiptInfo, workspaceStateHash, redactor, b2.tokens, b2.bytes);
  let s3 = buildSection3DeadEnds(deadEndsInfo, redactor, b3.tokens, b3.bytes);
  let s4 = buildSection4RecentTurns(normalizedTurns, redactor, b4.tokens, b4.bytes);
  let s5 = buildSection5Traceback(src, failLogEntries, normalizedTurns, deadEndsInfo.failedTurnIndices, redactor, b5.tokens, b5.bytes);

  const assemble = () => [headerText, s1.text, s2.text, s3.text, s4.text, s5.text].join('\n\n');
  let markdown = assemble();
  let truncated = s1.truncated || s2.truncated || s3.truncated || s4.truncated || s5.truncated;

  // Holistic budget enforcement pass: shrink lower-priority sections first while protecting invariants & dead ends
  let pass = 0;
  while (
    (estimateTokens(markdown) > tokenBudget || Buffer.byteLength(markdown, 'utf8') > maxBytes) &&
    pass < 6
  ) {
    pass += 1;
    truncated = true;
    const scale = 0.8;
    s4 = clampSectionToBudget(
      '## 4. Recent High-Signal Turns (Latest 3)',
      s4.text.replace(/^## 4\.[^\n]*\n/, ''),
      Math.max(80, Math.floor(s4.tokens * scale)),
      Math.max(240, Math.floor(s4.bytes * scale)),
    );
    s2 = clampSectionToBudget(
      '## 2. Workspace Ground Truth & Verification Receipts',
      s2.text.replace(/^## 2\.[^\n]*\n/, ''),
      Math.max(100, Math.floor(s2.tokens * 0.85)),
      Math.max(300, Math.floor(s2.bytes * 0.85)),
    );
    if (pass >= 3) {
      s5 = clampSectionToBudget(
        '## 5. Lossless Verbatim Traceback Index',
        s5.text.replace(/^## 5\.[^\n]*\n/, ''),
        Math.max(80, Math.floor(s5.tokens * 0.85)),
        Math.max(240, Math.floor(s5.bytes * 0.85)),
      );
      s3 = clampSectionToBudget(
        '## 3. Ruled-Out Dead Ends (Do Not Repeat)',
        s3.text.replace(/^## 3\.[^\n]*\n/, ''),
        Math.max(120, Math.floor(s3.tokens * 0.88)),
        Math.max(360, Math.floor(s3.bytes * 0.88)),
      );
    }
    markdown = assemble();
  }

  // Global redaction sweep BEFORE final hard UTF-8 byte + token trimming, plus non-expanding verify
  const bounded = enforceHardHandoffBudget(markdown, tokenBudget, maxBytes, redactor);
  markdown = bounded.text;
  if (bounded.truncated) truncated = true;

  const editedFiles = receiptInfo.receipts.map((r) => r.file);
  const unverified = receiptInfo.receipts.some((r) => r.status !== 'FRESH');

  const inheritedGateState = {
    editedFiles,
    dirtyFingerprint: receiptInfo.dirtyFingerprint,
    lastVerifiedFingerprint: receiptInfo.lastVerifiedFingerprint,
    lastVerifiedCommand: cleanSingleLine(redactor, receiptInfo.lastVerifiedCommand, 160),
    lastVerifiedAt: receiptInfo.lastVerifiedAt,
    lastWriteSeq: receiptInfo.lastWriteSeq,
    lastValidTestSeq: receiptInfo.lastValidTestSeq,
    unverified,
  };

  return {
    version: 2,
    markdown,
    estimatedTokens: estimateTokens(markdown),
    bytes: Buffer.byteLength(markdown, 'utf8'),
    tokenBudget,
    maxBytes,
    truncated,
    redactedCount: redactor.getCount(),
    workspacePath: workspacePath ? redactor.scrub(workspacePath) : '',
    workspaceHash,
    workspaceStateHash,
    sourceSessionId: scrubbedSourceSessionId === 'unknown' ? '' : scrubbedSourceSessionId,
    compiledAt,
    sections: {
      invariants: s1,
      groundTruth: s2,
      deadEnds: s3,
      recentTurns: s4,
      traceback: s5,
    },
    inheritedGateState,
  };
}

/**
 * Publish a compiled Clean Relay v2 handoff to `<dataDir>/pending-handoffs/<ws-hash>.json`.
 * Defaults to a 10-minute TTL and preserves unverified `editedFiles` + `dirtyFingerprint`
 * so the new session inherits Stop-gate anti-laziness verification across forks.
 *
 * @param {string} dataDir
 * @param {string} workspacePath
 * @param {object | string} handoffResult
 * @param {{ ttlMs?: number, sourceSessionId?: string, id?: string, inheritedGateState?: object }} [options]
 */
export function publishPendingHandoff(dataDir, workspacePath, handoffResult, options = {}) {
  if (!dataDir || typeof dataDir !== 'string') {
    return { ok: false, error: 'dataDir is required' };
  }
  const wsHash = computeWorkspaceHash(workspacePath);
  if (!wsHash) {
    return { ok: false, error: 'workspacePath is required' };
  }

  const opts = options && typeof options === 'object' ? options : {};
  const ttlMs =
    Number.isFinite(Number(opts.ttlMs)) && Number(opts.ttlMs) > 0
      ? Math.floor(Number(opts.ttlMs))
      : DEFAULT_PENDING_HANDOFF_TTL_MS;

  const isObj = handoffResult && typeof handoffResult === 'object';
  let markdown = isObj ? safeStr(handoffResult.markdown) : safeStr(handoffResult);
  if (!markdown) {
    return { ok: false, error: 'handoffResult must contain non-empty markdown' };
  }

  const rawGate = opts.inheritedGateState || (isObj ? handoffResult.inheritedGateState : null) || {};
  const inheritedGateState = {
    editedFiles: Array.isArray(rawGate.editedFiles) ? rawGate.editedFiles.slice(0, 32) : [],
    dirtyFingerprint: safeStr(rawGate.dirtyFingerprint),
    lastVerifiedFingerprint: safeStr(rawGate.lastVerifiedFingerprint),
    lastVerifiedCommand: safeStr(rawGate.lastVerifiedCommand),
    lastVerifiedAt: safeStr(rawGate.lastVerifiedAt),
    lastWriteSeq: toNonNegInt(rawGate.lastWriteSeq, 0),
    lastValidTestSeq: toNonNegInt(rawGate.lastValidTestSeq, 0),
    unverified: Boolean(
      rawGate.unverified ??
        (Array.isArray(rawGate.editedFiles) &&
          rawGate.editedFiles.length > 0 &&
          (!rawGate.lastVerifiedFingerprint || rawGate.lastVerifiedFingerprint !== rawGate.dirtyFingerprint)),
    ),
  };

  const sourceSessionId = redactSensitive(
    safeStr(opts.sourceSessionId || (isObj ? handoffResult.sourceSessionId : '')),
    { enabled: true },
  ).text;

  // Reserve exact wrapper tags + gateBanner overhead so final injectionBlock ALWAYS fits <= 8,000 tokens & <= 32,768 bytes
  const previewBanner = buildGateBannerText(inheritedGateState);
  const previewId = safeStr(opts.id) || 'ho-0000000000-00000000';
  const boundedBlock = buildBoundedInjectionBlock({
    id: previewId,
    sourceSessionId,
    markdown,
    gateBanner: previewBanner,
    maxTokens: HARD_MAX_TOKEN_BUDGET,
    maxBytes: HARD_MAX_BYTES,
  });
  markdown = boundedBlock.markdown;

  const payload = {
    schema: 'clean-relay-v2',
    markdown,
    estimatedTokens: estimateTokens(markdown),
    bytes: Buffer.byteLength(markdown, 'utf8'),
    workspaceStateHash: isObj ? safeStr(handoffResult.workspaceStateHash) : '',
    compiledAt: isObj ? safeStr(handoffResult.compiledAt) || nowIso() : nowIso(),
    invariantsVersion: isObj ? toNonNegInt(handoffResult.sections?.invariants?.version, 0) : 0,
    deadEndsCount: isObj ? toNonNegInt(handoffResult.sections?.deadEnds?.count, 0) : 0,
    inheritedGateState,
  };

  const record = writePendingHandoff(dataDir, workspacePath, payload, {
    ttlMs,
    workspacePath,
    sourceSessionId,
    id: safeStr(opts.id),
  });

  if (!record) {
    return { ok: false, error: 'Failed to persist pending handoff record' };
  }

  return {
    ok: true,
    id: record.id,
    workspaceHash: record.workspaceHash,
    handoffPath: join(dataDir, 'pending-handoffs', `${record.workspaceHash}.json`),
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    ttlMs: record.ttlMs,
    estimatedTokens: payload.estimatedTokens,
    bytes: payload.bytes,
    inheritedGateState,
    record,
  };
}

function seedInheritedGateRuntimeState(dataDir, sessionId, workspacePath, wsHash, gateState) {
  if (!dataDir || !isSafeKey(sessionId) || !gateState) return;
  if (!Array.isArray(gateState.editedFiles) || gateState.editedFiles.length === 0) return;

  try {
    updateRuntimeState(dataDir, (state, stamp) => {
      const existing = state.conversations[sessionId] || {
        conversationId: sessionId,
        cwd: workspacePath,
        workspaceHash: wsHash,
        editedFiles: [],
        lastEditAt: '',
        lastVerifiedFingerprint: '',
        lastVerifiedCommand: '',
        lastVerifiedAt: '',
        lastVerifiedCategory: '',
        lastNudgedFingerprint: '',
        lastNudgeTier: 0,
        lastNudgedAt: '',
        lastWriteSeq: 0,
        lastValidTestSeq: 0,
        errorHistory: [],
        fileHashRing: Object.create(null),
        contextWatermark: 0,
        compactionEpoch: 0,
        isSubagent: false,
        updatedAt: stamp,
      };

      const mergedEdited = [...(existing.editedFiles || []), ...gateState.editedFiles];
      existing.cwd = workspacePath || existing.cwd;
      existing.workspaceHash = wsHash || existing.workspaceHash;
      existing.editedFiles = mergedEdited;
      existing.lastEditAt = existing.lastEditAt || stamp;

      if (gateState.unverified) {
        existing.lastWriteSeq = Math.max(existing.lastWriteSeq || 0, gateState.lastWriteSeq || 1, 1);
        existing.lastValidTestSeq = Math.min(existing.lastValidTestSeq || 0, existing.lastWriteSeq - 1);
        if (gateState.lastVerifiedFingerprint) {
          existing.lastVerifiedFingerprint = gateState.lastVerifiedFingerprint;
        }
      } else {
        existing.lastWriteSeq = Math.max(existing.lastWriteSeq || 0, gateState.lastWriteSeq || 1);
        existing.lastValidTestSeq = Math.max(existing.lastValidTestSeq || 0, existing.lastWriteSeq);
        if (gateState.lastVerifiedFingerprint) {
          existing.lastVerifiedFingerprint = gateState.lastVerifiedFingerprint;
        }
        if (gateState.lastVerifiedCommand) {
          existing.lastVerifiedCommand = gateState.lastVerifiedCommand;
        }
        if (gateState.lastVerifiedAt) {
          existing.lastVerifiedAt = gateState.lastVerifiedAt;
        }
      }

      existing.updatedAt = stamp;
      delete state.conversations[sessionId];
      state.conversations[sessionId] = existing;
    });
  } catch {
    // Best-effort runtime seeding; handoff consumption itself still succeeds
  }
}

/**
 * Atomically consume a workspace-scoped Pending Handoff Slot for a newly started main session.
 * Verifies: non-subagent, matching workspace, unexpired TTL, and unconsumed status.
 * Marks `consumed: true` atomically (zero delete APIs) and returns the compact injection block
 * alongside inherited verification-gate state.
 *
 * @param {string} dataDir
 * @param {string} workspacePath
 * @param {string} sessionId
 * @param {{ isSubagent?: boolean, hookPayload?: object, nowMs?: number, seedRuntimeState?: boolean }} [options]
 */
export function consumePendingHandoffForSession(dataDir, workspacePath, sessionId, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const emptyResult = (reason) => ({
    consumed: false,
    reason,
    id: '',
    workspaceHash: '',
    sourceSessionId: '',
    consumedBy: '',
    consumedAt: '',
    injectionBlock: '',
    markdown: '',
    estimatedTokens: 0,
    inheritedGateState: null,
    record: null,
  });

  if (!dataDir || typeof dataDir !== 'string') return emptyResult('invalid_data_dir');
  const wsHash = computeWorkspaceHash(workspacePath);
  if (!wsHash) return emptyResult('invalid_workspace');

  // Guard 1: Never allow background subagents to steal the main session's pending handoff
  if (
    opts.isSubagent === true ||
    isLikelySubagent(opts.hookPayload || opts)
  ) {
    return emptyResult('subagent_skipped');
  }

  const consumerId = safeStr(sessionId) || 'session-unknown';
  const nowMs = Number.isFinite(Number(opts.nowMs)) ? Number(opts.nowMs) : Date.now();

  const record = consumePendingHandoff(dataDir, wsHash, consumerId, { nowMs });
  if (!record) {
    const inspected = peekPendingHandoff(dataDir, wsHash, {
      nowMs,
      includeConsumed: true,
      includeExpired: true,
    });
    if (!inspected) return emptyResult('not_found');
    if (inspected.consumed === true) return emptyResult('already_consumed');
    return emptyResult('expired');
  }

  if (record.workspaceHash !== wsHash) {
    return emptyResult('workspace_mismatch');
  }

  const payload = record.payload && typeof record.payload === 'object' ? record.payload : {};
  const markdown = safeStr(payload.markdown);
  const rawGate = payload.inheritedGateState && typeof payload.inheritedGateState === 'object'
    ? payload.inheritedGateState
    : {};

  const inheritedGateState = {
    editedFiles: Array.isArray(rawGate.editedFiles) ? [...rawGate.editedFiles] : [],
    dirtyFingerprint: safeStr(rawGate.dirtyFingerprint),
    lastVerifiedFingerprint: safeStr(rawGate.lastVerifiedFingerprint),
    lastVerifiedCommand: safeStr(rawGate.lastVerifiedCommand),
    lastVerifiedAt: safeStr(rawGate.lastVerifiedAt),
    lastWriteSeq: toNonNegInt(rawGate.lastWriteSeq, 0),
    lastValidTestSeq: toNonNegInt(rawGate.lastValidTestSeq, 0),
    unverified: Boolean(rawGate.unverified),
  };

  if (opts.seedRuntimeState !== false && isSafeKey(consumerId)) {
    seedInheritedGateRuntimeState(dataDir, consumerId, workspacePath, wsHash, inheritedGateState);
  }

  const gateBanner = buildGateBannerText(inheritedGateState);
  const bounded = buildBoundedInjectionBlock({
    id: record.id,
    sourceSessionId: record.sourceSessionId || 'previous-session',
    markdown,
    gateBanner,
    maxTokens: HARD_MAX_TOKEN_BUDGET,
    maxBytes: HARD_MAX_BYTES,
  });

  return {
    consumed: true,
    reason: 'consumed',
    id: record.id,
    workspaceHash: record.workspaceHash,
    sourceSessionId: record.sourceSessionId,
    consumedBy: record.consumedBy,
    consumedAt: record.consumedAt,
    injectionBlock: bounded.injectionBlock,
    markdown: bounded.markdown,
    bytes: bounded.bytes,
    estimatedTokens: bounded.estimatedTokens,
    inheritedGateState,
    record,
  };
}
