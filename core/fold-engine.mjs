import { join, resolve, sep } from 'node:path';
import {
  atomicWriteFile,
  ensureDir,
  estimateTokens,
  nowIso,
  readJsonSafe,
  withLock,
  writeJsonAtomic,
} from './fs-utils.mjs';
import { redactSensitive } from './redact.mjs';

export const DEFAULT_FAIL_SLOTS = 16;
export const DEFAULT_NORMAL_SLOTS = 48;
export const MAX_SLOT_BYTES = 2 * 1024 * 1024;

const DEFAULT_MAX_LINES = 60;
const DEFAULT_MAX_BYTES = 4096;
const ERROR_BLOCK_BUDGET_BYTES = 16 * 1024;
const GENERIC_ERROR_BUDGET_BYTES = 8 * 1024;
const MAX_DIAGNOSTICS = 120;
const MAX_DISPLAY_LINE_CHARS = 400;
const GIT_CORE_PREVIEW_LINES = 40;
const GIT_CORE_PREVIEW_BYTES = 3 * 1024;

// ANSI / VT100 escape sequences (linear-time, ReDoS-safe, never consume newlines)
const ANSI_OSC_RE = /\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)/g;
const ANSI_DCS_RE = /\x1b[PX^_][^\x1b\r\n]*(?:\x1b\\)?/g;
const ANSI_CSI_RE = /(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g;
const ANSI_CHARSET_RE = /\x1b[()#%][0-9A-Za-z]/g;
const ANSI_TWO_BYTE_RE = /\x1b[@-Z\\-_]/g;
const BELL_CHAR_RE = /\x07/g;

// Test output classification patterns
const TEST_PASS_LINE_RE =
  /^\s*(?:ok\s+\d+(?:\s|$)|[✔✓√]\s|PASS\s+|=== RUN\s+|--- PASS:\s+|PASS\s*$|\(pass\)\s+|test\s+\S+.*\.\.\.\s+(?:ok|ignored)\s*$)/;
const PYTEST_PASS_LINE_RE = /\bPASSED\b(?:\s*\[\s*\d+%\s*\])?\s*$/;
const ZERO_FAILURE_ONLY_RE =
  /(?:^\s*(?:[#\u2139]\s*)?(?:fail|failed|errors?|cancelled|skipped)\s*[:=]?\s*0\b|\b0\s+(?:fail(?:ed|ures?)?|errors?)\b)/i;
const NONZERO_FAILURE_COUNT_RE =
  /(?:\b[1-9]\d*\s+(?:fail(?:ed|ures?)?|errors?)\b|\b(?:fail|failed|errors?)\s*[:=]?\s*[1-9]\d*\b)/i;

const TEST_FAILURE_LINE_RE =
  /(?:^\s*not ok\b|^\s*[✖✘✗×]\s|^\s*\(fail\)\s+|^\s*--- FAIL:|^\s*FAIL\b|\bFAILED\b|^\s*ERROR\b|^\s*E\s{2,}|\bAssertionError\b|\bERR_ASSERTION\b|\bTraceback \(most recent call last\):|\bpanic:|^\s*●\s+|^\s*(?:Expected|Received)\b|\bshort test summary info\b|={2,}\s*(?:FAILURES|ERRORS|short test summary info)\s*={2,}|^\s*failures:\s*$|^\s*thread '[^']*' panicked at\b|^\s*(?:TypeError|ReferenceError|SyntaxError|RangeError|ValueError|RuntimeError|KeyError|AttributeError|ImportError|ModuleNotFoundError|Error):\s*)/;

const TEST_FAILURE_HEADER_RE =
  /(?:={2,}\s*(?:FAILURES|ERRORS|short test summary info)\s*={2,}|\bshort test summary info\b|^\s*failures:\s*$)/i;

const TEST_SUMMARY_LINE_RE =
  /(?:^\s*(?:#|\u2139)\s*(?:tests|suites|pass|fail|cancelled|skipped|todo|duration_ms)\s+\d|={2,}.*\b(?:passed|failed|error|errors|skipped|xfailed|deselected|no tests ran|warnings?)\b.*={2,}|^\s*collected\s+\d+\s+items?\b|^\s*(?:Test Suites|Test Files|Tests|Snapshots|Time|Duration|Start at)\s*[:\s]|^\s*test result:\s+|^\s*running\s+\d+\s+tests?\b|^\s*Ran\s+\d+\s+tests?\s+in\s+\d|^\s*(?:ok|FAIL|\?)\s+\S+\s+(?:\d+(?:\.\d+)?s|\[no test files\])|^\s*\d+\s+(?:pass|fail|passed|failed|passing|failing)\b)/i;

// Typecheck / lint diagnostic patterns
const TS_DIAG_RE = /^(.+?)\((\d+),(\d+)\):\s*(error|warning)\s+(TS\d+):\s*(.*)$/i;
const TS_ERROR_ANY_RE = /\berror\s+TS\d+\b/i;
const COLON_DIAG_RE =
  /^([^\s][^:\r\n]*?):(\d+)(?::(\d+))?:\s*(error|warning|note|help|info|[A-Z]{1,4}\d{2,5})\b(.*)$/i;
const GENERIC_FILE_LOC_RE = /^([^\s][^:\r\n]*\.[A-Za-z0-9]{1,8}):(\d+)(?::(\d+))?(?:\s+|$)(.*)$/;
const SEVERITY_PREFIX_RE = /^\s*(error|warning)(?:\[([^\]]+)\])?:\s*(.*)$/i;
const ESLINT_LINE_RE = /^\s*(\d+):(\d+)\s+(error|warning)\s+(.*)$/i;
const FILE_HEADER_CANDIDATE_RE =
  /^(?:[A-Za-z]:[\\/]|\/|\.{0,2}[\\/]|[A-Za-z0-9_@.-]+[\\/])?[^\s<>|*?"]+\.[A-Za-z0-9]{1,8}$/;
const DIAG_SUMMARY_RE =
  /(?:^\s*Found\s+\d+\s+errors?\b|^\s*[✖✘]\s+\d+\s+problems?\b|^\s*warning:\s+.*generated\s+\d+\s+warnings?\b|^\s*error:\s+could not compile\b|^\s*Checked\s+\d+\s+files?\b|^\s*Success:\s+no issues found\b)/i;

// Git parsing patterns
const GIT_DIFF_HEADER_RE = /^diff --git a\/(.+?) b\/(.+)$/;
const GIT_HUNK_HEADER_RE = /^@@\s+[^@]+@@/;
const GIT_STATUS_SHORT_RE = /^([ MADRCU?!])([ MADRCU?!])\s+(.+)$/;
const GIT_ERROR_RE = /^(?:fatal|error):/i;

// Generic error patterns
const GENERIC_ERROR_RE =
  /\b(?:error|failed|fatal|exception|traceback|panic|denied|timeout|enoent|eperm|ebusy|segfault|unhandled|assertionerror)\b/i;

function toPositiveInt(value, fallback) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return fallback;
  return Math.floor(num);
}

function isPathInsideDir(targetPath, rootDir) {
  if (!targetPath || !rootDir) return false;
  const target = process.platform === 'win32' ? resolve(targetPath).toLowerCase() : resolve(targetPath);
  const root = process.platform === 'win32' ? resolve(rootDir).toLowerCase() : resolve(rootDir);
  const prefix = root.endsWith(sep) ? root : root + sep;
  return target.startsWith(prefix);
}

function truncateInlineText(text, maxLen = 200) {
  const normalized = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (!normalized) return '';
  if (normalized.length <= maxLen) return normalized;
  let cut = normalized.slice(0, Math.max(1, maxLen - 1));
  const lastCode = cut.charCodeAt(cut.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cut = cut.slice(0, -1);
  }
  return `${cut.trimEnd()}...`;
}

function splitLogicalLines(text) {
  if (!text) return [];
  const normalized = text.replace(/\r\n/g, '\n');
  const parts = normalized.split('\n');
  if (parts.length > 0 && parts[parts.length - 1] === '') {
    parts.pop();
  }
  return parts;
}

function combineRawStreams(stdout = '', stderr = '') {
  const outStr = typeof stdout === 'string' ? stdout : String(stdout ?? '');
  const errStr = typeof stderr === 'string' ? stderr : String(stderr ?? '');

  if (outStr && errStr) {
    const sepStr = outStr.endsWith('\n') ? '' : '\n';
    return `${outStr}${sepStr}[stderr]\n${errStr}`;
  }
  if (outStr) return outStr;
  if (errStr) return `[stderr]\n${errStr}`;
  return '';
}

function capDisplayLine(line, maxChars = MAX_DISPLAY_LINE_CHARS) {
  const str = String(line ?? '');
  if (str.length <= maxChars) return str;
  let cut = str.slice(0, maxChars);
  const lastCode = cut.charCodeAt(cut.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cut = cut.slice(0, -1);
  }
  return `${cut} ... [line length ${str.length} chars, see full archive]`;
}

function mergeIntervals(rawIntervals) {
  if (!rawIntervals.length) return [];
  const sorted = rawIntervals.slice().sort((a, b) => a.start - b.start || a.end - b.end);
  const merged = [{ start: sorted[0].start, end: sorted[0].end }];
  for (let i = 1; i < sorted.length; i += 1) {
    const cur = sorted[i];
    const prev = merged[merged.length - 1];
    if (cur.start <= prev.end + 1) {
      if (cur.end > prev.end) prev.end = cur.end;
    } else {
      merged.push({ start: cur.start, end: cur.end });
    }
  }
  return merged;
}

function formatLineRange(startIdx, endIdx) {
  const s = startIdx + 1;
  const e = endIdx + 1;
  return s === e ? `L${s}` : `L${s}-L${e}`;
}

function sliceUtf8Prefix(text, maxBytes) {
  const buf = Buffer.from(text, 'utf8');
  if (buf.length <= maxBytes) return text;
  let end = Math.max(0, maxBytes);
  // Step back over UTF-8 continuation bytes (10xxxxxx) to avoid splitting a codepoint
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString('utf8');
}

function sliceUtf8Suffix(text, maxBytes) {
  const buf = Buffer.from(text, 'utf8');
  if (buf.length <= maxBytes) return text;
  let start = Math.max(0, buf.length - maxBytes);
  // Advance past UTF-8 continuation bytes (10xxxxxx) to start on a valid codepoint boundary
  while (start < buf.length && (buf[start] & 0xc0) === 0x80) {
    start += 1;
  }
  return buf.subarray(start).toString('utf8');
}

function capArchiveContentToBytes(text, maxSlotBytes = MAX_SLOT_BYTES) {
  const effectiveCap = toPositiveInt(maxSlotBytes, MAX_SLOT_BYTES);
  const originalBytes = Buffer.byteLength(text, 'utf8');
  const lines = splitLogicalLines(text);
  const originalLines = lines.length;

  if (originalBytes <= effectiveCap) {
    return {
      text,
      truncated: false,
      originalBytes,
      archivedBytes: originalBytes,
      originalLines,
      archivedLines: originalLines,
      omittedLines: 0,
      omittedBytes: 0,
      lineMap: null,
    };
  }

  const markerReserve = Math.min(256, Math.max(48, Math.floor(effectiveCap / 4)));
  const halfBudget = Math.max(16, Math.floor((effectiveCap - markerReserve) / 2));

  // Collect complete leading lines up to halfBudget
  const headLines = [];
  let headBytes = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const lineBytes = Buffer.byteLength(lines[i], 'utf8') + 1;
    if (headBytes + lineBytes > halfBudget) {
      if (headLines.length === 0) {
        const clipped = sliceUtf8Prefix(lines[i], halfBudget);
        headLines.push(clipped);
        headBytes = Buffer.byteLength(clipped, 'utf8') + 1;
      }
      break;
    }
    headLines.push(lines[i]);
    headBytes += lineBytes;
  }

  // Collect complete trailing lines up to halfBudget without overlapping headLines
  const tailLinesRev = [];
  let tailBytes = 0;
  const minTailIdx = headLines.length;
  for (let i = lines.length - 1; i >= minTailIdx; i -= 1) {
    const lineBytes = Buffer.byteLength(lines[i], 'utf8') + 1;
    if (tailBytes + lineBytes > halfBudget) {
      if (tailLinesRev.length === 0) {
        const clipped = sliceUtf8Suffix(lines[i], halfBudget);
        tailLinesRev.push(clipped);
        tailBytes = Buffer.byteLength(clipped, 'utf8') + 1;
      }
      break;
    }
    tailLinesRev.push(lines[i]);
    tailBytes += lineBytes;
  }
  const tailLines = tailLinesRev.reverse();

  const omittedStart = headLines.length + 1;
  const omittedEnd = Math.max(omittedStart - 1, originalLines - tailLines.length);
  const omittedLines = Math.max(0, omittedEnd - omittedStart + 1);
  const tailOriginalStart = Math.max(1, originalLines - tailLines.length + 1);
  const keptBytes = headBytes + tailBytes;
  const omittedBytes = Math.max(0, originalBytes - keptBytes);

  let marker =
    omittedLines > 0
      ? `... [SoberLoop archive truncated: omitted ${omittedLines} lines (~${omittedBytes} bytes), original L${omittedStart}-L${omittedEnd} of L1-L${originalLines}; tail resumes at original L${tailOriginalStart}] ...`
      : `... [SoberLoop archive truncated: omitted ~${omittedBytes} bytes within single long line] ...`;

  const assemble = (m) => {
    const parts = [...headLines, m, ...tailLines];
    return `${parts.join('\n')}\n`;
  };

  let finalText = assemble(marker);
  if (Buffer.byteLength(finalText, 'utf8') > effectiveCap) {
    marker = `... [SoberLoop truncated ~${omittedBytes} bytes] ...`;
    finalText = assemble(marker);
  }
  if (Buffer.byteLength(finalText, 'utf8') > effectiveCap) {
    finalText = sliceUtf8Prefix(finalText, effectiveCap);
  }

  const archivedBytes = Buffer.byteLength(finalText, 'utf8');
  const archivedLines = splitLogicalLines(finalText).length;

  return {
    text: finalText,
    truncated: true,
    originalBytes,
    archivedBytes,
    originalLines,
    archivedLines,
    omittedLines,
    omittedBytes,
    lineMap: {
      headArchiveRange: [1, headLines.length],
      markerArchiveLine: headLines.length + 1,
      tailArchiveStart: headLines.length + 2,
      tailOriginalStart,
      originalTotalLines: originalLines,
    },
  };
}

function isTestPassLine(line) {
  if (!line) return false;
  if (/^\s*not ok\b/i.test(line)) return false;
  return TEST_PASS_LINE_RE.test(line) || PYTEST_PASS_LINE_RE.test(line);
}

function isTestFailureLine(line) {
  if (!line || !line.trim()) return false;
  if (isTestPassLine(line)) return false;
  if (ZERO_FAILURE_ONLY_RE.test(line) && !NONZERO_FAILURE_COUNT_RE.test(line)) {
    return false;
  }
  return TEST_FAILURE_LINE_RE.test(line);
}

function isTestSummaryLine(line) {
  if (!line || !line.trim()) return false;
  if (/^\s*ok\s+\d+\b/.test(line)) return false;
  return TEST_SUMMARY_LINE_RE.test(line);
}

function detectFailureRanges(lines) {
  if (!Array.isArray(lines) || lines.length === 0) return [];
  const intervals = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isTestFailureLine(line) || GIT_ERROR_RE.test(line) || TS_DIAG_RE.test(line)) {
      const lookBefore = 2;
      const lookAfter = TEST_FAILURE_HEADER_RE.test(line) ? 8 : 4;
      intervals.push({
        start: Math.max(0, i - lookBefore),
        end: Math.min(lines.length - 1, i + lookAfter),
      });
    }
  }
  return mergeIntervals(intervals).map((iv) => ({
    startLine: iv.start + 1,
    endLine: iv.end + 1,
    range: formatLineRange(iv.start, iv.end),
  }));
}

/**
 * Fold verbose test runner output while preserving failure blocks (up to 16 KB) and summaries.
 *
 * @param {string[]} lines
 * @param {number} [exitCode]
 * @returns {{ body: string, errorBlocksCount: number, failureRanges: Array<{ startLine: number, endLine: number, range: string }> }}
 */
export function foldTestLines(lines, exitCode = 0) {
  if (!Array.isArray(lines) || lines.length === 0) {
    return {
      body: '',
      errorBlocksCount: exitCode !== 0 ? 1 : 0,
      failureRanges: [],
    };
  }

  const failureIntervals = [];
  const summaryIndices = [];
  const passIndices = new Set();

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isTestPassLine(line)) {
      passIndices.add(i);
    }
    if (isTestSummaryLine(line)) {
      summaryIndices.push(i);
    }
    if (isTestFailureLine(line)) {
      const lookBefore = 2;
      const lookAfter = TEST_FAILURE_HEADER_RE.test(line) ? 8 : 4;
      failureIntervals.push({
        start: Math.max(0, i - lookBefore),
        end: Math.min(lines.length - 1, i + lookAfter),
      });
    }
  }

  const mergedFailures = mergeIntervals(failureIntervals);
  const failureRanges = mergedFailures.map((iv) => ({
    startLine: iv.start + 1,
    endLine: iv.end + 1,
    range: formatLineRange(iv.start, iv.end),
  }));
  const errorBlocksCount = mergedFailures.length;
  const emittedLineIndices = new Set();
  const blockSections = [];
  const overflowRanges = [];
  let usedErrorBytes = 0;

  for (let b = 0; b < mergedFailures.length; b += 1) {
    const { start, end } = mergedFailures[b];
    const rangeLabel = formatLineRange(start, end);
    const header = `--- Failure Block #${b + 1} [${rangeLabel}] ---`;
    const renderedLines = [header];

    for (let i = start; i <= end; i += 1) {
      renderedLines.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
    }

    const blockText = renderedLines.join('\n');
    const blockBytes = Buffer.byteLength(blockText, 'utf8') + 1;

    if (usedErrorBytes + blockBytes <= ERROR_BLOCK_BUDGET_BYTES) {
      blockSections.push(blockText);
      usedErrorBytes += blockBytes;
      for (let i = start; i <= end; i += 1) {
        emittedLineIndices.add(i);
      }
      continue;
    }

    if (blockSections.length === 0) {
      const partial = [header];
      let partialBytes = Buffer.byteLength(header, 'utf8') + 1;
      let lastIncluded = start - 1;

      for (let i = start; i <= end; i += 1) {
        const rendered = `L${i + 1}: ${capDisplayLine(lines[i])}`;
        const lineBytes = Buffer.byteLength(rendered, 'utf8') + 1;
        if (partialBytes + lineBytes > ERROR_BLOCK_BUDGET_BYTES - 160) {
          break;
        }
        partial.push(rendered);
        partialBytes += lineBytes;
        lastIncluded = i;
        emittedLineIndices.add(i);
      }

      blockSections.push(partial.join('\n'));
      usedErrorBytes += partialBytes;
      if (lastIncluded < end) {
        overflowRanges.push(formatLineRange(lastIncluded + 1, end));
      }
      continue;
    }

    overflowRanges.push(rangeLabel);
  }

  const summaryLines = [];
  const seenSummaryText = new Set();
  const cappedSummaryIndices =
    summaryIndices.length > 25 ? summaryIndices.slice(-25) : summaryIndices;

  for (const idx of cappedSummaryIndices) {
    if (emittedLineIndices.has(idx)) continue;
    const text = capDisplayLine(lines[idx]);
    const key = text.trim();
    if (!key) continue;
    if (seenSummaryText.has(key) && summaryLines.length >= 12) continue;
    seenSummaryText.add(key);
    summaryLines.push(`L${idx + 1}: ${text}`);
    emittedLineIndices.add(idx);
  }

  let fallbackSection = '';
  if (exitCode !== 0 && blockSections.length === 0) {
    const tailStart = Math.max(0, lines.length - 25);
    const tailLines = [`--- Non-Zero Exit Tail Context [${formatLineRange(tailStart, lines.length - 1)}] ---`];
    for (let i = tailStart; i < lines.length; i += 1) {
      tailLines.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
      emittedLineIndices.add(i);
    }
    fallbackSection = tailLines.join('\n');
  } else if (exitCode === 0 && blockSections.length === 0 && summaryLines.length === 0) {
    const headEnd = Math.min(lines.length - 1, 5);
    const tailStart = Math.max(headEnd + 1, lines.length - 12);
    const preview = [];
    for (let i = 0; i <= headEnd; i += 1) {
      preview.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
      emittedLineIndices.add(i);
    }
    if (tailStart > headEnd + 1) {
      preview.push(`... [folded ${tailStart - headEnd - 1} lines: ${formatLineRange(headEnd + 1, tailStart - 1)}] ...`);
    }
    for (let i = tailStart; i < lines.length; i += 1) {
      preview.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
      emittedLineIndices.add(i);
    }
    fallbackSection = preview.join('\n');
  }

  let foldedPassCount = 0;
  for (const idx of passIndices) {
    if (!emittedLineIndices.has(idx)) {
      foldedPassCount += 1;
    }
  }
  const omittedCount = Math.max(0, lines.length - emittedLineIndices.size);

  const outParts = [];
  if (omittedCount > 0) {
    const passDetail = foldedPassCount > 0 ? ` (including ${foldedPassCount} passing test lines)` : '';
    outParts.push(`[Fold Summary] Omitted ${omittedCount} routine output lines${passDetail}`);
  }
  if (blockSections.length > 0) {
    outParts.push(blockSections.join('\n'));
  }
  if (overflowRanges.length > 0) {
    const shown = overflowRanges.slice(0, 8).join(', ');
    const extra = overflowRanges.length > 8 ? ` (+${overflowRanges.length - 8} more)` : '';
    outParts.push(
      `... [failure blocks hit 16 KB budget; remaining failures in archive at: ${shown}${extra}]`,
    );
  }
  if (fallbackSection) {
    outParts.push(fallbackSection);
  }
  if (summaryLines.length > 0) {
    outParts.push('--- Test Summary ---');
    outParts.push(summaryLines.join('\n'));
  }

  return {
    body: outParts.join('\n'),
    errorBlocksCount,
    failureRanges,
  };
}

/**
 * Fold typecheck and lint diagnostic output grouped by file with exact archive line numbers.
 *
 * @param {string[]} lines
 * @param {number} [exitCode]
 * @returns {{ body: string, errorBlocksCount: number }}
 */
export function foldDiagnosticLines(lines, exitCode = 0) {
  if (!Array.isArray(lines) || lines.length === 0) {
    return { body: '', errorBlocksCount: exitCode !== 0 ? 1 : 0 };
  }

  const diagnostics = [];
  const fileStats = new Map();
  const summaryLines = [];
  let currentEslintFile = '';

  const recordFileStat = (fileKey, severity, lineNo) => {
    const key = fileKey || '(general)';
    let entry = fileStats.get(key);
    if (!entry) {
      entry = { file: key, errors: 0, warnings: 0, total: 0, firstLine: lineNo, lastLine: lineNo };
      fileStats.set(key, entry);
    }
    entry.total += 1;
    if (severity === 'warning') {
      entry.warnings += 1;
    } else {
      entry.errors += 1;
    }
    if (lineNo < entry.firstLine) entry.firstLine = lineNo;
    if (lineNo > entry.lastLine) entry.lastLine = lineNo;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed) {
      currentEslintFile = '';
      continue;
    }

    if (DIAG_SUMMARY_RE.test(rawLine)) {
      summaryLines.push(`L${i + 1}: ${capDisplayLine(rawLine)}`);
      continue;
    }

    const tsMatch = rawLine.match(TS_DIAG_RE);
    if (tsMatch) {
      const file = tsMatch[1].trim();
      const severity = tsMatch[4].toLowerCase() === 'warning' ? 'warning' : 'error';
      diagnostics.push({ lineNo: i + 1, file, severity, text: rawLine });
      recordFileStat(file, severity, i + 1);
      continue;
    }

    const eslintMatch = rawLine.match(ESLINT_LINE_RE);
    if (eslintMatch) {
      const severity = eslintMatch[3].toLowerCase() === 'warning' ? 'warning' : 'error';
      const file = currentEslintFile || '(general)';
      diagnostics.push({
        lineNo: i + 1,
        file,
        severity,
        text: currentEslintFile ? `${currentEslintFile}:${eslintMatch[1]}:${eslintMatch[2]} ${eslintMatch[3]} ${eslintMatch[4]}` : rawLine,
      });
      recordFileStat(file, severity, i + 1);
      continue;
    }

    if (
      !rawLine.startsWith(' ') &&
      !rawLine.startsWith('\t') &&
      FILE_HEADER_CANDIDATE_RE.test(trimmed) &&
      i + 1 < lines.length &&
      ESLINT_LINE_RE.test(lines[i + 1])
    ) {
      currentEslintFile = trimmed;
      continue;
    }

    const colonMatch = rawLine.match(COLON_DIAG_RE);
    if (colonMatch) {
      const file = colonMatch[1].trim();
      const sevRaw = colonMatch[4].toLowerCase();
      const severity = sevRaw === 'warning' || sevRaw === 'note' || sevRaw === 'help' || sevRaw === 'info' ? 'warning' : 'error';
      diagnostics.push({ lineNo: i + 1, file, severity, text: rawLine });
      recordFileStat(file, severity, i + 1);
      continue;
    }

    if (TS_ERROR_ANY_RE.test(rawLine)) {
      diagnostics.push({ lineNo: i + 1, file: '(typescript)', severity: 'error', text: rawLine });
      recordFileStat('(typescript)', 'error', i + 1);
      continue;
    }

    const sevPrefixMatch = rawLine.match(SEVERITY_PREFIX_RE);
    if (sevPrefixMatch) {
      const severity = sevPrefixMatch[1].toLowerCase() === 'warning' ? 'warning' : 'error';
      diagnostics.push({ lineNo: i + 1, file: '(general)', severity, text: rawLine });
      recordFileStat('(general)', severity, i + 1);
      continue;
    }

    const fileLocMatch = rawLine.match(GENERIC_FILE_LOC_RE);
    if (fileLocMatch && !TEST_PASS_LINE_RE.test(rawLine)) {
      const file = fileLocMatch[1].trim();
      const severity = /\bwarn(?:ing)?\b/i.test(rawLine) ? 'warning' : 'error';
      diagnostics.push({ lineNo: i + 1, file, severity, text: rawLine });
      recordFileStat(file, severity, i + 1);
      continue;
    }
  }

  const outParts = [];
  let errorBlocksCount = 0;

  if (diagnostics.length > 0) {
    errorBlocksCount = diagnostics.filter((d) => d.severity === 'error').length || diagnostics.length;

    const sortedFiles = Array.from(fileStats.values()).sort(
      (a, b) => b.errors - a.errors || b.total - a.total || a.firstLine - b.firstLine,
    );
    const totalErrors = sortedFiles.reduce((acc, s) => acc + s.errors, 0);
    const totalWarnings = sortedFiles.reduce((acc, s) => acc + s.warnings, 0);

    outParts.push(
      `[Diagnostics by File] ${sortedFiles.length} file(s), ${diagnostics.length} diagnostic(s) (${totalErrors} error, ${totalWarnings} warning):`,
    );
    const shownFiles = sortedFiles.slice(0, 30);
    for (const st of shownFiles) {
      const range = st.firstLine === st.lastLine ? `L${st.firstLine}` : `L${st.firstLine}-L${st.lastLine}`;
      outParts.push(`- ${st.file}: ${st.errors} error, ${st.warnings} warning [${range}]`);
    }
    if (sortedFiles.length > shownFiles.length) {
      outParts.push(`... ${sortedFiles.length - shownFiles.length} more file(s) in full archive`);
    }

    const maxToShow = Math.min(diagnostics.length, MAX_DIAGNOSTICS);
    const diagLines = ['--- Diagnostic Details ---'];
    let usedBytes = 0;
    let shownCount = 0;

    for (let i = 0; i < maxToShow; i += 1) {
      const d = diagnostics[i];
      const rendered = `L${d.lineNo}: ${capDisplayLine(d.text)}`;
      const lineBytes = Buffer.byteLength(rendered, 'utf8') + 1;
      if (usedBytes + lineBytes > ERROR_BLOCK_BUDGET_BYTES && shownCount > 0) {
        break;
      }
      diagLines.push(rendered);
      usedBytes += lineBytes;
      shownCount += 1;
    }

    outParts.push(diagLines.join('\n'));
    if (shownCount < diagnostics.length) {
      const firstOmitted = diagnostics[shownCount].lineNo;
      const lastOmitted = diagnostics[diagnostics.length - 1].lineNo;
      outParts.push(
        `... [${diagnostics.length - shownCount} more diagnostic(s) omitted; see full archive L${firstOmitted}-L${lastOmitted}]`,
      );
    }
  } else {
    const headEnd = Math.min(lines.length - 1, 14);
    const tailStart = Math.max(headEnd + 1, lines.length - 20);
    const parts = [];
    for (let i = 0; i <= headEnd; i += 1) {
      parts.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
    }
    if (tailStart > headEnd + 1) {
      parts.push(`... [folded ${tailStart - headEnd - 1} lines: ${formatLineRange(headEnd + 1, tailStart - 1)}] ...`);
    }
    for (let i = tailStart; i < lines.length; i += 1) {
      parts.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
    }
    outParts.push(parts.join('\n'));
    if (exitCode !== 0) {
      errorBlocksCount = 1;
    }
  }

  if (summaryLines.length > 0) {
    outParts.push('--- Check Summary ---');
    outParts.push(summaryLines.slice(-10).join('\n'));
  }

  return {
    body: outParts.join('\n'),
    errorBlocksCount,
  };
}

function foldGitStatus(lines) {
  let branchLine = '';
  const buckets = {
    staged: [],
    unstaged: [],
    untracked: [],
    unmerged: [],
  };

  let section = '';
  let isShortFormat = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!branchLine && (/^On branch\s+/i.test(trimmed) || /^##\s+/.test(trimmed) || /^HEAD detached/i.test(trimmed))) {
      branchLine = trimmed;
      continue;
    }

    if (/^Changes to be committed:/i.test(trimmed)) {
      section = 'staged';
      continue;
    }
    if (/^Changes not staged for commit:/i.test(trimmed)) {
      section = 'unstaged';
      continue;
    }
    if (/^Untracked files:/i.test(trimmed)) {
      section = 'untracked';
      continue;
    }
    if (/^Unmerged paths:/i.test(trimmed)) {
      section = 'unmerged';
      continue;
    }

    const shortMatch = line.match(GIT_STATUS_SHORT_RE);
    if (shortMatch && !line.startsWith('##')) {
      isShortFormat = true;
      const x = shortMatch[1];
      const y = shortMatch[2];
      const file = shortMatch[3];
      if (x === '?' && y === '?') {
        buckets.untracked.push(file);
      } else if (x === 'U' || y === 'U' || (x === 'A' && y === 'A') || (x === 'D' && y === 'D')) {
        buckets.unmerged.push(file);
      } else {
        if (x !== ' ' && x !== '?') buckets.staged.push(file);
        if (y !== ' ' && y !== '?') buckets.unstaged.push(file);
      }
      continue;
    }

    if (section && line.startsWith('\t') && trimmed && !trimmed.startsWith('(')) {
      buckets[section].push(trimmed);
    }
  }

  const outParts = [];
  if (branchLine) {
    outParts.push(`[Branch] ${branchLine}`);
  }
  outParts.push(
    `[git status Summary] staged=${buckets.staged.length}, unstaged=${buckets.unstaged.length}, untracked=${buckets.untracked.length}, unmerged=${buckets.unmerged.length}${isShortFormat ? ' (short)' : ''}`,
  );

  const previewLimit = Math.min(lines.length, GIT_CORE_PREVIEW_LINES);
  const preview = [];
  let previewBytes = 0;
  let lastShown = 0;
  for (let i = 0; i < previewLimit; i += 1) {
    const rendered = `L${i + 1}: ${capDisplayLine(lines[i])}`;
    const bytes = Buffer.byteLength(rendered, 'utf8') + 1;
    if (previewBytes + bytes > GIT_CORE_PREVIEW_BYTES && preview.length > 0) break;
    preview.push(rendered);
    previewBytes += bytes;
    lastShown = i + 1;
  }

  outParts.push(`--- Core Preview [L1-L${lastShown}] ---`);
  outParts.push(preview.join('\n'));
  if (lastShown < lines.length) {
    outParts.push(
      `... [folded remaining ${lines.length - lastShown} status lines; see full archive L${lastShown + 1}-L${lines.length}]`,
    );
  }

  return {
    body: outParts.join('\n'),
    errorBlocksCount: buckets.unmerged.length > 0 ? 1 : 0,
  };
}

function foldGitDiff(lines) {
  const sections = [];
  const preamble = [];
  let current = null;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const diffMatch = line.match(GIT_DIFF_HEADER_RE);
    if (diffMatch) {
      if (current) {
        current.endLine = i;
        sections.push(current);
      }
      current = {
        path: diffMatch[2],
        startLine: i + 1,
        endLine: i + 1,
        additions: 0,
        deletions: 0,
        hunks: [],
        isBinary: false,
      };
      continue;
    }

    if (!current) {
      preamble.push({ lineNo: i + 1, text: line });
      continue;
    }

    if (GIT_HUNK_HEADER_RE.test(line)) {
      current.hunks.push({ lineNo: i + 1, header: capDisplayLine(line, 180) });
    } else if (/^Binary files .* differ$/i.test(line) || /^GIT binary patch$/i.test(line)) {
      current.isBinary = true;
    } else if (line.startsWith('+') && !line.startsWith('+++')) {
      current.additions += 1;
    } else if (line.startsWith('-') && !line.startsWith('---')) {
      current.deletions += 1;
    }
  }

  if (current) {
    current.endLine = lines.length;
    sections.push(current);
  }

  const totalAdd = sections.reduce((sum, s) => sum + s.additions, 0);
  const totalDel = sections.reduce((sum, s) => sum + s.deletions, 0);
  const outParts = [];

  if (preamble.length > 0) {
    const shownPre = preamble.slice(0, GIT_CORE_PREVIEW_LINES);
    outParts.push(`--- Commit / Header Info [L1-L${shownPre[shownPre.length - 1].lineNo}] ---`);
    for (const p of shownPre) {
      outParts.push(`L${p.lineNo}: ${capDisplayLine(p.text)}`);
    }
    if (preamble.length > shownPre.length) {
      outParts.push(`... [remaining ${preamble.length - shownPre.length} header lines in full archive]`);
    }
  }

  outParts.push(
    `[Diff File Manifest] ${sections.length} file(s), +${totalAdd} / -${totalDel} lines:`,
  );

  const maxFiles = Math.min(sections.length, 80);
  for (let i = 0; i < maxFiles; i += 1) {
    const sec = sections[i];
    const span = sec.endLine - sec.startLine + 1;
    const binTag = sec.isBinary ? ', binary' : '';
    outParts.push(
      `- ${sec.path} (+${sec.additions}/-${sec.deletions}${binTag}, ${span} lines) [L${sec.startLine}-L${sec.endLine}]`,
    );
    const maxHunks = Math.min(sec.hunks.length, 8);
    for (let h = 0; h < maxHunks; h += 1) {
      outParts.push(`  L${sec.hunks[h].lineNo}: ${sec.hunks[h].header}`);
    }
    if (sec.hunks.length > maxHunks) {
      outParts.push(`  ... (+${sec.hunks.length - maxHunks} more hunks in L${sec.startLine}-L${sec.endLine})`);
    }
  }
  if (sections.length > maxFiles) {
    outParts.push(`... [remaining ${sections.length - maxFiles} file diff(s) in full archive]`);
  }

  if (preamble.length === 0) {
    const previewLimit = Math.min(lines.length, GIT_CORE_PREVIEW_LINES);
    const preview = [];
    let previewBytes = 0;
    let lastShown = 0;
    for (let i = 0; i < previewLimit; i += 1) {
      const rendered = `L${i + 1}: ${capDisplayLine(lines[i])}`;
      const bytes = Buffer.byteLength(rendered, 'utf8') + 1;
      if (previewBytes + bytes > GIT_CORE_PREVIEW_BYTES && preview.length > 0) break;
      preview.push(rendered);
      previewBytes += bytes;
      lastShown = i + 1;
    }
    if (preview.length > 0) {
      outParts.push(`--- Core Diff Preview [L1-L${lastShown}] ---`);
      outParts.push(preview.join('\n'));
      if (lastShown < lines.length) {
        outParts.push(
          `... [folded remaining ${lines.length - lastShown} diff lines; inspect file ranges above via read_file]`,
        );
      }
    }
  }

  return {
    body: outParts.join('\n'),
    errorBlocksCount: 0,
  };
}

/**
 * Fold verbose `git status`, `git diff`, `git log`, and `git show` output with file manifests
 * and exact archive line pointers.
 *
 * @param {string[]} lines
 * @param {string} [tool]
 * @param {number} [exitCode]
 * @returns {{ body: string, errorBlocksCount: number }}
 */
export function foldGitLines(lines, tool = '', exitCode = 0) {
  if (!Array.isArray(lines) || lines.length === 0) {
    return { body: '', errorBlocksCount: exitCode !== 0 ? 1 : 0 };
  }

  const gitErrors = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (GIT_ERROR_RE.test(lines[i])) {
      gitErrors.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
    }
  }

  const hasDiffHeader = lines.some((l) => GIT_DIFF_HEADER_RE.test(l));
  if (hasDiffHeader) {
    const res = foldGitDiff(lines);
    if (gitErrors.length > 0) {
      return {
        body: `--- Git Errors ---\n${gitErrors.slice(0, 20).join('\n')}\n${res.body}`,
        errorBlocksCount: gitErrors.length,
      };
    }
    return res;
  }

  const looksLikeStatus =
    tool === 'git-status' ||
    lines.some(
      (l) =>
        /^On branch\s+/i.test(l) ||
        /^Changes to be committed:/i.test(l) ||
        /^Changes not staged for commit:/i.test(l) ||
        /^Untracked files:/i.test(l) ||
        GIT_STATUS_SHORT_RE.test(l),
    );
  if (looksLikeStatus) {
    const res = foldGitStatus(lines);
    if (gitErrors.length > 0) {
      return {
        body: `--- Git Errors ---\n${gitErrors.slice(0, 20).join('\n')}\n${res.body}`,
        errorBlocksCount: gitErrors.length + res.errorBlocksCount,
      };
    }
    return res;
  }

  let commitCount = 0;
  for (const line of lines) {
    if (/^commit\s+[0-9a-f]{7,40}\b/i.test(line)) {
      commitCount += 1;
    }
  }

  const outParts = [];
  if (gitErrors.length > 0) {
    outParts.push('--- Git Errors ---');
    outParts.push(gitErrors.slice(0, 20).join('\n'));
  }
  if (commitCount > 0) {
    outParts.push(`[git log Summary] Detected ${commitCount} commit(s)`);
  }

  const previewLimit = Math.min(lines.length, GIT_CORE_PREVIEW_LINES);
  const preview = [];
  let previewBytes = 0;
  let lastShown = 0;
  for (let i = 0; i < previewLimit; i += 1) {
    const rendered = `L${i + 1}: ${capDisplayLine(lines[i])}`;
    const bytes = Buffer.byteLength(rendered, 'utf8') + 1;
    if (previewBytes + bytes > GIT_CORE_PREVIEW_BYTES && preview.length > 0) break;
    preview.push(rendered);
    previewBytes += bytes;
    lastShown = i + 1;
  }

  outParts.push(`--- Core Content [L1-L${lastShown}] ---`);
  outParts.push(preview.join('\n'));
  if (lastShown < lines.length) {
    outParts.push(
      `... [folded remaining ${lines.length - lastShown} lines; see full archive L${lastShown + 1}-L${lines.length}]`,
    );
  }

  return {
    body: outParts.join('\n'),
    errorBlocksCount: gitErrors.length > 0 ? gitErrors.length : exitCode !== 0 ? 1 : 0,
  };
}

/**
 * Fold generic command output keeping head (20 lines), budgeted middle error blocks, and tail (25 lines).
 *
 * @param {string[]} lines
 * @param {number} [exitCode]
 * @returns {{ body: string, errorBlocksCount: number }}
 */
export function foldGenericLines(lines, exitCode = 0) {
  if (!Array.isArray(lines) || lines.length === 0) {
    return { body: '', errorBlocksCount: exitCode !== 0 ? 1 : 0 };
  }

  const total = lines.length;
  const headEnd = Math.min(total - 1, 19);
  const tailStart = Math.max(0, total - 25);

  const errorIntervals = [];
  for (let i = 0; i < total; i += 1) {
    if (GENERIC_ERROR_RE.test(lines[i])) {
      errorIntervals.push({
        start: Math.max(0, i - 2),
        end: Math.min(total - 1, i + 2),
      });
    }
  }
  const mergedErrors = mergeIntervals(errorIntervals);
  const errorBlocksCount = mergedErrors.length > 0 ? mergedErrors.length : exitCode !== 0 ? 1 : 0;

  const middleIntervals = [];
  let middleBytes = 0;
  const overflowRanges = [];

  for (const iv of mergedErrors) {
    const clippedStart = Math.max(iv.start, headEnd + 1);
    const clippedEnd = Math.min(iv.end, tailStart - 1);
    if (clippedStart > clippedEnd) continue;

    let ivBytes = 0;
    for (let i = clippedStart; i <= clippedEnd; i += 1) {
      ivBytes += Buffer.byteLength(`L${i + 1}: ${capDisplayLine(lines[i])}`, 'utf8') + 1;
    }

    if (middleBytes + ivBytes <= GENERIC_ERROR_BUDGET_BYTES) {
      middleIntervals.push({ start: clippedStart, end: clippedEnd });
      middleBytes += ivBytes;
    } else {
      overflowRanges.push(formatLineRange(clippedStart, clippedEnd));
    }
  }

  const allIntervals = mergeIntervals([
    { start: 0, end: headEnd },
    ...middleIntervals,
    { start: tailStart, end: total - 1 },
  ]);

  const outParts = [];
  let prevEnd = -1;

  for (const iv of allIntervals) {
    if (iv.start > prevEnd + 1) {
      const skipped = iv.start - prevEnd - 1;
      outParts.push(`... [folded ${skipped} lines: ${formatLineRange(prevEnd + 1, iv.start - 1)}] ...`);
    }
    for (let i = iv.start; i <= iv.end; i += 1) {
      outParts.push(`L${i + 1}: ${capDisplayLine(lines[i])}`);
    }
    prevEnd = iv.end;
  }

  if (overflowRanges.length > 0) {
    outParts.push(
      `... [remaining ${overflowRanges.length} error context block(s) in full archive: ${overflowRanges.slice(0, 8).join(', ')}]`,
    );
  }

  return {
    body: outParts.join('\n'),
    errorBlocksCount,
  };
}

/**
 * Strip ANSI/VT100 escape sequences (CSI/OSC/SGR/DCS) and collapse intra-line progress carriage
 * returns (`\r`) to each line's final visible terminal state while preserving newline count 1-to-1.
 *
 * @param {string} text
 * @returns {string}
 */
export function stripAnsi(text) {
  if (text === null || text === undefined) return '';
  let str = String(text);
  if (!str) return '';

  str = str
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_DCS_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(ANSI_CHARSET_RE, '')
    .replace(ANSI_TWO_BYTE_RE, '')
    .replace(BELL_CHAR_RE, '');

  str = str.replace(/\r\n/g, '\n');

  if (!str.includes('\r')) {
    return str;
  }

  return str
    .split('\n')
    .map((line) => {
      if (!line.includes('\r')) return line;
      const segments = line.split('\r');
      for (let i = segments.length - 1; i >= 0; i -= 1) {
        if (segments[i].length > 0) {
          return segments[i];
        }
      }
      return '';
    })
    .join('\n');
}

function parseNodeTestSummary(lines) {
  let seen = false;
  let tests = null;
  let pass = 0;
  let fail = 0;
  let cancelled = 0;
  let skipped = 0;
  let todo = 0;

  for (const line of lines) {
    const m = /^\s*(?:#|\u2139)\s*(tests|pass|fail|cancelled|skipped|todo)\s+(\d+)\s*$/i.exec(line);
    if (!m) continue;
    seen = true;
    const key = m[1].toLowerCase();
    const val = Number(m[2]);
    if (key === 'tests') tests = val;
    else if (key === 'pass') pass = val;
    else if (key === 'fail') fail = val;
    else if (key === 'cancelled') cancelled = val;
    else if (key === 'skipped') skipped = val;
    else if (key === 'todo') todo = val;
  }

  if (!seen || tests === null) return null;

  const failedTotal = fail + cancelled;
  const skippedTotal = skipped + todo;
  const executed = pass + failedTotal;

  return {
    framework: 'node:test',
    executed,
    passed: pass,
    failed: failedTotal,
    skipped: skippedTotal,
    vacuousZero: tests === 0 || executed === 0,
  };
}

function parseVitestSummary(lines, fullText) {
  const hasVitestMarkers =
    /^\s*Test Files\s+/m.test(fullText) ||
    /\bVITEST\b/.test(fullText) ||
    /No test files found/i.test(fullText);

  let matchedLine = null;
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const m = /^\s*Tests\s{2,}(.+)$/.exec(lines[i]);
    if (m && /\b(?:passed|failed|skipped|todo)\b/i.test(m[1])) {
      matchedLine = m[1];
      break;
    }
  }

  if (matchedLine) {
    const passed = Number(/(\d+)\s+passed\b/i.exec(matchedLine)?.[1] ?? 0);
    const failed = Number(/(\d+)\s+failed\b/i.exec(matchedLine)?.[1] ?? 0);
    const skipped =
      Number(/(\d+)\s+skipped\b/i.exec(matchedLine)?.[1] ?? 0) +
      Number(/(\d+)\s+todo\b/i.exec(matchedLine)?.[1] ?? 0);
    const executed = passed + failed;
    return {
      framework: 'vitest',
      executed,
      passed,
      failed,
      skipped,
      vacuousZero: executed === 0,
    };
  }

  if (hasVitestMarkers && /No test files found/i.test(fullText)) {
    return {
      framework: 'vitest',
      executed: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      vacuousZero: true,
    };
  }

  return null;
}

function parseJestSummary(lines, fullText) {
  let matchedLine = null;
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const m = /^\s*Tests:\s*(.+)$/.exec(lines[i]);
    if (m && /\b(?:passed|failed|skipped|pending|todo|total)\b/i.test(m[1])) {
      matchedLine = m[1];
      break;
    }
  }

  if (matchedLine) {
    const passed = Number(/(\d+)\s+passed\b/i.exec(matchedLine)?.[1] ?? 0);
    const failed = Number(/(\d+)\s+failed\b/i.exec(matchedLine)?.[1] ?? 0);
    const skipped =
      Number(/(\d+)\s+skipped\b/i.exec(matchedLine)?.[1] ?? 0) +
      Number(/(\d+)\s+pending\b/i.exec(matchedLine)?.[1] ?? 0) +
      Number(/(\d+)\s+todo\b/i.exec(matchedLine)?.[1] ?? 0);
    const executed = passed + failed;
    return {
      framework: 'jest',
      executed,
      passed,
      failed,
      skipped,
      vacuousZero: executed === 0,
    };
  }

  if (/No tests found(?:,\s*exiting with code \d+)?/i.test(fullText)) {
    return {
      framework: 'jest',
      executed: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      vacuousZero: true,
    };
  }

  return null;
}

function parsePytestSummary(lines, fullText) {
  let summaryContent = null;
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const m = /={2,}\s*(.+?)\s+in\s+\d+(?:\.\d+)?s\b.*={2,}/i.exec(lines[i]);
    if (m) {
      summaryContent = m[1];
      break;
    }
  }

  if (summaryContent) {
    if (/\bno tests ran\b/i.test(summaryContent)) {
      return {
        framework: 'pytest',
        executed: 0,
        passed: 0,
        failed: 0,
        skipped: 0,
        vacuousZero: true,
      };
    }

    const passed =
      Number(/(\d+)\s+passed\b/i.exec(summaryContent)?.[1] ?? 0) +
      Number(/(\d+)\s+xpassed\b/i.exec(summaryContent)?.[1] ?? 0);
    const failed =
      Number(/(\d+)\s+failed\b/i.exec(summaryContent)?.[1] ?? 0) +
      Number(/(\d+)\s+errors?\b/i.exec(summaryContent)?.[1] ?? 0);
    const xfailed = Number(/(\d+)\s+xfailed\b/i.exec(summaryContent)?.[1] ?? 0);
    const skipped = Number(/(\d+)\s+skipped\b/i.exec(summaryContent)?.[1] ?? 0);
    const deselected = Number(/(\d+)\s+deselected\b/i.exec(summaryContent)?.[1] ?? 0);

    const hasRecognizedMetric =
      passed > 0 ||
      failed > 0 ||
      xfailed > 0 ||
      skipped > 0 ||
      deselected > 0;

    if (hasRecognizedMetric) {
      const executed = passed + failed + xfailed;
      return {
        framework: 'pytest',
        executed,
        passed: passed + xfailed,
        failed,
        skipped,
        vacuousZero: executed === 0,
      };
    }
  }

  if (/^\s*collected\s+0\s+items\b/m.test(fullText) || /\bno tests ran in \d/i.test(fullText)) {
    return {
      framework: 'pytest',
      executed: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      vacuousZero: true,
    };
  }

  return null;
}

function parseCargoTestSummary(lines) {
  let matched = false;
  let passed = 0;
  let failed = 0;
  let skipped = 0;

  for (const line of lines) {
    const m = /^\s*test result:\s*(?:ok|FAILED)\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored;/i.exec(line);
    if (!m) continue;
    matched = true;
    passed += Number(m[1]);
    failed += Number(m[2]);
    skipped += Number(m[3]);
  }

  if (!matched) return null;

  const executed = passed + failed;
  return {
    framework: 'cargo-test',
    executed,
    passed,
    failed,
    skipped,
    vacuousZero: executed === 0,
  };
}

function parseGoTestSummary(lines) {
  let verbosePass = 0;
  let verboseFail = 0;
  let verboseSkip = 0;
  let okPackages = 0;
  let failPackages = 0;
  let noTestsPackages = 0;
  let noTestFilesPackages = 0;
  let sawNoTestsWarning = false;

  for (const line of lines) {
    if (/^\s*---\s+PASS:\s+/.test(line)) {
      verbosePass += 1;
      continue;
    }
    if (/^\s*---\s+FAIL:\s+/.test(line)) {
      verboseFail += 1;
      continue;
    }
    if (/^\s*---\s+SKIP:\s+/.test(line)) {
      verboseSkip += 1;
      continue;
    }
    if (/testing:\s+warning:\s+no tests to run/i.test(line)) {
      sawNoTestsWarning = true;
      continue;
    }
    const okMatch = /^\s*ok\s+\S+\s+(?:\d+(?:\.\d+)?s|\(cached\))(.*)$/.exec(line);
    if (okMatch) {
      if (/\[no tests to run\]/i.test(okMatch[1])) {
        noTestsPackages += 1;
      } else {
        okPackages += 1;
      }
      continue;
    }
    if (/^\s*FAIL\s+\S+\s+(?:\d+(?:\.\d+)?s|\[(?:build|setup) failed\])/.test(line)) {
      failPackages += 1;
      continue;
    }
    if (/^\s*\?\s+\S+\s+\[no test files\]/i.test(line)) {
      noTestFilesPackages += 1;
    }
  }

  const hasVerbose = verbosePass > 0 || verboseFail > 0 || verboseSkip > 0;
  const hasPkgLines = okPackages > 0 || failPackages > 0 || noTestsPackages > 0 || noTestFilesPackages > 0;

  if (!hasVerbose && !hasPkgLines && !sawNoTestsWarning) {
    return null;
  }

  // `go test -v -run ^$` prints "testing: warning: no tests to run" followed by "ok pkg 0.002s"
  // without "[no tests to run]". Never count package ok lines when zero tests executed.
  if (sawNoTestsWarning && verbosePass === 0 && verboseFail === 0 && failPackages === 0) {
    return {
      framework: 'go-test',
      executed: 0,
      passed: 0,
      failed: 0,
      skipped: verboseSkip,
      vacuousZero: true,
    };
  }

  if (hasVerbose) {
    const failed = verboseFail > 0 ? verboseFail : failPackages;
    const executed = verbosePass + failed;
    return {
      framework: 'go-test',
      executed,
      passed: verbosePass,
      failed,
      skipped: verboseSkip,
      vacuousZero: executed === 0,
    };
  }

  const executed = okPackages + failPackages;
  return {
    framework: 'go-test',
    executed,
    passed: okPackages,
    failed: failPackages,
    skipped: 0,
    vacuousZero: executed === 0 && (noTestsPackages > 0 || noTestFilesPackages > 0 || sawNoTestsWarning),
  };
}

function parseUnittestSummary(lines) {
  let ranCount = null;
  let ranIdx = -1;

  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const m = /^\s*Ran\s+(\d+)\s+tests?\s+in\s+\d+(?:\.\d+)?s\b/.exec(lines[i]);
    if (m) {
      ranCount = Number(m[1]);
      ranIdx = i;
      break;
    }
  }

  if (ranCount === null) return null;

  let failures = 0;
  let errors = 0;
  let skipped = 0;
  let unexpectedSuccesses = 0;

  for (let i = ranIdx + 1; i < Math.min(lines.length, ranIdx + 6); i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    const statusMatch = /^(?:OK|FAILED|NO TESTS RAN)(?:\s*\(([^)]+)\))?$/.exec(line);
    if (statusMatch) {
      const details = statusMatch[1] || '';
      failures = Number(/failures=(\d+)/i.exec(details)?.[1] ?? 0);
      errors = Number(/errors=(\d+)/i.exec(details)?.[1] ?? 0);
      skipped = Number(/skipped=(\d+)/i.exec(details)?.[1] ?? 0);
      unexpectedSuccesses = Number(/unexpected successes=(\d+)/i.exec(details)?.[1] ?? 0);
      break;
    }
  }

  const failed = failures + errors + unexpectedSuccesses;
  const passed = Math.max(0, ranCount - failed - skipped);
  const executed = passed + failed;

  return {
    framework: 'unittest',
    executed,
    passed,
    failed,
    skipped,
    vacuousZero: ranCount === 0 || executed === 0,
  };
}

/**
 * Parse test runner output across common frameworks (`node:test`, `vitest`, `jest`, `pytest`,
 * `cargo test`, `go test`, `unittest`) to detect actual executed test counts and flag
 * vacuous zero-test runs (`exit 0` with `executed === 0`).
 *
 * @param {string} text
 * @param {string} [category]
 * @returns {{ framework: string | null, executed: number | null, passed: number, failed: number, skipped: number, vacuousZero: boolean }}
 */
export function extractTestExecutionSummary(text, category = 'test') {
  const clean = stripAnsi(text ?? '');
  const lines = splitLogicalLines(clean);

  const parsers = [
    () => parseNodeTestSummary(lines),
    () => parseVitestSummary(lines, clean),
    () => parseJestSummary(lines, clean),
    () => parsePytestSummary(lines, clean),
    () => parseCargoTestSummary(lines),
    () => parseGoTestSummary(lines),
    () => parseUnittestSummary(lines),
  ];

  for (const parse of parsers) {
    const res = parse();
    if (res) {
      return res;
    }
  }

  if (
    String(category || 'test').toLowerCase() === 'test' &&
    /\b(?:0\s+tests?\s+(?:run|ran|executed|passed)|no\s+tests?\s+(?:found|ran|to\s+run|matched|executed))\b/i.test(clean)
  ) {
    return {
      framework: 'generic',
      executed: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      vacuousZero: true,
    };
  }

  return {
    framework: null,
    executed: null,
    passed: 0,
    failed: 0,
    skipped: 0,
    vacuousZero: false,
  };
}

/**
 * Fold noisy command output into a high-SNR pure-English summary with exact archive line pointers,
 * passing short outputs through untouched.
 *
 * @param {{
 *   command?: string,
 *   category?: string,
 *   tool?: string,
 *   stdout?: string,
 *   stderr?: string,
 *   exitCode?: number,
 *   durationMs?: number,
 *   logPath?: string,
 *   maxLines?: number,
 *   maxBytes?: number,
 *   redact?: boolean,
 * }} [params]
 */
export function foldCommandOutput({
  command = '',
  category = 'generic',
  tool = '',
  stdout = '',
  stderr = '',
  exitCode = 0,
  durationMs = 0,
  logPath = '',
  maxLines = DEFAULT_MAX_LINES,
  maxBytes = DEFAULT_MAX_BYTES,
  redact = true,
} = {}) {
  const combinedRaw = combineRawStreams(stdout, stderr);
  const rawBytes = Buffer.byteLength(combinedRaw, 'utf8');
  const rawLines = splitLogicalLines(combinedRaw).length;
  const rawTokens = estimateTokens(combinedRaw);

  const effectiveMaxLines = toPositiveInt(maxLines, DEFAULT_MAX_LINES);
  const effectiveMaxBytes = toPositiveInt(maxBytes, DEFAULT_MAX_BYTES);

  if (rawLines <= effectiveMaxLines && rawBytes <= effectiveMaxBytes) {
    const normalizedCat = String(category || 'generic').trim().toLowerCase();
    return {
      folded: false,
      output: combinedRaw,
      rawBytes,
      rawLines,
      rawTokens,
      foldedBytes: rawBytes,
      foldedLines: rawLines,
      foldedTokens: rawTokens,
      savedTokens: 0,
      reductionPct: 0,
      errorBlocksCount: 0,
      redactedCount: 0,
      testSummary: normalizedCat === 'test' ? extractTestExecutionSummary(combinedRaw, normalizedCat) : null,
    };
  }

  const clean = stripAnsi(combinedRaw);
  const redactRes = redactSensitive(clean, { enabled: redact !== false });
  const sanitized = redactRes.text;
  const redactedCount = redactRes.count;
  const lines = splitLogicalLines(sanitized);

  const normalizedCategory = String(category || 'generic').trim().toLowerCase();
  const safeTool = String(tool || '').trim();
  const safeExitCode = Number.isInteger(exitCode) ? exitCode : Number(exitCode) || 0;
  const safeDurationMs = Number.isFinite(Number(durationMs)) ? Math.max(0, Math.round(Number(durationMs))) : 0;

  let extracted;
  switch (normalizedCategory) {
    case 'test':
      extracted = foldTestLines(lines, safeExitCode);
      break;
    case 'typecheck':
    case 'lint':
      extracted = foldDiagnosticLines(lines, safeExitCode);
      break;
    case 'git':
      extracted = foldGitLines(lines, safeTool, safeExitCode);
      break;
    default:
      extracted = foldGenericLines(lines, safeExitCode);
      break;
  }

  const body = extracted.body || '';
  const bodyLinesCount = splitLogicalLines(body).length;
  const label = safeTool || normalizedCategory || 'generic';
  const displayLogPath = typeof logPath === 'string' && logPath.trim() ? logPath.trim() : '(not archived)';
  const totalArchiveLines = lines.length;
  const rangeTag = totalArchiveLines > 0 ? `L1-L${totalArchiveLines}` : '0 lines';
  const footer = `[SoberLoop] Full archive: ${displayLogPath} (${rangeTag}; use read_file with line ranges for full details)`;

  const assemble = (foldedLinesVal, savedTokensVal, reductionPctVal) => {
    const header = `[SoberLoop folded: ${label} | exit=${safeExitCode} | ${safeDurationMs}ms | ${rawLines}L -> ${foldedLinesVal}L | saved ~${savedTokensVal} tok (-${reductionPctVal}%) | full log: ${displayLogPath} (${rangeTag})]`;
    return body ? `${header}\n${body}\n${footer}` : `${header}\n${footer}`;
  };

  // Fixed-point convergence (up to 3 passes) so header metrics match final output
  const finalFoldedLines = 2 + bodyLinesCount;
  let estSavedTokens = rawTokens;
  let estReductionPct = rawTokens > 0 ? 100 : 0;
  let output = '';
  let foldedTokens = 0;
  let savedTokens = 0;
  let reductionPct = 0;

  for (let pass = 0; pass < 3; pass += 1) {
    output = assemble(finalFoldedLines, estSavedTokens, estReductionPct);
    foldedTokens = estimateTokens(output);
    savedTokens = Math.max(0, rawTokens - foldedTokens);
    reductionPct =
      rawTokens > 0
        ? Math.max(0, Math.min(100, Number(((savedTokens / rawTokens) * 100).toFixed(1))))
        : 0;
    if (savedTokens === estSavedTokens && reductionPct === estReductionPct) {
      break;
    }
    estSavedTokens = savedTokens;
    estReductionPct = reductionPct;
  }

  const foldedBytes = Buffer.byteLength(output, 'utf8');
  const foldedLines = splitLogicalLines(output).length;

  return {
    folded: true,
    output,
    command: typeof command === 'string' ? command : '',
    rawBytes,
    rawLines,
    rawTokens,
    foldedBytes,
    foldedLines,
    foldedTokens,
    savedTokens,
    reductionPct,
    errorBlocksCount: extracted.errorBlocksCount,
    failureRanges: Array.isArray(extracted.failureRanges) ? extracted.failureRanges : [],
    redactedCount,
    testSummary: normalizedCategory === 'test' ? extractTestExecutionSummary(sanitized, normalizedCategory) : null,
  };
}

/**
 * Archive command output into a 64-slot partitioned ring buffer under cross-process lock,
 * overwriting fixed slots atomically without ever invoking filesystem delete APIs:
 * - 16 failure-protected slots (`logs/fail-00.txt` .. `logs/fail-15.txt`) for `exitCode !== 0`
 * - 48 normal slots (`logs/log-00.txt` .. `logs/log-47.txt`) for `exitCode === 0`
 * Enforces a per-slot byte cap (default 2 MiB), preserving head + truncation marker + tail
 * with exact line-number mapping, and strips ANSI escapes by default for clean inspection.
 *
 * @param {string} dataDir
 * @param {object | string} [entry]
 * @returns {{
 *   bucket: 'fail' | 'normal',
 *   slotIndex: number,
 *   slotId: string,
 *   logPath: string,
 *   archivedAt: string,
 *   redactedCount: number,
 *   rawBytes: number,
 *   archivedBytes: number,
 *   rawLines: number,
 *   archivedLines: number,
 *   truncated: boolean,
 *   lineMap: object | null,
 *   failureRanges: Array<{ startLine: number, endLine: number, range: string }>,
 * }}
 */
export function archiveOutputToRingSlot(dataDir, entry = {}) {
  if (typeof dataDir !== 'string' || !dataDir.trim()) {
    throw new Error('dataDir must be a non-empty path');
  }

  const failSlots = toPositiveInt(entry?.failSlots, DEFAULT_FAIL_SLOTS);
  const normalSlots = toPositiveInt(entry?.normalSlots, DEFAULT_NORMAL_SLOTS);
  const maxSlotBytes = toPositiveInt(entry?.maxSlotBytes, MAX_SLOT_BYTES);
  const exitCode = Number.isInteger(entry?.exitCode) ? entry.exitCode : Number(entry?.exitCode ?? 0) || 0;
  const bucket = exitCode !== 0 ? 'fail' : 'normal';

  const logsDir = join(dataDir, 'logs');
  const lockPath = join(dataDir, 'logs.lock');
  const indexPath = join(logsDir, 'logs-index.json');

  return withLock(lockPath, () => {
    ensureDir(logsDir);

    const existing = readJsonSafe(indexPath, null);
    const prevNextFailSlot =
      existing && Number.isInteger(existing.nextFailSlot) && existing.nextFailSlot >= 0
        ? existing.nextFailSlot % failSlots
        : 0;
    const prevNextNormalSlot =
      existing && Number.isInteger(existing.nextNormalSlot) && existing.nextNormalSlot >= 0
        ? existing.nextNormalSlot % normalSlots
        : existing && Number.isInteger(existing.nextSlot) && existing.nextSlot >= 0
          ? existing.nextSlot % normalSlots
          : 0;
    const prevTotalArchived =
      existing && Number.isInteger(existing.totalArchived) && existing.totalArchived >= 0
        ? existing.totalArchived
        : 0;
    const prevEntries = existing && Array.isArray(existing.entries) ? existing.entries : [];

    const slotIndex = bucket === 'fail' ? prevNextFailSlot : prevNextNormalSlot;
    const prefix = bucket === 'fail' ? 'fail' : 'log';
    const slotId = `${prefix}-${String(slotIndex).padStart(2, '0')}`;
    const slotFileName = `${slotId}.txt`;
    const logPath = join(logsDir, slotFileName);

    if (!isPathInsideDir(logPath, logsDir)) {
      throw new Error('Resolved ring slot path escaped logs directory');
    }

    const rawText =
      typeof entry === 'string'
        ? entry
        : typeof entry?.content === 'string'
          ? entry.content
          : typeof entry?.rawOutput === 'string'
            ? entry.rawOutput
            : typeof entry?.output === 'string'
              ? entry.output
              : combineRawStreams(entry?.stdout ?? '', entry?.stderr ?? '');

    const shouldStripAnsi = typeof entry === 'object' && entry !== null ? entry.stripAnsi !== false : true;
    const shouldRedact = typeof entry === 'object' && entry !== null ? entry.redact !== false : true;

    const ansiProcessed = shouldStripAnsi ? stripAnsi(rawText) : rawText;
    const redactedBody = redactSensitive(ansiProcessed, { enabled: shouldRedact });
    const capped = capArchiveContentToBytes(redactedBody.text, maxSlotBytes);

    atomicWriteFile(logPath, capped.text);

    const archivedLinesList = splitLogicalLines(capped.text);
    const failureRanges = detectFailureRanges(archivedLinesList).slice(0, 32);

    const rawCommand = typeof entry?.command === 'string' ? entry.command : '';
    const safeCommand = truncateInlineText(
      redactSensitive(rawCommand, { enabled: shouldRedact }).text,
      200,
    );
    const archivedAt = typeof nowIso === 'function' ? nowIso() : new Date().toISOString();
    const rawTokens = estimateTokens(redactedBody.text);

    const runId =
      typeof entry?.runId === 'string'
        ? entry.runId
        : typeof entry?.qid === 'string'
          ? entry.qid
          : typeof entry?.sid === 'string'
            ? entry.sid
            : '';
    const cid =
      typeof entry?.cid === 'string'
        ? entry.cid
        : typeof entry?.conversationId === 'string'
          ? entry.conversationId
          : '';

    const meta = {
      bucket,
      slotIndex,
      slot: slotIndex,
      slotId,
      logPath,
      archivedAt,
      createdAt: archivedAt,
      runId,
      qid: runId,
      cid,
      conversationId: cid,
      command: safeCommand,
      category: typeof entry?.category === 'string' && entry.category.trim() ? entry.category.trim() : 'generic',
      tool: typeof entry?.tool === 'string' ? entry.tool.trim() : '',
      exitCode,
      durationMs: Number.isFinite(Number(entry?.durationMs)) ? Math.max(0, Math.round(Number(entry.durationMs))) : 0,
      rawBytes: capped.originalBytes,
      archivedBytes: capped.archivedBytes,
      rawLines: capped.originalLines,
      archivedLines: capped.archivedLines,
      truncated: capped.truncated,
      omittedLines: capped.omittedLines,
      omittedBytes: capped.omittedBytes,
      lineMap: capped.lineMap,
      failureRanges,
      rawTokens,
      redactedCount: redactedBody.count,
    };

    const filteredPrev = prevEntries.filter((item) => {
      if (!item || typeof item !== 'object') return false;
      const itemBucket = item.bucket === 'fail' ? 'fail' : 'normal';
      const itemSlot = Number.isInteger(item.slotIndex) ? item.slotIndex : item.slot;
      return !(itemBucket === bucket && itemSlot === slotIndex);
    });

    // Enforce independent per-bucket caps so high-frequency normal logs never evict failure records
    const nextFailEntries = [];
    const nextNormalEntries = [];
    for (const item of [meta, ...filteredPrev]) {
      const itemBucket = item.bucket === 'fail' ? 'fail' : 'normal';
      if (itemBucket === 'fail') {
        if (nextFailEntries.length < failSlots) nextFailEntries.push(item);
      } else if (nextNormalEntries.length < normalSlots) {
        nextNormalEntries.push(item);
      }
    }

    const nextEntries = [...nextFailEntries, ...nextNormalEntries].sort((a, b) =>
      String(b.archivedAt || '').localeCompare(String(a.archivedAt || '')),
    );

    const nextFailSlot = bucket === 'fail' ? (slotIndex + 1) % failSlots : prevNextFailSlot;
    const nextNormalSlot = bucket === 'normal' ? (slotIndex + 1) % normalSlots : prevNextNormalSlot;

    const nextIndex = {
      version: 2,
      failSlots,
      normalSlots,
      slotCount: failSlots + normalSlots,
      maxSlotBytes,
      nextFailSlot,
      nextNormalSlot,
      nextSlot: nextNormalSlot,
      totalArchived: prevTotalArchived + 1,
      updatedAt: archivedAt,
      entries: nextEntries,
    };

    writeJsonAtomic(indexPath, nextIndex);

    return {
      bucket,
      slotIndex,
      slotId,
      logPath,
      archivedAt,
      redactedCount: redactedBody.count,
      rawBytes: capped.originalBytes,
      archivedBytes: capped.archivedBytes,
      rawLines: capped.originalLines,
      archivedLines: capped.archivedLines,
      truncated: capped.truncated,
      lineMap: capped.lineMap,
      failureRanges,
    };
  });
}

/**
 * Read-only lookup of the most recent archived log metadata entries from `logs/logs-index.json`.
 *
 * @param {string} dataDir
 * @param {number} [limit]
 * @param {{ bucket?: 'all' | 'fail' | 'normal' }} [options]
 * @returns {Array<object>}
 */
export function readRecentLogs(dataDir, limit = 10, options = {}) {
  if (typeof dataDir !== 'string' || !dataDir.trim()) {
    return [];
  }

  const indexPath = join(dataDir, 'logs', 'logs-index.json');
  const existing = readJsonSafe(indexPath, null);
  if (!existing || typeof existing !== 'object' || !Array.isArray(existing.entries)) {
    return [];
  }

  const bucketFilter = typeof options?.bucket === 'string' ? options.bucket.toLowerCase() : 'all';
  const filtered =
    bucketFilter === 'fail' || bucketFilter === 'normal'
      ? existing.entries.filter((item) => (item?.bucket === 'fail' ? 'fail' : 'normal') === bucketFilter)
      : existing.entries;

  const maxSlots = DEFAULT_FAIL_SLOTS + DEFAULT_NORMAL_SLOTS;
  const effectiveLimit = Number.isFinite(Number(limit))
    ? Math.max(0, Math.min(maxSlots, Math.floor(Number(limit))))
    : 10;

  return filtered.slice(0, effectiveLimit);
}
