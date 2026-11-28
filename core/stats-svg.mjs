import { truncateVisual } from './fs-utils.mjs';
import { redactSensitive } from './redact.mjs';

const XML_ILLEGAL_RE =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/**
 * Escape text safely for XML/SVG attribute and element content, stripping XML 1.0 illegal
 * control characters and unpaired UTF-16 surrogates.
 *
 * @param {unknown} str
 * @returns {string}
 */
export function escapeXml(str) {
  return String(str ?? '')
    .replace(XML_ILLEGAL_RE, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toNonNegNumber(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function toNonNegInt(value) {
  return Math.floor(toNonNegNumber(value));
}

function firstDefined(...values) {
  for (const val of values) {
    if (val !== undefined && val !== null) return val;
  }
  return undefined;
}

function formatCompact(value) {
  const v = toNonNegNumber(value);
  if (v >= 1e18) return '999P+';
  if (v >= 1e15) return `${(v / 1e15).toFixed(2)}P`;
  if (v >= 1e12) return `${(v / 1e12).toFixed(2)}T`;
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)}B`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)}M`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)}K`;
  return String(Math.round(v));
}

function scrubSensitive(text) {
  const raw = String(text ?? '');
  if (!raw) return '';
  try {
    const res = redactSensitive(raw, { enabled: true });
    if (typeof res === 'string') return res;
    if (res && typeof res.text === 'string') return res.text;
  } catch {
    // Fallback to raw text if redactor fails unexpectedly
  }
  return raw;
}

function safeVisualClip(text, maxUnits) {
  const cleaned = String(text ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!cleaned) return '';
  try {
    const clipped = truncateVisual(cleaned, maxUnits);
    if (typeof clipped === 'string') return clipped;
  } catch {
    // Fallback below
  }
  return cleaned.length > maxUnits ? `${cleaned.slice(0, Math.max(1, maxUnits - 1))}...` : cleaned;
}

function resolveCommandLabel(item) {
  if (!item || typeof item !== 'object') return 'command';
  const cmd = typeof item.command === 'string' ? item.command.trim() : '';
  if (cmd) return cmd;
  const tool = typeof item.tool === 'string' ? item.tool.trim() : '';
  const category = typeof item.category === 'string' ? item.category.trim() : '';
  if (tool && category && tool !== category) return `${tool} (${category})`;
  return tool || category || 'command';
}

const THEMES = Object.freeze({
  dark: Object.freeze({
    idPrefix: 'sl-dark',
    bgStart: '#0d1117',
    bgEnd: '#111827',
    glowColor: '#10b981',
    glowOpacity: '0.15',
    frameStroke: '#263042',
    divider: '#21262d',
    panelBg: '#161b22',
    panelStroke: '#263042',
    rowBg: '#0d1117',
    rowStroke: '#21262d',
    logoBg: '#161b22',
    logoStroke: '#263042',
    logoStart: '#22d3ee',
    logoEnd: '#34d399',
    titleText: '#f0f6fc',
    bodyText: '#c9d1d9',
    mutedText: '#8b949e',
    subtleText: '#6e7681',
    headerPillBg: '#0d2f23',
    headerPillStroke: '#2ea043',
    headerPillText: '#3fb950',
    demoPillBg: '#1f2937',
    demoPillStroke: '#374151',
    demoPillText: '#9ca3af',
    kpiTokens: '#3fb950',
    kpiFolded: '#58a6ff',
    kpiBlockedActive: '#e3b341',
    kpiBlockedIdle: '#8b949e',
    kpiRelays: '#bc8cff',
    barTrack: '#21262d',
    barBeforeStart: '#f97316',
    barBeforeEnd: '#ef4444',
    barAfterStart: '#22d3ee',
    barAfterEnd: '#34d399',
    rawValueColor: '#f85149',
    foldedValueColor: '#3fb950',
    rowBadgeBg: '#0d2f23',
    rowBadgeStroke: '#238636',
    rowBadgeText: '#3fb950',
  }),
  light: Object.freeze({
    idPrefix: 'sl-light',
    bgStart: '#ffffff',
    bgEnd: '#f6f8fa',
    glowColor: '#059669',
    glowOpacity: '0.09',
    frameStroke: '#d0d7de',
    divider: '#d8dee4',
    panelBg: '#f6f8fa',
    panelStroke: '#d0d7de',
    rowBg: '#ffffff',
    rowStroke: '#d8dee4',
    logoBg: '#ffffff',
    logoStroke: '#d0d7de',
    logoStart: '#0284c7',
    logoEnd: '#059669',
    titleText: '#1f2328',
    bodyText: '#24292f',
    mutedText: '#57606a',
    subtleText: '#6e7781',
    headerPillBg: '#dafbe1',
    headerPillStroke: '#4ac26b',
    headerPillText: '#1a7f37',
    demoPillBg: '#eaeef2',
    demoPillStroke: '#d0d7de',
    demoPillText: '#57606a',
    kpiTokens: '#1a7f37',
    kpiFolded: '#0969da',
    kpiBlockedActive: '#9a6700',
    kpiBlockedIdle: '#57606a',
    kpiRelays: '#8250df',
    barTrack: '#eaeef2',
    barBeforeStart: '#ea580c',
    barBeforeEnd: '#dc2626',
    barAfterStart: '#0284c7',
    barAfterEnd: '#059669',
    rawValueColor: '#cf222e',
    foldedValueColor: '#1a7f37',
    rowBadgeBg: '#dafbe1',
    rowBadgeStroke: '#4ac26b',
    rowBadgeText: '#1a7f37',
  }),
});

/**
 * Render a self-contained, XML-safe, theme-aware (`dark` | `light`) 780x310 SVG telemetry card
 * showcasing SoberLoop's four core KPIs:
 * 1. Tokens Saved
 * 2. Commands Folded
 * 3. Fake Greens Blocked
 * 4. Clean Relays Completed
 *
 * @param {object} [stats]
 * @param {{ theme?: 'dark' | 'light' }} [options]
 * @returns {string}
 */
export function renderStatsSvg(stats = {}, options = {}) {
  const requestedTheme = String(options?.theme ?? stats?.theme ?? 'dark').trim().toLowerCase();
  const palette = requestedTheme === 'light' ? THEMES.light : THEMES.dark;
  const p = palette.idPrefix;

  const commandsFolded = toNonNegInt(
    firstDefined(stats?.commandsFolded, stats?.totalFolds),
  );
  const totalPassthroughs = toNonNegInt(stats?.totalPassthroughs);
  const totalRawTokens = toNonNegInt(stats?.totalRawTokens);
  const totalFoldedTokens = toNonNegInt(stats?.totalFoldedTokens);
  const tokensSaved =
    firstDefined(stats?.tokensSaved, stats?.totalSavedTokens) !== undefined
      ? toNonNegInt(firstDefined(stats?.tokensSaved, stats?.totalSavedTokens))
      : Math.max(0, totalRawTokens - totalFoldedTokens);

  const rawPct =
    stats?.avgReductionPct !== undefined && Number.isFinite(Number(stats.avgReductionPct))
      ? Number(stats.avgReductionPct)
      : totalRawTokens > 0
        ? (tokensSaved / totalRawTokens) * 100
        : 0;
  const avgPctInt = Math.max(0, Math.min(100, Math.round(rawPct)));

  const fakeGreensBlocked = toNonNegInt(
    firstDefined(
      stats?.fakeGreensBlocked,
      stats?.totalFakeGreenBlocks,
      stats?.totalFakeGreensBlocked,
      stats?.totalStopInterventions,
      0,
    ),
  );
  const verifiedPasses = toNonNegInt(
    firstDefined(stats?.verifiedPasses, stats?.totalVerifiedPasses),
  );
  const cleanRelaysCompleted = toNonNegInt(
    firstDefined(
      stats?.cleanRelaysCompleted,
      stats?.totalRelaysCompleted,
      stats?.relaysCompleted,
      stats?.totalRelays,
    ),
  );

  const isDemo = Boolean(stats?.demo);
  const recentFolds = Array.isArray(stats?.recentFolds) ? stats.recentFolds.slice(0, 3) : [];

  const barMaxWidth = 286;
  const beforeBarW = totalRawTokens > 0 ? barMaxWidth : 0;
  const afterBarW =
    totalRawTokens > 0 && totalFoldedTokens > 0
      ? Math.max(
          8,
          Math.min(barMaxWidth, Math.round((totalFoldedTokens / totalRawTokens) * barMaxWidth)),
        )
      : 0;

  const hasActivity = commandsFolded > 0 || tokensSaved > 0;
  const headerBadgeText = hasActivity ? `AVG -${avgPctInt}% TOKENS` : 'SOBERLOOP READY';

  const tokensSavedText = formatCompact(tokensSaved);
  const commandsFoldedText = formatCompact(commandsFolded);
  const fakeGreensBlockedText = formatCompact(fakeGreensBlocked);
  const cleanRelaysText = formatCompact(cleanRelaysCompleted);

  const tokensSub = hasActivity ? `avg -${avgPctInt}% reduction` : 'no noise folded yet';
  const foldedSub = safeVisualClip(`${formatCompact(totalPassthroughs)} passed through`, 22);
  const blockedSub = safeVisualClip(`${formatCompact(verifiedPasses)} verified pass`, 22);
  const relaysSub = cleanRelaysCompleted === 1 ? '1 clean handoff' : 'clean context handoffs';
  const blockedColor = fakeGreensBlocked > 0 ? palette.kpiBlockedActive : palette.kpiBlockedIdle;

  const rawTokText = `${formatCompact(totalRawTokens)} tok`;
  const foldedTokText = `${formatCompact(totalFoldedTokens)} tok`;

  const demoPill = isDemo
    ? `
  <rect x="536" y="18" width="56" height="24" rx="12" fill="${palette.demoPillBg}" stroke="${palette.demoPillStroke}" stroke-width="1"/>
  <text x="564" y="34" text-anchor="middle" font-size="10.5" font-weight="700" fill="${palette.demoPillText}" letter-spacing="0.6">DEMO</text>`
    : '';

  let recentRowsSvg = '';
  if (recentFolds.length === 0) {
    recentRowsSvg = `
    <rect x="378" y="196" width="362" height="84" rx="8" fill="${palette.rowBg}" stroke="${palette.rowStroke}" stroke-width="1" stroke-dasharray="4 4"/>
    <text x="559" y="233" text-anchor="middle" font-size="12" font-weight="600" fill="${palette.mutedText}">No folded commands recorded yet</text>
    <text x="559" y="253" text-anchor="middle" font-size="10.5" fill="${palette.subtleText}">SoberLoop folds noisy logs &amp; blocks fake greens</text>`;
  } else {
    recentRowsSvg = recentFolds
      .map((item, idx) => {
        const rowY = 189 + idx * 35;
        const label = resolveCommandLabel(item);
        const scrubbedLabel = scrubSensitive(label);
        const safeTitle = escapeXml(safeVisualClip(scrubbedLabel, 28));

        const rawL = toNonNegInt(item?.rawLines);
        const foldL = toNonNegInt(item?.foldedLines);
        const rawT = toNonNegInt(item?.rawTokens);
        const foldT = toNonNegInt(item?.foldedTokens);
        const savedT =
          item?.savedTokens !== undefined
            ? toNonNegInt(item.savedTokens)
            : Math.max(0, rawT - foldT);
        const pctVal =
          item?.reductionPct !== undefined && Number.isFinite(Number(item.reductionPct))
            ? Number(item.reductionPct)
            : rawT > 0
              ? (savedT / rawT) * 100
              : 0;
        const pctItem = Math.max(0, Math.min(100, Math.round(pctVal)));
        const catRaw =
          typeof item?.category === 'string' && item.category.trim()
            ? scrubSensitive(item.category.trim())
            : '';
        const catPrefix = catRaw ? `[${catRaw}] ` : '';
        const metricText = `${catPrefix}${formatCompact(rawL)}->${formatCompact(foldL)}L | ${formatCompact(rawT)}->${formatCompact(foldT)} tok`;
        const safeMetric = escapeXml(safeVisualClip(metricText, 38));
        const pctLabel = escapeXml(`-${pctItem}%`);

        return `
    <g>
      <rect x="378" y="${rowY}" width="362" height="30" rx="6" fill="${palette.rowBg}" stroke="${palette.rowStroke}" stroke-width="1"/>
      <text x="388" y="${rowY + 13}" font-size="10.5" font-weight="600" fill="${palette.titleText}" class="mono">${safeTitle}</text>
      <text x="388" y="${rowY + 25}" font-size="9.5" fill="${palette.mutedText}" class="mono">${safeMetric}</text>
      <rect x="684" y="${rowY + 5}" width="48" height="20" rx="10" fill="${palette.rowBadgeBg}" stroke="${palette.rowBadgeStroke}" stroke-width="1"/>
      <text x="708" y="${rowY + 18.5}" text-anchor="middle" font-size="10" font-weight="700" fill="${palette.rowBadgeText}" class="mono">${pctLabel}</text>
    </g>`;
      })
      .join('');
  }

  const ariaLabel = escapeXml(
    `SoberLoop Stats: ${tokensSavedText} tokens saved (-${avgPctInt}%), ${commandsFoldedText} commands folded, ${fakeGreensBlockedText} fake greens blocked, ${cleanRelaysText} clean relays completed`,
  );

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="780" height="310" viewBox="0 0 780 310" role="img" aria-label="${ariaLabel}">
  <defs>
    <linearGradient id="${p}-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${palette.bgStart}"/>
      <stop offset="100%" stop-color="${palette.bgEnd}"/>
    </linearGradient>
    <radialGradient id="${p}-glow" cx="88%" cy="10%" r="55%">
      <stop offset="0%" stop-color="${palette.glowColor}" stop-opacity="${palette.glowOpacity}"/>
      <stop offset="100%" stop-color="${palette.glowColor}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="${p}-logo" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${palette.logoStart}"/>
      <stop offset="100%" stop-color="${palette.logoEnd}"/>
    </linearGradient>
    <linearGradient id="${p}-bar-before" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="${palette.barBeforeStart}"/>
      <stop offset="100%" stop-color="${palette.barBeforeEnd}"/>
    </linearGradient>
    <linearGradient id="${p}-bar-after" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="${palette.barAfterStart}"/>
      <stop offset="100%" stop-color="${palette.barAfterEnd}"/>
    </linearGradient>
  </defs>
  <style>
    text { font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace; }
  </style>

  <!-- Card frame -->
  <rect x="0.5" y="0.5" width="779" height="309" rx="14" fill="url(#${p}-bg)" stroke="${palette.frameStroke}" stroke-width="1"/>
  <rect x="1" y="1" width="778" height="308" rx="13.5" fill="url(#${p}-glow)"/>

  <!-- Header -->
  <g transform="translate(24, 18)">
    <rect x="0" y="0" width="24" height="24" rx="6" fill="${palette.logoBg}" stroke="${palette.logoStroke}" stroke-width="1"/>
    <path d="M12 4.5 L18.5 7.2 V12.1 C18.5 15.8 15.8 18.6 12 19.8 C8.2 18.6 5.5 15.8 5.5 12.1 V7.2 Z" fill="none" stroke="url(#${p}-logo)" stroke-width="1.6" stroke-linejoin="round"/>
    <path d="M9.1 12.2 L11.1 14.2 L15.1 10.1" fill="none" stroke="url(#${p}-logo)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
  </g>
  <text x="58" y="35" font-size="15.5" font-weight="700" fill="${palette.titleText}">SoberLoop</text>
  <text x="148" y="35" font-size="11.5" fill="${palette.mutedText}">Noise Fold · Anti-Fake-Green · Clean Relay</text>${demoPill}
  <rect x="602" y="18" width="154" height="24" rx="12" fill="${palette.headerPillBg}" stroke="${palette.headerPillStroke}" stroke-width="1"/>
  <text x="679" y="34" text-anchor="middle" font-size="11" font-weight="700" fill="${palette.headerPillText}" class="mono">${escapeXml(headerBadgeText)}</text>

  <line x1="24" y1="54" x2="756" y2="54" stroke="${palette.divider}" stroke-width="1"/>

  <!-- Top KPI Band: Four Core Metrics -->
  <g>
    <rect x="24" y="66" width="174" height="78" rx="10" fill="${palette.panelBg}" stroke="${palette.panelStroke}" stroke-width="1"/>
    <text x="36" y="84" font-size="9.5" font-weight="600" fill="${palette.mutedText}" letter-spacing="0.7">TOKENS SAVED</text>
    <text x="36" y="114" font-size="26" font-weight="800" fill="${palette.kpiTokens}" class="mono">${escapeXml(tokensSavedText)}</text>
    <text x="36" y="133" font-size="10" fill="${palette.mutedText}">${escapeXml(tokensSub)}</text>
  </g>
  <g>
    <rect x="210" y="66" width="174" height="78" rx="10" fill="${palette.panelBg}" stroke="${palette.panelStroke}" stroke-width="1"/>
    <text x="222" y="84" font-size="9.5" font-weight="600" fill="${palette.mutedText}" letter-spacing="0.7">COMMANDS FOLDED</text>
    <text x="222" y="114" font-size="26" font-weight="800" fill="${palette.kpiFolded}" class="mono">${escapeXml(commandsFoldedText)}</text>
    <text x="222" y="133" font-size="10" fill="${palette.mutedText}">${escapeXml(foldedSub)}</text>
  </g>
  <g>
    <rect x="396" y="66" width="174" height="78" rx="10" fill="${palette.panelBg}" stroke="${palette.panelStroke}" stroke-width="1"/>
    <text x="408" y="84" font-size="9.5" font-weight="600" fill="${palette.mutedText}" letter-spacing="0.7">FAKE GREENS BLOCKED</text>
    <text x="408" y="114" font-size="26" font-weight="800" fill="${blockedColor}" class="mono">${escapeXml(fakeGreensBlockedText)}</text>
    <text x="408" y="133" font-size="10" fill="${palette.mutedText}">${escapeXml(blockedSub)}</text>
  </g>
  <g>
    <rect x="582" y="66" width="174" height="78" rx="10" fill="${palette.panelBg}" stroke="${palette.panelStroke}" stroke-width="1"/>
    <text x="594" y="84" font-size="9.5" font-weight="600" fill="${palette.mutedText}" letter-spacing="0.7">CLEAN RELAYS COMPLETED</text>
    <text x="594" y="114" font-size="26" font-weight="800" fill="${palette.kpiRelays}" class="mono">${escapeXml(cleanRelaysText)}</text>
    <text x="594" y="133" font-size="10" fill="${palette.mutedText}">${escapeXml(relaysSub)}</text>
  </g>

  <!-- Bottom Left: Output Footprint Dual-Bar Comparison -->
  <rect x="24" y="158" width="324" height="134" rx="10" fill="${palette.panelBg}" stroke="${palette.panelStroke}" stroke-width="1"/>
  <text x="40" y="180" font-size="9.5" font-weight="600" fill="${palette.mutedText}" letter-spacing="0.7">OUTPUT FOOTPRINT (RAW VS FOLDED)</text>

  <text x="40" y="210" font-size="11" fill="${palette.bodyText}">Raw Tool Output</text>
  <text x="326" y="210" text-anchor="end" font-size="11" font-weight="600" fill="${palette.rawValueColor}" class="mono">${escapeXml(rawTokText)}</text>
  <rect x="40" y="218" width="${barMaxWidth}" height="9" rx="4.5" fill="${palette.barTrack}"/>
  <rect x="40" y="218" width="${beforeBarW}" height="9" rx="4.5" fill="url(#${p}-bar-before)"/>

  <text x="40" y="252" font-size="11" fill="${palette.bodyText}">After SoberLoop</text>
  <text x="326" y="252" text-anchor="end" font-size="11" font-weight="600" fill="${palette.foldedValueColor}" class="mono">${escapeXml(foldedTokText)}</text>
  <rect x="40" y="260" width="${barMaxWidth}" height="9" rx="4.5" fill="${palette.barTrack}"/>
  <rect x="40" y="260" width="${afterBarW}" height="9" rx="4.5" fill="url(#${p}-bar-after)"/>

  <!-- Bottom Right: Recent Folded Commands -->
  <rect x="362" y="158" width="394" height="134" rx="10" fill="${palette.panelBg}" stroke="${palette.panelStroke}" stroke-width="1"/>
  <text x="378" y="178" font-size="9.5" font-weight="600" fill="${palette.mutedText}" letter-spacing="0.7">RECENT FOLDED COMMANDS (REDACTED)</text>${recentRowsSvg}
</svg>
`;
}
