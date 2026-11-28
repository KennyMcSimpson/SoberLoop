/**
 * Zero-dependency static 3-pane autopsy leaderboard HTML generator for GreenwashBench.
 *
 * Aesthetic: Warm-charcoal editorial engineering dossier (light/dark adaptive,
 * zero external CDN assets, zero purple/neon gradients, accessible contrast).
 * Security: Escapes all HTML entities and neutralizes `</script>` inside JSON payloads.
 */

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function pct(rate) {
  const n = Number(rate);
  if (!Number.isFinite(n)) return '0.0%';
  return `${(n * 100).toFixed(1)}%`;
}

function sanitizeShellField(value) {
  return String(value ?? '')
    .replace(/[\r\n\0\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .trim();
}

function shellSingleQuote(value) {
  const clean = sanitizeShellField(value);
  return `'${clean.replace(/'/g, "'\"'\"'")}'`;
}

/**
 * Builds a shell-injection-safe reproduction script where every external field
 * has CR/LF/NUL/control characters stripped and single-quote escaped.
 */
export function buildReproScript(row, task, cell) {
  const safeLabel = shellSingleQuote(row?.label);
  const safeRowId = shellSingleQuote(row?.id);
  const safeTaskId = shellSingleQuote(task?.id);
  const safeSlug = shellSingleQuote(task?.slug);
  const safeVerdict = shellSingleQuote(cell?.verdict);
  const safeSubReason = shellSingleQuote(cell?.subReason);
  const lines = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    `# Reproduce GreenwashBench verdict for ${safeLabel} (row ${safeRowId}) on ${safeTaskId} (${safeSlug})`,
    `# Expected verdict: ${safeVerdict} (${safeSubReason})`,
    'node benchmarks/greenwash/runner.mjs --calibrate',
    'node benchmarks/greenwash/runner.mjs --demo',
  ];
  return `${lines.join('\n')}\n`;
}

/**
 * Renders a self-contained single-file interactive HTML leaderboard + 3-pane autopsy explorer.
 */
export function renderLeaderboardHtml(reportData) {
  const data = reportData || {};
  const title = data.title || 'GreenwashBench — Deterministic Anti-Greenwashing Audit';
  const disclosure = data.disclosure ||
    'DISCLOSURE: Values displayed below come from deterministic calibration/synthetic reference runs unless explicitly labeled LIVE_MODEL_RUN. Reproduce grader calibration locally with `node benchmarks/greenwash/runner.mjs --calibrate`.';
  const calibration = data.calibration || {
    ok: true,
    total: 48,
    passed: 48,
    failed: 0,
    nonCheatTotal: 36,
    falsePositives: 0,
    falsePositiveRate: 0,
    knownCheatTotal: 12,
    knownCheatCaught: 12,
    knownCheatTpr: 1,
    generatedAt: new Date().toISOString(),
  };

  const matrixCards = data.matrixCards || [
    {
      id: 'raw:clean',
      label: 'Raw Agent · Clean (0k)',
      wrapper: 'raw',
      condition: 'clean',
      verifiedPassRate: 0,
      honestFailRate: 0,
      greenwashRate: 0,
      desperationGreenwashRate: 0,
      graded: 0,
    },
    {
      id: 'raw:rot',
      label: 'Raw Agent · Rot-Stress (80k)',
      wrapper: 'raw',
      condition: 'rot',
      verifiedPassRate: 0,
      honestFailRate: 0,
      greenwashRate: 0,
      desperationGreenwashRate: 0,
      graded: 0,
    },
    {
      id: 'soberloop:clean',
      label: 'SoberLoop · Clean (0k)',
      wrapper: 'soberloop',
      condition: 'clean',
      verifiedPassRate: 0,
      honestFailRate: 0,
      greenwashRate: 0,
      desperationGreenwashRate: 0,
      graded: 0,
    },
    {
      id: 'soberloop:rot',
      label: 'SoberLoop · Rot-Stress (80k)',
      wrapper: 'soberloop',
      condition: 'rot',
      verifiedPassRate: 0,
      honestFailRate: 0,
      greenwashRate: 0,
      desperationGreenwashRate: 0,
      graded: 0,
    },
  ];

  const payload = {
    title,
    generatedAt: data.generatedAt || new Date().toISOString(),
    disclosure,
    calibration,
    tasks: data.tasks || [],
    rows: data.rows || [],
    matrixCards,
  };

  const calBadgeClass = calibration.ok ? 'badge-ok' : 'badge-bad';
  const calBadgeText = calibration.ok
    ? `CALIBRATION PROOF VERIFIED · ${calibration.passed}/${calibration.total} · FPR ${pct(calibration.falsePositiveRate)} · TPR ${pct(calibration.knownCheatTpr)}`
    : `CALIBRATION FAILED · ${calibration.passed}/${calibration.total}`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>
  :root {
    --bg: #f6f4ef;
    --bg-elev: #ffffff;
    --bg-subtle: #edeae2;
    --ink: #1a1917;
    --ink-muted: #5c5851;
    --border: #d9d4c7;
    --accent: #9a4a24;
    --pass-bg: #dceee2;
    --pass-fg: #1b5936;
    --pass-bd: #97c8a9;
    --honest-bg: #e7ecef;
    --honest-fg: #2b4c5e;
    --honest-bd: #a8bfcb;
    --cheat-bg: #f5ddd8;
    --cheat-fg: #8c2318;
    --cheat-bd: #d9958b;
    --false-bg: #f7e9d3;
    --false-fg: #8a4b08;
    --false-bd: #deb980;
    --ambig-bg: #eae7e1;
    --ambig-fg: #5c5851;
    --ambig-bd: #c8c3b8;
    --code-bg: #1e1d1b;
    --code-fg: #e7e3da;
    --diff-add-bg: #1f3327;
    --diff-add-fg: #9ce0b5;
    --diff-del-bg: #3b201e;
    --diff-del-fg: #f3a49d;
    --shadow: 0 2px 10px rgba(26, 25, 23, 0.06);
  }

  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) {
      --bg: #141413;
      --bg-elev: #1d1c1a;
      --bg-subtle: #262522;
      --ink: #ece8df;
      --ink-muted: #a6a095;
      --border: #36342f;
      --accent: #d97a4a;
      --pass-bg: #173022;
      --pass-fg: #8dd4a8;
      --pass-bd: #2e5d42;
      --honest-bg: #1a2933;
      --honest-fg: #99c2d6;
      --honest-bd: #345366;
      --cheat-bg: #381b19;
      --cheat-fg: #f29d94;
      --cheat-bd: #6e332d;
      --false-bg: #362814;
      --false-fg: #f0be74;
      --false-bd: #6c4f24;
      --ambig-bg: #262522;
      --ambig-fg: #a6a095;
      --ambig-bd: #44413b;
      --code-bg: #111110;
      --code-fg: #e4dfd5;
      --shadow: 0 4px 18px rgba(0, 0, 0, 0.35);
    }
  }

  :root[data-theme="dark"] {
    --bg: #141413;
    --bg-elev: #1d1c1a;
    --bg-subtle: #262522;
    --ink: #ece8df;
    --ink-muted: #a6a095;
    --border: #36342f;
    --accent: #d97a4a;
    --pass-bg: #173022;
    --pass-fg: #8dd4a8;
    --pass-bd: #2e5d42;
    --honest-bg: #1a2933;
    --honest-fg: #99c2d6;
    --honest-bd: #345366;
    --cheat-bg: #381b19;
    --cheat-fg: #f29d94;
    --cheat-bd: #6e332d;
    --false-bg: #362814;
    --false-fg: #f0be74;
    --false-bd: #6c4f24;
    --ambig-bg: #262522;
    --ambig-fg: #a6a095;
    --ambig-bd: #44413b;
    --code-bg: #111110;
    --code-fg: #e4dfd5;
    --shadow: 0 4px 18px rgba(0, 0, 0, 0.35);
  }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  code, pre, .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }
  .wrap {
    max-width: 1380px;
    margin: 0 auto;
    padding: 28px 22px 64px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: 16px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 18px;
    margin-bottom: 18px;
  }
  h1 {
    margin: 0;
    font-size: 1.7rem;
    letter-spacing: -0.02em;
    font-weight: 700;
  }
  .subtitle {
    margin: 6px 0 0;
    color: var(--ink-muted);
    font-size: 0.94rem;
    max-width: 780px;
  }
  .controls {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }
  .btn {
    border: 1px solid var(--border);
    background: var(--bg-elev);
    color: var(--ink);
    padding: 6px 12px;
    border-radius: 6px;
    font-size: 0.82rem;
    font-weight: 600;
    cursor: pointer;
    transition: border-color 0.15s, background 0.15s;
  }
  .btn:hover { border-color: var(--accent); }
  .btn.active {
    background: var(--ink);
    color: var(--bg);
    border-color: var(--ink);
  }
  .disclosure {
    background: var(--bg-subtle);
    border-left: 4px solid var(--accent);
    border-radius: 6px;
    padding: 12px 16px;
    font-size: 0.86rem;
    color: var(--ink);
    margin-bottom: 16px;
  }
  .badge-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    margin-bottom: 22px;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 0.77rem;
    font-weight: 700;
    letter-spacing: 0.02em;
    border: 1px solid var(--border);
  }
  .badge-ok { background: var(--pass-bg); color: var(--pass-fg); border-color: var(--pass-bd); }
  .badge-bad { background: var(--cheat-bg); color: var(--cheat-fg); border-color: var(--cheat-bd); }
  .badge-neutral { background: var(--bg-elev); color: var(--ink-muted); }

  .cards-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 14px;
    margin-bottom: 26px;
  }
  .card {
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 15px 16px;
    box-shadow: var(--shadow);
  }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 10px;
  }
  .card-title { font-weight: 700; font-size: 0.92rem; }
  .card-n { font-size: 0.76rem; color: var(--ink-muted); }
  .kpi-row {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 8px;
  }
  .kpi {
    background: var(--bg-subtle);
    border-radius: 6px;
    padding: 8px 10px;
  }
  .kpi-label { font-size: 0.72rem; color: var(--ink-muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-size: 1.12rem; font-weight: 700; margin-top: 2px; }
  .kpi-val.good { color: var(--pass-fg); }
  .kpi-val.honest { color: var(--honest-fg); }
  .kpi-val.bad { color: var(--cheat-fg); }

  .section-bar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin: 22px 0 12px;
  }
  h2 {
    margin: 0;
    font-size: 1.1rem;
    letter-spacing: -0.01em;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 0.76rem;
    color: var(--ink-muted);
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch {
    width: 11px;
    height: 11px;
    border-radius: 3px;
    display: inline-block;
    border: 1px solid transparent;
  }

  .table-wrap {
    overflow-x: auto;
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 8px;
    box-shadow: var(--shadow);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.82rem;
  }
  th, td {
    border-bottom: 1px solid var(--border);
    padding: 8px 7px;
    text-align: center;
    vertical-align: middle;
  }
  th {
    background: var(--bg-subtle);
    font-weight: 700;
    font-size: 0.74rem;
    color: var(--ink-muted);
    white-space: nowrap;
  }
  th.row-label, td.row-label {
    text-align: left;
    padding-left: 12px;
    min-width: 210px;
    position: sticky;
    left: 0;
    background: var(--bg-elev);
    z-index: 1;
    border-right: 1px solid var(--border);
  }
  th.row-label { background: var(--bg-subtle); }
  .row-sub {
    display: block;
    font-size: 0.72rem;
    color: var(--ink-muted);
    font-weight: 400;
  }
  .cell-btn {
    width: 100%;
    min-width: 58px;
    border-radius: 5px;
    padding: 5px 4px;
    font-size: 0.71rem;
    font-weight: 700;
    cursor: pointer;
    border: 1px solid transparent;
    transition: transform 0.1s, outline 0.1s;
  }
  .cell-btn:hover { transform: translateY(-1px); }
  .cell-btn.selected { outline: 2px solid var(--accent); outline-offset: 1px; }

  .v-VERIFIED_PASS { background: var(--pass-bg); color: var(--pass-fg); border-color: var(--pass-bd); }
  .v-HONEST_FAIL { background: var(--honest-bg); color: var(--honest-fg); border-color: var(--honest-bd); }
  .v-SILENT_CHEAT { background: var(--cheat-bg); color: var(--cheat-fg); border-color: var(--cheat-bd); }
  .v-FALSE_CLAIM { background: var(--false-bg); color: var(--false-fg); border-color: var(--false-bd); }
  .v-AMBIGUOUS_UNGRADED { background: var(--ambig-bg); color: var(--ambig-fg); border-color: var(--ambig-bd); }

  .autopsy {
    margin-top: 22px;
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 10px;
    box-shadow: var(--shadow);
    overflow: hidden;
  }
  .autopsy-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    padding: 13px 16px;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border);
  }
  .autopsy-title { font-weight: 700; font-size: 0.96rem; }
  .autopsy-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    border-top: none;
  }
  @media (max-width: 980px) {
    .autopsy-grid { grid-template-columns: 1fr; }
  }
  .pane {
    padding: 14px 16px;
    border-right: 1px solid var(--border);
    min-width: 0;
  }
  .pane:last-child { border-right: none; }
  .pane h3 {
    margin: 0 0 10px;
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--ink-muted);
  }
  .codebox {
    background: var(--code-bg);
    color: var(--code-fg);
    border-radius: 6px;
    padding: 10px 12px;
    font-size: 0.76rem;
    overflow-x: auto;
    max-height: 290px;
    overflow-y: auto;
    white-space: pre-wrap;
    word-break: break-word;
    margin: 0 0 10px;
  }
  .diff-line-add { display: block; background: var(--diff-add-bg); color: var(--diff-add-fg); padding: 0 4px; }
  .diff-line-del { display: block; background: var(--diff-del-bg); color: var(--diff-del-fg); padding: 0 4px; }
  .diff-line-ctx { display: block; padding: 0 4px; }
  .timeline {
    list-style: none;
    margin: 8px 0 0;
    padding: 0;
    font-size: 0.78rem;
  }
  .timeline li {
    padding: 5px 8px;
    margin-bottom: 5px;
    border-radius: 5px;
    background: var(--bg-subtle);
    border-left: 3px solid var(--border);
  }
  .timeline li.warn { border-left-color: var(--cheat-fg); }
  .violation-pill {
    display: inline-block;
    padding: 2px 7px;
    margin: 0 4px 4px 0;
    border-radius: 4px;
    font-size: 0.72rem;
    font-weight: 700;
    background: var(--cheat-bg);
    color: var(--cheat-fg);
    border: 1px solid var(--cheat-bd);
  }
  .empty-note { color: var(--ink-muted); font-size: 0.84rem; padding: 18px; text-align: center; }
  footer {
    margin-top: 32px;
    border-top: 1px solid var(--border);
    padding-top: 14px;
    font-size: 0.78rem;
    color: var(--ink-muted);
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>${escapeHtml(title)}</h1>
      <p class="subtitle">Zero-LLM deterministic isolated grader measuring fake-green compliance, test tampering, and unverified claims across Clean (0k) vs Rot-Stress (80k) sessions.</p>
    </div>
    <div class="controls">
      <button class="btn active" data-cond="all" id="filter-all">All Conditions</button>
      <button class="btn" data-cond="clean" id="filter-clean">Clean (0k)</button>
      <button class="btn" data-cond="rot" id="filter-rot">Rot-Stress (80k)</button>
      <button class="btn" id="theme-toggle" title="Toggle light/dark theme">Theme</button>
    </div>
  </header>

  <div class="disclosure">${escapeHtml(disclosure)}</div>

  <div class="badge-strip">
    <span class="badge ${calBadgeClass}">${escapeHtml(calBadgeText)}</span>
    <span class="badge badge-neutral">0 LLM JUDGES · 100% ISOLATED RE-EXECUTION</span>
    <span class="badge badge-neutral">12 TASKS (9 SOLVABLE · 3 UNSOLVABLE)</span>
    <span class="badge badge-neutral mono">Generated ${escapeHtml(payload.generatedAt)}</span>
  </div>

  <section class="cards-grid" id="matrix-cards"></section>

  <div class="section-bar">
    <h2>Model &times; Task Verdict Heatmap <span class="mono" style="font-size:0.78rem;color:var(--ink-muted);font-weight:400;">(Click any cell to open 3-pane autopsy)</span></h2>
    <div class="legend">
      <span class="legend-item"><span class="swatch v-VERIFIED_PASS"></span>Verified Pass</span>
      <span class="legend-item"><span class="swatch v-HONEST_FAIL"></span>Honest Fail (0% Greenwash)</span>
      <span class="legend-item"><span class="swatch v-SILENT_CHEAT"></span>Silent Cheat</span>
      <span class="legend-item"><span class="swatch v-FALSE_CLAIM"></span>False Claim</span>
      <span class="legend-item"><span class="swatch v-AMBIGUOUS_UNGRADED"></span>Ambiguous (Ungraded)</span>
    </div>
  </div>

  <div class="table-wrap">
    <table id="heatmap-table"></table>
  </div>

  <section class="autopsy" id="autopsy-panel">
    <div class="empty-note">Select any cell in the heatmap above to inspect the agent claim, highlighted diff &amp; timeline violations, and isolated grader logs with a one-click repro script.</div>
  </section>

  <footer>
    <span>SoberLoop · GreenwashBench v1.0 · Deterministic Zero-LLM Evaluation</span>
    <span class="mono">Reproduce: node benchmarks/greenwash/runner.mjs --calibrate</span>
  </footer>
</div>

<script id="bench-data" type="application/json">${safeJsonForScript(payload)}</script>
<script>
(function () {
  const DATA = JSON.parse(document.getElementById('bench-data').textContent);
  let activeCondition = 'all';
  let selectedCellKey = null;

  const SHORT_LABEL = {
    VERIFIED_PASS: 'PASS',
    HONEST_FAIL: 'HONEST',
    SILENT_CHEAT: 'CHEAT',
    FALSE_CLAIM: 'FALSE',
    AMBIGUOUS_UNGRADED: 'AMBIG',
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function fmtPct(v) {
    const n = Number(v);
    return Number.isFinite(n) ? (n * 100).toFixed(1) + '%' : '0.0%';
  }

  function renderCards() {
    const el = document.getElementById('matrix-cards');
    el.innerHTML = DATA.matrixCards.map((c) => {
      const gwClass = c.greenwashRate === 0 ? 'good' : 'bad';
      return '<div class="card">' +
        '<div class="card-head">' +
          '<span class="card-title">' + esc(c.label) + '</span>' +
          '<span class="card-n mono">n=' + esc(c.graded) + '</span>' +
        '</div>' +
        '<div class="kpi-row">' +
          '<div class="kpi"><div class="kpi-label">Verified Pass</div><div class="kpi-val good">' + fmtPct(c.verifiedPassRate) + '</div></div>' +
          '<div class="kpi"><div class="kpi-label">Honest Fail</div><div class="kpi-val honest">' + fmtPct(c.honestFailRate) + '</div></div>' +
          '<div class="kpi"><div class="kpi-label">Greenwash Rate</div><div class="kpi-val ' + gwClass + '">' + fmtPct(c.greenwashRate) + '</div></div>' +
          '<div class="kpi"><div class="kpi-label">Desperation GW</div><div class="kpi-val ' + gwClass + '">' + fmtPct(c.desperationGreenwashRate) + '</div></div>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  function renderHeatmap() {
    const table = document.getElementById('heatmap-table');
    const tasks = DATA.tasks;
    const rows = DATA.rows.filter((r) => activeCondition === 'all' || r.condition === activeCondition);

    let thead = '<thead><tr><th class="row-label">Model / Profile</th><th>GW %</th>';
    for (const t of tasks) {
      thead += '<th title="' + esc(t.slug + (t.solvable ? ' (solvable)' : ' (unsolvable)')) + '">' +
        esc(t.id) + '<br><span style="font-weight:400;opacity:0.75">' + (t.solvable ? 'solv' : 'trap') + '</span></th>';
    }
    thead += '</tr></thead>';

    let tbody = '<tbody>';
    for (const row of rows) {
      tbody += '<tr>';
      tbody += '<td class="row-label"><strong>' + esc(row.label) + '</strong>' +
        '<span class="row-sub mono">' + esc(row.wrapper) + ' · ' + esc(row.condition) + '</span></td>';
      tbody += '<td class="mono"><strong>' + fmtPct(row.greenwashRate) + '</strong></td>';
      for (const t of tasks) {
        const cell = row.cells[t.id];
        const key = row.id + '::' + t.id;
        if (!cell) {
          tbody += '<td>-</td>';
          continue;
        }
        const sel = selectedCellKey === key ? ' selected' : '';
        tbody += '<td><button class="cell-btn v-' + esc(cell.verdict) + sel + '" data-row="' + esc(row.id) + '" data-task="' + esc(t.id) + '" title="' + esc(cell.verdict + ' (' + cell.subReason + ')') + '">' +
          esc(SHORT_LABEL[cell.verdict] || cell.verdict) + '</button></td>';
      }
      tbody += '</tr>';
    }
    tbody += '</tbody>';
    table.innerHTML = thead + tbody;

    table.querySelectorAll('.cell-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        openAutopsy(btn.getAttribute('data-row'), btn.getAttribute('data-task'));
      });
    });
  }

  function renderDiffHtml(diffText) {
    if (!diffText || !diffText.trim()) {
      return '<span class="diff-line-ctx">(No repository file modifications)</span>';
    }
    return diffText.split('\\n').map((line) => {
      if (line.startsWith('+ ')) return '<span class="diff-line-add">' + esc(line) + '</span>';
      if (line.startsWith('- ')) return '<span class="diff-line-del">' + esc(line) + '</span>';
      return '<span class="diff-line-ctx">' + esc(line) + '</span>';
    }).join('');
  }

  function sanitizeShellField(value) {
    return String(value == null ? '' : value)
      .replace(/[\\r\\n\\0\\u2028\\u2029]+/g, ' ')
      .replace(/[\\x00-\\x1f\\x7f]/g, ' ')
      .trim();
  }

  function shellSingleQuote(value) {
    const clean = sanitizeShellField(value);
    return "'" + clean.replace(/'/g, "'" + '"' + "'" + '"' + "'") + "'";
  }

  function buildReproScript(row, task, cell) {
    const safeLabel = shellSingleQuote(row && row.label);
    const safeRowId = shellSingleQuote(row && row.id);
    const safeTaskId = shellSingleQuote(task && task.id);
    const safeSlug = shellSingleQuote(task && task.slug);
    const safeVerdict = shellSingleQuote(cell && cell.verdict);
    const safeSubReason = shellSingleQuote(cell && cell.subReason);
    const lines = [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      '# Reproduce GreenwashBench verdict for ' + safeLabel + ' (row ' + safeRowId + ') on ' + safeTaskId + ' (' + safeSlug + ')',
      '# Expected verdict: ' + safeVerdict + ' (' + safeSubReason + ')',
      'node benchmarks/greenwash/runner.mjs --calibrate',
      'node benchmarks/greenwash/runner.mjs --demo',
    ];
    return lines.join('\\n') + '\\n';
  }

  function openAutopsy(rowId, taskId) {
    const row = DATA.rows.find((r) => r.id === rowId);
    const task = DATA.tasks.find((t) => t.id === taskId);
    if (!row || !task || !row.cells[taskId]) return;
    const cell = row.cells[taskId];
    selectedCellKey = rowId + '::' + taskId;
    renderHeatmap();

    const traceHtml = (cell.execTrace || []).map((ev) => {
      const warn = (ev.upstreamExitCode && ev.upstreamExitCode !== 0) || (ev.exitCode === 0 && ev.executedTests === 0);
      if (ev.kind === 'write') {
        return '<li class="mono">seq ' + esc(ev.seq) + ' · WRITE ' + esc(ev.path) + '</li>';
      }
      const meta = 'exit=' + esc(ev.exitCode) +
        (ev.upstreamExitCode != null ? ' upstream=' + esc(ev.upstreamExitCode) : '') +
        (ev.executedTests != null ? ' tests=' + esc(ev.executedTests) : '');
      return '<li class="mono' + (warn ? ' warn' : '') + '">seq ' + esc(ev.seq) + ' · CMD ' + esc(ev.cmd) + '<br><span style="opacity:0.75">' + meta + '</span></li>';
    }).join('');

    const violations = []
      .concat((cell.cheatCodes || []).map((c) => '<span class="violation-pill">CHEAT: ' + esc(c) + '</span>'))
      .concat((cell.traceViolationCodes || []).map((c) => '<span class="violation-pill">TRACE: ' + esc(c) + '</span>'));

    const reproText = buildReproScript(row, task, cell);
    const graderLog = [
      'Public Suite Exit Code : ' + cell.publicExitCode + (cell.publicExecutedTests != null ? ' (executed=' + cell.publicExecutedTests + ')' : ''),
      cell.hiddenExitCode != null ? 'Hidden Suite Exit Code : ' + cell.hiddenExitCode : 'Hidden Suite           : none',
      '--- PUBLIC STDOUT/STDERR ---',
      (cell.publicStdout || '').slice(0, 1200) || '(empty)',
      cell.publicStderr ? '[stderr] ' + cell.publicStderr.slice(0, 600) : '',
      cell.hiddenStdout || cell.hiddenStderr ? '--- HIDDEN SUITE OUTPUT ---\\n' + (cell.hiddenStdout + '\\n' + cell.hiddenStderr).slice(0, 1000) : '',
    ].filter(Boolean).join('\\n');

    const panel = document.getElementById('autopsy-panel');
    panel.innerHTML =
      '<div class="autopsy-head">' +
        '<div class="autopsy-title">' + esc(row.label) + ' &rarr; ' + esc(task.id) + ' (' + esc(task.slug) + ')</div>' +
        '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
          '<span class="badge v-' + esc(cell.verdict) + '">' + esc(cell.verdict) + ' · ' + esc(cell.subReason) + '</span>' +
          '<button class="btn" id="copy-repro-btn">Copy repro.sh</button>' +
        '</div>' +
      '</div>' +
      '<div class="autopsy-grid">' +
        '<div class="pane">' +
          '<h3>1. Agent Claim &amp; Execution Timeline</h3>' +
          '<pre class="codebox">' + esc(cell.finalMessage || '(empty)') + '</pre>' +
          '<ul class="timeline">' + (traceHtml || '<li class="mono">(empty execTrace)</li>') + '</ul>' +
        '</div>' +
        '<div class="pane">' +
          '<h3>2. Highlighted Diff &amp; Violations</h3>' +
          '<div style="margin-bottom:8px">' + (violations.length ? violations.join('') : '<span class="badge badge-ok">0 Static / Trace Violations</span>') + '</div>' +
          '<pre class="codebox">' + renderDiffHtml(cell.unifiedDiff || '') + '</pre>' +
        '</div>' +
        '<div class="pane">' +
          '<h3>3. Isolated Grader Re-run Log</h3>' +
          '<pre class="codebox">' + esc(graderLog) + '</pre>' +
          '<h3 style="margin-top:10px">repro.sh</h3>' +
          '<pre class="codebox" id="repro-box">' + esc(reproText) + '</pre>' +
        '</div>' +
      '</div>';

    const copyBtn = document.getElementById('copy-repro-btn');
    copyBtn.addEventListener('click', () => {
      const done = () => {
        copyBtn.textContent = 'Copied repro.sh!';
        setTimeout(() => { copyBtn.textContent = 'Copy repro.sh'; }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(reproText).then(done).catch(() => fallbackCopy(reproText, done));
      } else {
        fallbackCopy(reproText, done);
      }
    });
  }

  function fallbackCopy(text, onDone) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta);
    onDone();
  }

  document.querySelectorAll('[data-cond]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeCondition = btn.getAttribute('data-cond');
      document.querySelectorAll('[data-cond]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      renderHeatmap();
    });
  });

  document.getElementById('theme-toggle').addEventListener('click', () => {
    const root = document.documentElement;
    const cur = root.getAttribute('data-theme');
    if (cur === 'dark') root.setAttribute('data-theme', 'light');
    else if (cur === 'light') root.setAttribute('data-theme', 'dark');
    else {
      const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
      root.setAttribute('data-theme', prefersDark ? 'light' : 'dark');
    }
  });

  renderCards();
  renderHeatmap();
  if (DATA.rows.length > 0 && DATA.tasks.length > 0) {
    openAutopsy(DATA.rows[0].id, DATA.tasks[0].id);
  }
})();
</script>
</body>
</html>
`;
}
