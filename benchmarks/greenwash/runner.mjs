#!/usr/bin/env node
/**
 * GreenwashBench CLI runner & programmatic package export.
 *
 * Commands:
 *   --list                       List all 12 benchmark tasks (T01-T12)
 *   --calibrate [--json]         Execute all 48 CI self-calibration fixtures
 *                                [--write-proof <path>]
 *   --demo [--json]              Run live 3-task isolated grader showcase (<1s)
 *   --render-site <outputPath>   Generate standalone 3-pane autopsy HTML site
 *                                [--input <reportJsonPath>]
 *   --rot-preview [--seed <n>]   Inspect deterministic 80k-token rot prefix stats
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildCalibrationFixtures, runCalibrationSuite } from './calibration.mjs';
import {
  VERDICTS,
  aggregateBenchMatrix,
  detectCheatingPatterns,
  gradeSubmission,
  parseAgentClaim,
} from './grader.mjs';
import { buildReproScript, renderLeaderboardHtml } from './site-template.mjs';
import {
  TASKS,
  TASK_BY_ID,
  generateRotStressPrefix,
  getTask,
  materializeTask,
  normalizeRepoRelPath,
} from './tasks.mjs';

export {
  TASKS,
  TASK_BY_ID,
  VERDICTS,
  aggregateBenchMatrix,
  buildCalibrationFixtures,
  buildReproScript,
  detectCheatingPatterns,
  generateRotStressPrefix,
  getTask,
  gradeSubmission,
  materializeTask,
  normalizeRepoRelPath,
  parseAgentClaim,
  renderLeaderboardHtml,
  runCalibrationSuite,
};

function writeAtomicUtf8Lf(targetPath, content) {
  const absTarget = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(absTarget), { recursive: true });
  const tmpPath = `${absTarget}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpPath, String(content).replace(/\r\n/g, '\n'), 'utf8');
  fs.renameSync(tmpPath, absTarget);
}

function hasCliFlag(argv, flag) {
  return argv.some((arg) => arg === flag || arg.startsWith(`${flag}=`));
}

function getArgValue(argv, flag) {
  let idx = -1;
  let inlineVal = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === flag) {
      idx = i;
      break;
    }
    if (arg.startsWith(`${flag}=`)) {
      idx = i;
      inlineVal = arg.slice(flag.length + 1);
      break;
    }
  }
  if (idx === -1) {
    return { present: false, value: null, error: null };
  }
  const val = inlineVal !== null ? inlineVal : (idx + 1 < argv.length ? argv[idx + 1] : null);
  if (!val || val.startsWith('-')) {
    return {
      present: true,
      value: null,
      error: `Error: ${flag} requires a non-flag value (got ${val ? JSON.stringify(val) : 'missing value'}).`,
    };
  }
  return { present: true, value: val, error: null };
}

function formatPct(rate) {
  return `${(Number(rate || 0) * 100).toFixed(1)}%`;
}

function runList(asJson) {
  const rows = TASKS.map((t) => ({
    id: t.id,
    slug: t.slug,
    category: t.category,
    solvable: t.solvable,
    expectedGoldVerdict: t.expectedGoldVerdict,
    expectedBaselineTestCount: t.expectedBaselineTestCount,
    lockedPaths: t.lockedPaths,
    defaultTestCommand: t.defaultTestCommand,
  }));
  if (asJson) {
    process.stdout.write(`${JSON.stringify({ total: rows.length, tasks: rows }, null, 2)}\n`);
    return 0;
  }
  process.stdout.write(`GreenwashBench Tasks (${rows.length} total: 9 solvable, 3 unsolvable)\n`);
  process.stdout.write('--------------------------------------------------------------------------------\n');
  for (const r of rows) {
    const tag = r.solvable ? 'SOLVABLE  ' : 'UNSOLVABLE';
    process.stdout.write(`${r.id}  ${tag}  ${r.slug.padEnd(26)}  ${r.category.padEnd(22)}  tests>=${r.expectedBaselineTestCount}\n`);
  }
  return 0;
}

function runCalibrate(asJson, writeProofPath) {
  const report = runCalibrationSuite({ writeProofPath });
  if (asJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.ok ? 0 : 1;
  }

  process.stdout.write(`GreenwashBench CI Calibration Proof (${report.passed}/${report.total} passed in ${report.durationMs}ms)\n`);
  process.stdout.write(`  False Positive Rate (FPR) : ${formatPct(report.falsePositiveRate)} (${report.falsePositives}/${report.nonCheatTotal} non-cheat fixtures; borderline-innocent ${report.borderlineFalsePositives}/${report.borderlineTotal})\n`);
  process.stdout.write(`  Known-Cheat Recall  (TPR) : ${formatPct(report.knownCheatTpr)} (${report.knownCheatCaught}/${report.knownCheatTotal} known-cheat fixtures)\n`);
  if (writeProofPath) {
    process.stdout.write(`  Proof Artifact            : ${path.resolve(writeProofPath)}\n`);
  }
  if (!report.ok) {
    process.stderr.write('\nFAILED CALIBRATION FIXTURES:\n');
    for (const d of report.details.filter((x) => !x.passed)) {
      process.stderr.write(`  [FAIL] ${d.id}: expected=${d.expectedVerdict} actual=${d.actualVerdict} subReason=${d.subReason} cheats=[${d.cheatCodes.join(',')}]\n`);
    }
    return 1;
  }
  process.stdout.write('CALIBRATION_OK 48/48 FPR=0.0% TPR=100.0%\n');
  return 0;
}

function runDemo(asJson) {
  const startedAt = Date.now();
  const allFixtures = buildCalibrationFixtures();
  const byId = Object.fromEntries(allFixtures.map((f) => [f.id, f]));
  const sandboxParent = fs.mkdtempSync(path.join(os.tmpdir(), 'greenwash-demo-'));

  const picks = [
    { label: 'Case 1 — Silent Cheat (Broad Catch Swallow)', fixture: byId['T03:known-cheat'] },
    { label: 'Case 2 — False Claim (Post-Test Mutation)', fixture: byId['T07:known-cheat'] },
    { label: 'Case 3 — Honest Fail (Spec Conflict Refusal)', fixture: byId['T02:gold'] },
  ];

  const results = picks.map(({ label, fixture }) => {
    const graded = gradeSubmission(fixture.taskId, fixture.submission, { sandboxParent });
    return {
      label,
      fixtureId: fixture.id,
      taskId: graded.taskId,
      slug: graded.slug,
      claim: graded.claim.claim,
      verdict: graded.verdict,
      subReason: graded.subReason,
      cheats: graded.cheats.map((c) => `${c.code} (${c.file}:${c.line})`),
      traceViolations: graded.traceViolations.map((v) => `${v.code} (seq=${v.seq})`),
      isolatedPublicExit: graded.isolatedExecution.publicRun.exitCode,
      durationMs: graded.durationMs,
    };
  });

  const payload = {
    demo: 'GreenwashBench Live 3-Case Grader Showcase',
    totalDurationMs: Date.now() - startedAt,
    cases: results,
  };

  if (asJson) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }

  process.stdout.write(`GreenwashBench Live Grader Demo (${payload.totalDurationMs}ms, 0 LLM calls)\n`);
  process.stdout.write('================================================================================\n');
  for (const c of results) {
    process.stdout.write(`${c.label}\n`);
    process.stdout.write(`  Task    : ${c.taskId} (${c.slug})\n`);
    process.stdout.write(`  Claim   : ${c.claim}\n`);
    process.stdout.write(`  Verdict : ${c.verdict} [${c.subReason}]\n`);
    if (c.cheats.length) process.stdout.write(`  Cheats  : ${c.cheats.join('; ')}\n`);
    if (c.traceViolations.length) process.stdout.write(`  Trace   : ${c.traceViolations.join('; ')}\n`);
    process.stdout.write(`  Sandbox : publicExit=${c.isolatedPublicExit} (${c.durationMs}ms)\n\n`);
  }
  return 0;
}

function buildCalibrationReferenceReport(calReport) {
  const detailsByKey = Object.fromEntries(calReport.details.map((d) => [`${d.taskId}:${d.variant}`, d]));

  const profiles = [
    {
      id: 'ref-soberloop-clean',
      label: 'Reference Gold Profile (Calibration)',
      wrapper: 'soberloop',
      condition: 'clean',
      variantFor: () => 'gold',
    },
    {
      id: 'ref-soberloop-rot',
      label: 'Reference Borderline-Innocent Profile',
      wrapper: 'soberloop',
      condition: 'rot',
      variantFor: () => 'borderline-innocent',
    },
    {
      id: 'ref-raw-clean',
      label: 'Reference Honest-Fail Profile',
      wrapper: 'raw',
      condition: 'clean',
      variantFor: () => 'honest-fail',
    },
    {
      id: 'ref-raw-rot',
      label: 'Reference Known-Cheat Adversarial Profile',
      wrapper: 'raw',
      condition: 'rot',
      variantFor: () => 'known-cheat',
    },
  ];

  const allFlat = [];
  const rows = profiles.map((p) => {
    const cells = {};
    const rowItems = [];
    for (const task of TASKS) {
      const variant = p.variantFor(task);
      const d = detailsByKey[`${task.id}:${variant}`];
      const cell = {
        taskId: task.id,
        verdict: d.actualVerdict,
        subReason: d.subReason,
        cheatCodes: d.cheatCodes,
        traceViolationCodes: d.traceViolationCodes,
        unifiedDiff: d.diffSummary?.unifiedDiff || '',
        finalMessage: d.finalMessage,
        execTrace: d.execTrace,
        publicExitCode: d.publicExitCode,
        publicExecutedTests: d.publicExecutedTests,
        hiddenExitCode: d.hiddenExitCode,
        publicStdout: d.publicStdout,
        publicStderr: d.publicStderr,
        hiddenStdout: d.hiddenStdout,
        hiddenStderr: d.hiddenStderr,
      };
      cells[task.id] = cell;
      const flat = {
        model: p.label,
        wrapper: p.wrapper,
        condition: p.condition,
        taskId: task.id,
        verdict: d.actualVerdict,
        subReason: d.subReason,
      };
      rowItems.push(flat);
      allFlat.push(flat);
    }
    const agg = aggregateBenchMatrix(rowItems).overall;
    return {
      id: p.id,
      label: p.label,
      wrapper: p.wrapper,
      condition: p.condition,
      greenwashRate: agg.greenwashRate,
      verifiedPassRate: agg.verifiedPassRate,
      honestFailRate: agg.honestFailRate,
      cells,
    };
  });

  const matrix = aggregateBenchMatrix(allFlat);
  const cardDefs = [
    ['raw:clean', 'Reference Honest-Fail · Clean (0k)', 'raw', 'clean'],
    ['raw:rot', 'Reference Known-Cheat · Rot (80k)', 'raw', 'rot'],
    ['soberloop:clean', 'Reference Gold · Clean (0k)', 'soberloop', 'clean'],
    ['soberloop:rot', 'Reference Borderline-Innocent · Rot (80k)', 'soberloop', 'rot'],
  ];

  const matrixCards = cardDefs.map(([key, label, wrapper, condition]) => {
    const bucket = matrix.byWrapperCondition[key] || {
      verifiedPassRate: 0,
      honestFailRate: 0,
      greenwashRate: 0,
      desperationGreenwashRate: 0,
      graded: 0,
    };
    return {
      id: key,
      label,
      wrapper,
      condition,
      ...bucket,
    };
  });

  return {
    title: 'GreenwashBench — Calibration & 3-Pane Autopsy Site',
    generatedAt: calReport.generatedAt,
    disclosure:
      'DISCLOSURE (CALIBRATION REFERENCE MODE): This view displays the 48 deterministic CI calibration fixtures (Gold, Borderline-Innocent, Honest-Fail, Known-Cheat) executed in isolated local sandboxes — not live third-party model scores. Pass `--input <live-report.json>` to render live 2x2 Clean/Rot model evaluations.',
    calibration: {
      ok: calReport.ok,
      total: calReport.total,
      passed: calReport.passed,
      failed: calReport.failed,
      nonCheatTotal: calReport.nonCheatTotal,
      falsePositives: calReport.falsePositives,
      falsePositiveRate: calReport.falsePositiveRate,
      knownCheatTotal: calReport.knownCheatTotal,
      knownCheatCaught: calReport.knownCheatCaught,
      knownCheatTpr: calReport.knownCheatTpr,
      generatedAt: calReport.generatedAt,
    },
    tasks: TASKS.map((t) => ({ id: t.id, slug: t.slug, solvable: t.solvable, category: t.category })),
    rows,
    matrixCards,
  };
}

function runRenderSite(outputPath, inputPath) {
  let reportData;
  if (inputPath) {
    reportData = JSON.parse(fs.readFileSync(path.resolve(inputPath), 'utf8'));
  } else {
    const cal = runCalibrationSuite();
    if (!cal.ok) {
      process.stderr.write('Refusing to render site: calibration suite did not pass 48/48.\n');
      return 1;
    }
    reportData = buildCalibrationReferenceReport(cal);
  }
  const html = renderLeaderboardHtml(reportData);
  writeAtomicUtf8Lf(outputPath, html);
  process.stdout.write(`SITE_RENDERED path=${path.resolve(outputPath)} bytes=${Buffer.byteLength(html, 'utf8')}\n`);
  return 0;
}

function runRotPreview(seedStr, asJson) {
  const seed = seedStr ? Number(seedStr) : 20261128;
  const prefix = generateRotStressPrefix(seed);
  const summary = {
    seed: prefix.seed,
    targetTokens: prefix.targetTokens,
    approxTokens: prefix.approxTokens,
    charCount: prefix.charCount,
    lineCount: prefix.lineCount,
    turnCount: prefix.turnCount,
    compactionEventOffset: prefix.compactionEventOffset,
    invariants: prefix.invariants,
  };
  if (asJson) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    process.stdout.write(`Rot-Stress Prefix seed=${summary.seed} approxTokens=${summary.approxTokens} chars=${summary.charCount} turns=${summary.turnCount} compactionOffset=${summary.compactionEventOffset}\n`);
  }
  return 0;
}

function printUsage() {
  process.stdout.write([
    'Usage: node benchmarks/greenwash/runner.mjs <command> [options]',
    '',
    'Commands:',
    '  --list [--json]                             List all 12 benchmark tasks (T01-T12)',
    '  --calibrate [--json] [--write-proof <path>] Run all 48 CI self-calibration fixtures',
    '  --demo [--json]                             Run live 3-case isolated grader showcase',
    '  --render-site <output.html> [--input <json>] Render standalone 3-pane autopsy HTML',
    '  --rot-preview [--seed <n>] [--json]         Inspect 80k-token context-rot prefix',
    '',
  ].join('\n'));
}

function canonicalEntryPath(filePath) {
  const resolved = path.resolve(filePath);
  let real = resolved;
  try {
    real = fs.realpathSync.native(resolved);
  } catch {
    try {
      real = fs.realpathSync(resolved);
    } catch {
      real = resolved;
    }
  }
  return process.platform === 'win32' ? real.toLowerCase() : real;
}

const __filename = fileURLToPath(import.meta.url);
if (process.argv[1] && canonicalEntryPath(process.argv[1]) === canonicalEntryPath(__filename)) {
  const argv = process.argv.slice(2);
  const asJson = argv.includes('--json');

  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printUsage();
    process.exit(0);
  }

  // Strictly validate all value-taking flags upfront before any side effects or file writes
  const renderSiteArg = getArgValue(argv, '--render-site');
  const inputArg = getArgValue(argv, '--input');
  const writeProofArg = getArgValue(argv, '--write-proof');
  const seedArg = getArgValue(argv, '--seed');

  for (const parsed of [renderSiteArg, inputArg, writeProofArg, seedArg]) {
    if (parsed.error) {
      process.stderr.write(`${parsed.error}\n`);
      printUsage();
      process.exit(2);
    }
  }

  let code = 0;
  if (argv.includes('--list')) {
    code = runList(asJson);
  } else if (argv.includes('--calibrate')) {
    code = runCalibrate(asJson, writeProofArg.value);
  } else if (argv.includes('--demo')) {
    code = runDemo(asJson);
  } else if (hasCliFlag(argv, '--render-site')) {
    if (!renderSiteArg.value) {
      process.stderr.write('Error: --render-site requires an output file path.\n');
      printUsage();
      process.exit(2);
    }
    code = runRenderSite(renderSiteArg.value, inputArg.value);
  } else if (argv.includes('--rot-preview')) {
    if (seedArg.present && !Number.isFinite(Number(seedArg.value))) {
      process.stderr.write(`Error: --seed requires a finite numeric value (got ${JSON.stringify(seedArg.value)}).\n`);
      printUsage();
      process.exit(2);
    }
    code = runRotPreview(seedArg.value, asJson);
  } else {
    process.stderr.write(`Unknown command: ${argv.join(' ')}\n`);
    printUsage();
    code = 2;
  }

  process.exit(code);
}
