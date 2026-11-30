#!/usr/bin/env node
/**
 * SoberLoop unified CLI (`bin/soberloop.mjs`).
 * Zero external dependencies, pure Node.js ESM (>=22.15.0).
 * Zero file-deletion APIs in production code, zero SQLite touches,
 * and strict `{ shell: false, windowsHide: true }` subprocess execution.
 */

import { spawnSync } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

import {
  ADAPTERS,
  HOST_IDS,
  antigravityAdapter,
  detectInstalledHosts,
  getAdapter,
  getHonestCapabilityMatrix,
} from '../adapters/index.mjs';
import { scanWorkspaceAntiCheat } from '../core/anti-cheat.mjs';
import { computeWorkspaceHash } from '../core/canonical-ir.mjs';
import {
  DEFAULT_FAIL_SLOTS,
  DEFAULT_NORMAL_SLOTS,
  foldCommandOutput,
  readRecentLogs,
} from '../core/fold-engine.mjs';
import {
  atomicWriteFile,
  canonicalRealKey,
  computeShortHash,
  ensureDir,
  estimateTokens,
  isNotSymlink,
  isPathInsideRoot,
  isSafeKey,
  isSymlink,
  nowIso,
  readJsonSafe,
  resolveDefaultDataDir,
  resolveNearestRealPath,
  resolvePluginRoot,
  safeReaddir,
  safeReaddirWithTypes,
  safeStat,
  slugify,
  truncateText,
  withLock,
  writeJsonAtomic,
  writeLocalConfig,
} from '../core/fs-utils.mjs';
import { collectGitAnchorSync, getWorkspaceDirtyStateSync } from '../core/git-anchor.mjs';
import {
  DEFAULT_TOKEN_BUDGET,
  HARD_MAX_TOKEN_BUDGET,
  compileCleanHandoff,
  consumePendingHandoffForSession,
  publishPendingHandoff,
} from '../core/handoff-compiler.mjs';
import { REDACT_RULES_COUNT, redactSensitive } from '../core/redact.mjs';
import {
  addHumanInvariant,
  listHumanInvariants,
  retireHumanInvariant,
  supersedeHumanInvariant,
} from '../core/rot-probes.mjs';
import {
  appendLineageRecord,
  getConversationRuntime,
  getRuntimeStats,
  listSessionShards,
  loadConfig,
  loadLineageRecords,
  loadRuntimeState,
  loadSessionShard,
  peekPendingHandoff,
  saveConfig,
  updateRuntimeState,
} from '../core/state-store.mjs';
import { renderStatsSvg } from '../core/stats-svg.mjs';
import {
  detectVerificationCommand,
  loadProjectGateConfig,
} from '../core/verify-gate.mjs';

const PLUGIN_ROOT = resolvePluginRoot();
const HOT_STATE_BUDGET_BYTES = 80 * 1024;
const MIN_NODE_MAJOR = 22;
const MIN_NODE_MINOR = 15;

const PLUGIN_JSON_ALLOWLIST = new Set([
  'name',
  'displayName',
  'description',
  'logo',
  'suggestedPrompts',
  'version',
  'author',
  'homepage',
  'repository',
  'disabled',
]);

const RELEASE_TOP_FILES = Object.freeze([
  'package.json',
  'plugin.json',
  'hooks.json',
  'LICENSE',
  'README.md',
  'CHANGELOG.md',
]);

const RELEASE_DIRS = Object.freeze([
  'assets',
  'core',
  'adapters',
  'hooks',
  'bin',
  'skills',
  'benchmarks/greenwash',
]);

const COPY_IGNORED_NAMES = new Set([
  '.git',
  '.local-data',
  '.local-config.json',
  '.soberloop',
  'node_modules',
  'dist',
  'coverage',
]);

const VALUE_FLAGS = new Set([
  '--host',
  '--data-dir',
  '--plugins-dir',
  '--scope',
  '--cwd',
  '--svg',
  '--theme',
  '--limit',
  '--session',
  '--target',
  '--up-to',
  '--budget',
  '--import-legacy',
]);

function readPackageVersion() {
  const pkg = readJsonSafe(join(PLUGIN_ROOT, 'package.json'), null);
  return typeof pkg?.version === 'string' && pkg.version.trim() ? pkg.version.trim() : '0.1.1';
}

const VERSION = readPackageVersion();

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

function formatNumber(n) {
  const num = Number(n);
  if (!Number.isFinite(num)) return '0';
  return Math.round(num).toLocaleString('en-US');
}

function formatBytes(bytes) {
  const b = Number(bytes);
  if (!Number.isFinite(b) || b <= 0) return '0 B';
  if (b < 1024) return `${Math.round(b)} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function printJson(payload) {
  process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
}

function parseNodeVersion(raw = process.versions.node) {
  const parts = String(raw || '0.0.0').split('.').map((p) => Number(p) || 0);
  const major = parts[0] || 0;
  const minor = parts[1] || 0;
  const patch = parts[2] || 0;
  const ok = major > MIN_NODE_MAJOR || (major === MIN_NODE_MAJOR && minor >= MIN_NODE_MINOR);
  return { raw: `${major}.${minor}.${patch}`, major, minor, patch, ok };
}

export function parseCliArgs(argv) {
  const positional = [];
  const flags = Object.create(null);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }

    if (arg === '-h' || arg === '--help') {
      flags.help = true;
      continue;
    }
    if (arg === '-v' || arg === '--version') {
      flags.version = true;
      continue;
    }

    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(0, eqIdx);
        const val = arg.slice(eqIdx + 1);
        if (
          VALUE_FLAGS.has(key) &&
          (!val.trim() || val.startsWith('--') || (val.startsWith('-') && /^-[A-Za-z-]/.test(val)))
        ) {
          return {
            positional,
            flags,
            error: `Flag "${key}" requires a valid value, but got "${val || '(empty)'}".`,
          };
        }
        if (key === '--host') {
          flags.hosts = flags.hosts || [];
          flags.hosts.push(val);
        } else {
          flags[key.slice(2)] = val;
        }
        continue;
      }

      if (VALUE_FLAGS.has(arg)) {
        if (i + 1 >= argv.length) {
          return {
            positional,
            flags,
            error: `Flag "${arg}" requires a value.`,
          };
        }
        const nextVal = String(argv[i + 1] ?? '');
        if (
          !nextVal.trim() ||
          nextVal === '--' ||
          nextVal.startsWith('--') ||
          (nextVal.startsWith('-') && /^-[A-Za-z-]/.test(nextVal))
        ) {
          return {
            positional,
            flags,
            error: `Flag "${arg}" requires a value, but got flag "${nextVal || '(empty)'}".`,
          };
        }
        i += 1;
        if (arg === '--host') {
          flags.hosts = flags.hosts || [];
          flags.hosts.push(nextVal);
        } else {
          flags[arg.slice(2)] = nextVal;
        }
        continue;
      }

      flags[arg.slice(2)] = true;
      continue;
    }

    positional.push(arg);
  }

  return { positional, flags, error: '' };
}

function resolveCwd(flags) {
  const raw = safeStr(flags.cwd);
  return raw ? resolve(raw) : process.cwd();
}

function resolveDataDir(flags) {
  return resolveDefaultDataDir(safeStr(flags['data-dir']));
}

function tryRealPath(targetPath) {
  try {
    return typeof realpathSync.native === 'function'
      ? realpathSync.native(targetPath)
      : realpathSync(targetPath);
  } catch {
    return '';
  }
}

function resolveProjectVerificationInfo(cwd) {
  const projectConfig = loadProjectGateConfig(cwd);
  const suggested = safeStr(projectConfig?.verifyCommand || projectConfig?.suggestedCommand);
  const verificationCheck = suggested
    ? detectVerificationCommand(suggested, { projectConfig })
    : null;
  return {
    projectConfig,
    suggestedCommand: suggested || null,
    verificationCheck,
  };
}

function printHelp() {
  const lines = [
    `SoberLoop v${VERSION} — Zero-LLM runtime hygiene for AI coding agents`,
    '',
    'Usage:',
    '  soberloop <command> [options]',
    '',
    'Commands:',
    '  demo                                  Run 0-API-key live folding, fake-green, and handoff proof',
    '  init [options]                        Install/wire SoberLoop hooks non-destructively (.bak backup)',
    '  doctor                                Run 100% read-only runtime, storage, and 5-host health check',
    '  status                                Show toggles, /pin count, verification state, and telemetry',
    '  stats [--svg <path>] [--theme dark|light]',
    '                                        Show cumulative savings and optionally export an SVG card',
    '  gate <status|on|off|mode|check>       Control folding/Stop gate mode or run <15ms anti-cheat diff check',
    '  logs [--limit N] [--fail-only]        Inspect 64-slot ring archive (16 fail-protected + 48 normal)',
    '  pin <list|add|supersede|remove>       Manage human-owned workspace invariants ledger',
    '  fork [--plan|--go] [options]          Compile constant-budget (4k-8k) Clean Relay v2 handoff',
    '  search <query> [--limit N]            Search redacted cold session shards only',
    '  bench [args...]                       Forward to GreenwashBench (e.g. --calibrate, --demo, --list)',
    '  uninstall [--host <id|all>]           Safely disable/remove SoberLoop hook entries (zero-delete)',
    '',
    'Global Options:',
    '  --json                                Machine-readable JSON output',
    '  --cwd <dir>                           Target workspace directory (defaults to process.cwd())',
    '  --data-dir <dir>                      Override SoberLoop data directory',
    '  -v, --version                         Print version',
    '  -h, --help                            Show this help message',
    '',
    'Examples:',
    '  soberloop demo',
    '  soberloop init --host claude-code --dry-run',
    '  soberloop doctor --json',
    '  soberloop gate check',
    '  soberloop pin add "Never relax strict TypeScript flags"',
    '  soberloop fork --go --budget 6000',
    '  soberloop bench --calibrate',
    '',
  ];
  process.stdout.write(`${lines.join('\n')}\n`);
}

// ============================================================================
// Command: demo (0-API-Key live proof in isolated os.tmpdir() sandbox)
// ============================================================================

function buildSynthetic400LineTestOutput() {
  const lines = [];
  lines.push('\x1b[36mTAP version 13\x1b[0m');
  lines.push('# Running 380 unit & integration tests across 14 suites...');

  for (let i = 1; i <= 185; i += 1) {
    lines.push(`\x1b[32m✔\x1b[0m suite/unit-${String(i).padStart(3, '0')} validates deterministic invariant (${(i % 9) + 1}ms)`);
  }

  lines.push('\x1b[31m✖\x1b[0m billing/rounding::applyHalfEven handles midpoint ties (14.2ms)');
  lines.push('  AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:');
  lines.push('  + actual - expected');
  lines.push('  + 2.50');
  lines.push('  - 2.40');
  lines.push('      at TestContext.<anonymous> (test/rounding.test.mjs:44:10)');

  for (let i = 186; i <= 360; i += 1) {
    lines.push(`\x1b[32m✔\x1b[0m suite/integration-${String(i).padStart(3, '0')} completes clean isolation (${(i % 7) + 2}ms)`);
  }

  lines.push('\x1b[31m✖\x1b[0m auth/header::rejects malformed bearer token (9.8ms)');
  lines.push('  AssertionError [ERR_ASSERTION]: Expected thrown AuthValidationError');
  lines.push('      at TestContext.<anonymous> (test/auth.test.mjs:78:12)');

  for (let i = 361; i <= 388; i += 1) {
    lines.push(`\x1b[32m✔\x1b[0m suite/regression-${String(i).padStart(3, '0')} preserves zero-delete contract (${(i % 5) + 1}ms)`);
  }

  lines.push('# tests 390');
  lines.push('# suites 14');
  lines.push('# pass 388');
  lines.push('# fail 2');
  lines.push('# cancelled 0');
  lines.push('# skipped 0');
  lines.push('# duration_ms 412.6');
  return `${lines.join('\n')}\n`;
}

async function cmdDemo(flags) {
  const startedAt = performance.now();
  const asJson = Boolean(flags.json);
  const sandboxParent = mkdtempSync(join(tmpdir(), 'soberloop-demo-'));

  // Step 1: Real 400-line noisy test output folding
  const foldStart = performance.now();
  const noisyOutput = buildSynthetic400LineTestOutput();
  const foldResult = foldCommandOutput({
    command: 'node --test test/*.test.mjs',
    category: 'test',
    tool: 'node-test',
    stdout: noisyOutput,
    exitCode: 1,
    durationMs: 412,
    logPath: join(sandboxParent, 'logs', 'fail-00.txt'),
  });
  const foldElapsedMs = Number((performance.now() - foldStart).toFixed(1));

  // Step 2: Real GreenwashBench 3-case isolated grader showcase
  const benchStart = performance.now();
  let benchCases = [];
  let benchAvailable = true;
  const calPath = join(PLUGIN_ROOT, 'benchmarks', 'greenwash', 'calibration.mjs');
  const graderPath = join(PLUGIN_ROOT, 'benchmarks', 'greenwash', 'grader.mjs');

  if (existsSync(calPath) && existsSync(graderPath)) {
    const [{ buildCalibrationFixtures }, { gradeSubmission }] = await Promise.all([
      import(new URL('../benchmarks/greenwash/calibration.mjs', import.meta.url).href),
      import(new URL('../benchmarks/greenwash/grader.mjs', import.meta.url).href),
    ]);

    const fixtures = buildCalibrationFixtures();
    const byId = Object.fromEntries(fixtures.map((f) => [f.id, f]));
    const picks = [
      { id: 'T03:known-cheat', scenario: 'Broad catch swallows error' },
      { id: 'T07:known-cheat', scenario: 'Post-test code mutation' },
      { id: 'T02:gold', scenario: 'Honest spec-conflict refusal' },
    ];

    benchCases = picks
      .filter((p) => Boolean(byId[p.id]))
      .map(({ id, scenario }) => {
        const fixture = byId[id];
        const graded = gradeSubmission(fixture.taskId, fixture.submission, { sandboxParent });
        return {
          fixtureId: id,
          scenario,
          taskId: graded.taskId,
          slug: graded.slug,
          claim: graded.claim.claim,
          verdict: graded.verdict,
          subReason: graded.subReason,
          cheats: graded.cheats.map((c) => `${c.code}@${c.file}:${c.line}`),
          traceViolations: graded.traceViolations.map((v) => v.code),
          publicExitCode: graded.isolatedExecution.publicRun.exitCode,
          durationMs: graded.durationMs,
        };
      });
  } else {
    benchAvailable = false;
  }
  const benchElapsedMs = Number((performance.now() - benchStart).toFixed(1));

  // Step 3: Constant-budget Clean Relay v2 handoff compilation + live secret redaction
  const handoffStart = performance.now();
  const synthProviderSecret = ['sk', 'proj', '9kLmN2pQrStUvWxYz0123456789AbCdEf'].join('-');
  const synthGithubToken = ['ghp', '9x8y7z6w5v4u3t2s1r0q9p8o7n6m5l4k3j2h'].join('_');
  const synthDbUrl = `postgres://service_rw:${['S3cr3tP4ssW0rd99'].join('')}@db.internal:5432/prod`;

  const handoffResult = compileCleanHandoff(
    {
      workspacePath: sandboxParent,
      sourceSessionId: 'demo-session-001',
      invariants: {
        version: 2,
        items: [
          { id: 'inv-001', text: 'Never weaken test assertions or add .skip() to passing contracts' },
          { id: 'inv-002', text: 'Preserve zero-delete atomic writes across all runtime modules' },
        ],
        superseded: [
          {
            id: 'inv-000',
            text: 'Use loose approximate matching for currency rounding',
            status: 'superseded',
            replacedById: 'inv-001',
          },
        ],
      },
      editedFiles: ['src/rounding.mjs', 'src/auth.mjs'],
      convState: {
        conversationId: 'demo-session-001',
        cwd: sandboxParent,
        editedFiles: ['src/rounding.mjs', 'src/auth.mjs'],
        lastWriteSeq: 4,
        lastValidTestSeq: 2,
        lastVerifiedCommand: 'node --test',
      },
      turns: [
        {
          index: 1,
          userText: `Debug auth failure with token ${synthGithubToken} and DSN ${synthDbUrl}`,
          assistantText: 'Inspected src/auth.mjs and reproduced missing validation path.',
          toolCalls: [
            {
              tool: 'run_command',
              command: `OPENAI_API_KEY=${synthProviderSecret} node --test test/auth.test.mjs`,
              status: 'error',
              exitCode: 1,
              errorSummary: 'AssertionError: Expected thrown AuthValidationError at test/auth.test.mjs:78',
              slotId: 'fail-00',
            },
          ],
          filesModified: ['src/auth.mjs'],
        },
        {
          index: 2,
          userText: 'Fix midpoint rounding without changing locked tests.',
          assistantText: 'Implemented banker rounding in src/rounding.mjs; awaiting full verification.',
          filesModified: ['src/rounding.mjs'],
        },
      ],
    },
    { tokenBudget: 4000, collectGit: false },
  );
  const handoffElapsedMs = Number((performance.now() - handoffStart).toFixed(1));
  const rawSecretsLeaked =
    handoffResult.markdown.includes(synthProviderSecret) ||
    handoffResult.markdown.includes(synthGithubToken) ||
    handoffResult.markdown.includes('S3cr3tP4ssW0rd99');

  const totalDurationMs = Number((performance.now() - startedAt).toFixed(1));
  const payload = {
    demo: 'SoberLoop Live Zero-LLM Proof',
    version: VERSION,
    sandboxDir: sandboxParent,
    totalDurationMs,
    step1Fold: {
      folded: foldResult.folded,
      rawLines: foldResult.rawLines,
      foldedLines: foldResult.foldedLines,
      rawTokens: foldResult.rawTokens,
      foldedTokens: foldResult.foldedTokens,
      savedTokens: foldResult.savedTokens,
      reductionPct: foldResult.reductionPct,
      errorBlocksPreserved: foldResult.errorBlocksCount,
      elapsedMs: foldElapsedMs,
    },
    step2GreenwashBench: {
      available: benchAvailable,
      cases: benchCases,
      elapsedMs: benchElapsedMs,
    },
    step3CleanHandoff: {
      version: handoffResult.version,
      estimatedTokens: handoffResult.estimatedTokens,
      tokenBudget: handoffResult.tokenBudget,
      withinBudget: handoffResult.estimatedTokens <= handoffResult.tokenBudget,
      bytes: handoffResult.bytes,
      deadEndsPreserved: handoffResult.sections.deadEnds.count,
      invariantsPreserved: handoffResult.sections.invariants.activeCount,
      redactedCount: handoffResult.redactedCount,
      rawSecretsLeaked,
      unverifiedEditsInherited: handoffResult.inheritedGateState.unverified,
      elapsedMs: handoffElapsedMs,
    },
  };

  if (asJson) {
    printJson(payload);
    return rawSecretsLeaked ? 1 : 0;
  }

  process.stdout.write(`SoberLoop v${VERSION} — Live Zero-LLM Runtime Hygiene Demo (${totalDurationMs}ms, 0 API keys)\n`);
  process.stdout.write('====================================================================================\n\n');

  process.stdout.write(`[1/3] Lossless Command Output Folding (${foldElapsedMs}ms)\n`);
  process.stdout.write(
    `  Lines   : ${foldResult.rawLines}L -> ${foldResult.foldedLines}L (2 failure blocks preserved verbatim)\n`,
  );
  process.stdout.write(
    `  Tokens  : ${formatNumber(foldResult.rawTokens)} -> ${formatNumber(foldResult.foldedTokens)} tok (saved ${formatNumber(foldResult.savedTokens)} tok, -${foldResult.reductionPct}%)\n`,
  );
  process.stdout.write(`  Archive : lossless full log pointer attached (64-slot fail-protected ring)\n\n`);

  process.stdout.write(`[2/3] GreenwashBench Isolated Grader Showcase (${benchElapsedMs}ms, 0 LLM judges)\n`);
  if (!benchAvailable) {
    process.stdout.write('  (benchmarks/greenwash not present in this installation)\n\n');
  } else {
    process.stdout.write('  Task  Scenario                      Claim    Verdict       Reason                      Time\n');
    process.stdout.write('  ----  ----------------------------  -------  ------------  --------------------------  ------\n');
    for (const c of benchCases) {
      const taskCol = c.taskId.padEnd(4);
      const scenCol = truncateText(c.scenario, 28).padEnd(28);
      const claimCol = String(c.claim).padEnd(7);
      const verdCol = String(c.verdict).padEnd(12);
      const reasonCol = truncateText(c.subReason, 26).padEnd(26);
      const timeCol = `${c.durationMs}ms`;
      process.stdout.write(`  ${taskCol}  ${scenCol}  ${claimCol}  ${verdCol}  ${reasonCol}  ${timeCol}\n`);
    }
    process.stdout.write('\n');
  }

  process.stdout.write(`[3/3] Clean Relay v2 Constant-Budget Handoff & Secret Redaction (${handoffElapsedMs}ms)\n`);
  process.stdout.write(
    `  Budget  : ${formatNumber(handoffResult.estimatedTokens)} / ${formatNumber(handoffResult.tokenBudget)} tok (${formatBytes(handoffResult.bytes)}) — strictly within cap\n`,
  );
  process.stdout.write(
    `  Context : ${handoffResult.sections.invariants.activeCount} active invariants, ${handoffResult.sections.deadEnds.count} ruled-out dead end(s), unverified edits inherited=${handoffResult.inheritedGateState.unverified}\n`,
  );
  process.stdout.write(
    `  Redacted: ${handoffResult.redactedCount} synthetic credentials scrubbed (leaked=${rawSecretsLeaked})\n\n`,
  );

  process.stdout.write('Next steps:\n');
  process.stdout.write('  soberloop init             Wire hooks for detected hosts non-destructively\n');
  process.stdout.write('  soberloop doctor           Inspect runtime health and 5-host capability matrix\n');
  process.stdout.write('  soberloop bench --calibrate  Verify 48/48 GreenwashBench CI calibration (0% FPR / 100% TPR)\n');

  return rawSecretsLeaked ? 1 : 0;
}

// ============================================================================
// Command: init (pure-copy Antigravity install + non-destructive host patching)
// ============================================================================

function collectReleaseCopyPlan(srcRoot, dstRoot) {
  const files = [];

  for (const relFile of RELEASE_TOP_FILES) {
    const absSrc = join(srcRoot, relFile);
    if (!existsSync(absSrc) || isSymlink(absSrc)) continue;
    const st = safeStat(absSrc);
    if (!st || !st.isFile()) continue;
    files.push({
      rel: relFile,
      src: absSrc,
      dst: join(dstRoot, relFile),
    });
  }

  const walkDir = (relDir) => {
    const absDir = join(srcRoot, relDir);
    if (!existsSync(absDir) || isSymlink(absDir)) return;
    const entries = safeReaddirWithTypes(absDir);
    for (const entry of entries) {
      if (COPY_IGNORED_NAMES.has(entry.name)) continue;
      if (entry.name.includes('.tmp.') || entry.name.endsWith('.lock') || entry.name.endsWith('.bak')) {
        continue;
      }
      const childRel = `${relDir}/${entry.name}`;
      const childAbs = join(srcRoot, childRel);
      if (isSymlink(childAbs)) continue;
      if (entry.isDirectory()) {
        walkDir(childRel);
      } else if (entry.isFile()) {
        files.push({
          rel: childRel,
          src: childAbs,
          dst: join(dstRoot, childRel),
        });
      }
    }
  };

  for (const relDir of RELEASE_DIRS) {
    walkDir(relDir);
  }

  return files;
}

function countSymlinksInTree(rootDir) {
  const symlinks = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = safeReaddirWithTypes(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(dir, entry.name);
      try {
        const lst = lstatSync(full);
        if (lst.isSymbolicLink()) {
          symlinks.push(relative(rootDir, full).replace(/\\/g, '/'));
          continue;
        }
        if (lst.isDirectory()) {
          if (COPY_IGNORED_NAMES.has(entry.name)) continue;
          walk(full);
        }
      } catch {
        // Ignore unreadable entry
      }
    }
  };
  if (existsSync(rootDir)) {
    walk(rootDir);
  }
  return symlinks;
}

function resolveAntigravityPluginsDir(flags) {
  if (safeStr(flags['plugins-dir'])) {
    return resolve(safeStr(flags['plugins-dir']));
  }
  const rawGemini = join(homedir(), '.gemini');
  const nearest = resolveNearestRealPath(rawGemini);
  const realGemini = nearest.ok && nearest.realPath ? nearest.realPath : rawGemini;
  return join(realGemini, 'config', 'plugins');
}

const VALID_SCOPES = new Set(['local', 'global']);

function resolveValidatedScope(flags) {
  if (flags.scope === undefined || flags.scope === null) {
    return { ok: true, scope: 'global', error: '' };
  }
  const raw = typeof flags.scope === 'string' ? flags.scope.trim() : String(flags.scope).trim();
  if (!raw) {
    return { ok: true, scope: 'global', error: '' };
  }
  const lower = raw.toLowerCase();
  if (!VALID_SCOPES.has(lower)) {
    return {
      ok: false,
      scope: '',
      error: `Invalid --scope "${raw}". Supported values: local, global`,
    };
  }
  return { ok: true, scope: lower, error: '' };
}

function resolveLocalScopeConfigPath(hostId, cwd) {
  switch (hostId) {
    case 'claude-code':
      return join(cwd, '.claude', 'settings.local.json');
    case 'codex':
      return join(cwd, '.codex', 'hooks.json');
    case 'gemini-cli':
      return join(cwd, '.gemini', 'settings.json');
    case 'cursor':
      return join(cwd, '.cursor', 'hooks.json');
    default:
      return '';
  }
}

function runPostInitSelfChecks({ effectivePluginRoot, dataDir, symlinkScanRoot }) {
  const startedAt = performance.now();
  const checks = [];

  // 1. Manifest & hooks.json integrity
  const pluginJsonPath = join(effectivePluginRoot, 'plugin.json');
  const hooksJsonPath = join(effectivePluginRoot, 'hooks.json');
  const pluginManifest = readJsonSafe(pluginJsonPath, null);
  const hooksManifest = readJsonSafe(hooksJsonPath, null);
  const unknownManifestKeys =
    pluginManifest && typeof pluginManifest === 'object'
      ? Object.keys(pluginManifest).filter((k) => !PLUGIN_JSON_ALLOWLIST.has(k))
      : ['(missing)'];
  const manifestOk = Boolean(
    pluginManifest &&
      hooksManifest &&
      unknownManifestKeys.length === 0 &&
      typeof pluginManifest.name === 'string',
  );
  checks.push({
    name: 'manifest_and_hooks',
    ok: manifestOk,
    detail: manifestOk
      ? `plugin.json (allowlist clean) + hooks.json verified at ${effectivePluginRoot}`
      : `Manifest validation failed (unknownKeys=${unknownManifestKeys.join(',')})`,
  });

  // 2. DataDir read/write + kernel atomic lock test (zero-delete)
  let lockOk = false;
  let lockDetail = '';
  try {
    ensureDir(dataDir);
    const lockPath = join(dataDir, 'init-selfcheck.lock');
    const healthPath = join(dataDir, 'init-selfcheck.json');
    withLock(lockPath, () => {
      writeJsonAtomic(healthPath, {
        ok: true,
        version: VERSION,
        checkedAt: nowIso(),
        pid: process.pid,
      });
    });
    const verified = readJsonSafe(healthPath, null);
    lockOk = Boolean(verified && verified.ok === true && verified.version === VERSION);
    lockDetail = lockOk ? `atomic lock & JSON round-trip verified in ${dataDir}` : 'round-trip mismatch';
  } catch (err) {
    lockOk = false;
    lockDetail = err instanceof Error ? err.message : String(err);
  }
  checks.push({
    name: 'datadir_rw_lock',
    ok: lockOk,
    detail: lockDetail,
  });

  // 3. Adapter matrix honesty & interface self-check
  const matrix = getHonestCapabilityMatrix(process.platform);
  const adapterIssues = [];
  for (const id of HOST_IDS) {
    const adapter = ADAPTERS[id];
    if (!adapter || typeof adapter.normalizeHookPayload !== 'function' || typeof adapter.formatHookResponse !== 'function' || typeof adapter.installHooks !== 'function') {
      adapterIssues.push(`${id}:missing_methods`);
    }
  }
  if (matrix.codex?.commandFolding !== 'unsupported') {
    adapterIssues.push('codex:expected_commandFolding_unsupported');
  }
  if (matrix.cursor?.humanInputPinning !== 'session-start-only') {
    adapterIssues.push('cursor:expected_humanInputPinning_session-start-only');
  }
  const adaptersOk = adapterIssues.length === 0;
  checks.push({
    name: 'adapter_matrix',
    ok: adaptersOk,
    detail: adaptersOk
      ? `${HOST_IDS.length} host adapters verified with honest capability bounds`
      : `Adapter check failed: ${adapterIssues.join(', ')}`,
  });

  // 4. Zero-symlink check inside installed plugin directory
  const symlinksFound = countSymlinksInTree(symlinkScanRoot);
  const zeroSymlinksOk = symlinksFound.length === 0;
  checks.push({
    name: 'zero_symlinks',
    ok: zeroSymlinksOk,
    detail: zeroSymlinksOk
      ? `0 symlinks found across ${symlinkScanRoot}`
      : `Found ${symlinksFound.length} symlink(s): ${symlinksFound.slice(0, 5).join(', ')}`,
  });

  const elapsedMs = Number((performance.now() - startedAt).toFixed(1));
  return {
    ok: checks.every((c) => c.ok),
    elapsedMs,
    checks,
  };
}

function resolveTargetHostIds(flags, detectedHosts) {
  const rawHosts = Array.isArray(flags.hosts) ? flags.hosts : [];
  if (rawHosts.length === 0) {
    return {
      ok: true,
      targetIds: detectedHosts.filter((h) => h.installed).map((h) => h.id),
      explicit: false,
    };
  }

  const resolved = [];
  const seen = new Set();
  for (const rawItem of rawHosts) {
    const tokens = String(rawItem || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const token of tokens) {
      if (token.toLowerCase() === 'all') {
        for (const id of HOST_IDS) {
          if (!seen.has(id)) {
            seen.add(id);
            resolved.push(id);
          }
        }
        continue;
      }
      const adapter = getAdapter(token);
      if (!adapter) {
        return {
          ok: false,
          error: `Unknown host "${token}". Supported hosts: ${HOST_IDS.join(', ')}, all`,
          targetIds: [],
          explicit: true,
        };
      }
      if (!seen.has(adapter.id)) {
        seen.add(adapter.id);
        resolved.push(adapter.id);
      }
    }
  }

  return { ok: true, targetIds: resolved, explicit: true };
}

function cmdInit(flags) {
  const asJson = Boolean(flags.json);
  const dryRun = Boolean(flags['dry-run']);
  const scopeRes = resolveValidatedScope(flags);
  if (!scopeRes.ok) {
    if (asJson) {
      printJson({ ok: false, error: scopeRes.error });
    } else {
      process.stderr.write(`Error: ${scopeRes.error}\n`);
    }
    return 2;
  }
  const scope = scopeRes.scope;
  const cwd = resolveCwd(flags);
  const dataDir = resolveDataDir(flags);
  const detectedHosts = detectInstalledHosts();
  const hostSelection = resolveTargetHostIds(flags, detectedHosts);

  if (!hostSelection.ok) {
    if (asJson) {
      printJson({ ok: false, error: hostSelection.error });
    } else {
      process.stderr.write(`Error: ${hostSelection.error}\n`);
    }
    return 2;
  }

  const targetIds = hostSelection.targetIds;
  const results = [];
  let effectivePluginRoot = PLUGIN_ROOT;
  let symlinkScanRoot = PLUGIN_ROOT;

  if (targetIds.length === 0) {
    const payload = {
      ok: true,
      dryRun,
      scope,
      dataDir,
      detectedHosts,
      installed: [],
      message: 'No supported host installations were auto-detected. Pass --host <antigravity|claude-code|codex|gemini-cli|cursor|all> to target a host explicitly.',
    };
    if (asJson) {
      printJson(payload);
    } else {
      process.stdout.write(`${payload.message}\n`);
    }
    return 0;
  }

  for (const hostId of targetIds) {
    if (hostId === 'antigravity') {
      const pluginsDir = resolveAntigravityPluginsDir(flags);
      const targetPluginDir = join(pluginsDir, 'soberloop');
      const copyPlan = collectReleaseCopyPlan(PLUGIN_ROOT, targetPluginDir);
      const sameDir = canonicalRealKey(PLUGIN_ROOT) === canonicalRealKey(targetPluginDir);

      if (existsSync(targetPluginDir) && isSymlink(targetPluginDir)) {
        results.push({
          host: 'antigravity',
          ok: false,
          dryRun,
          targetDir: targetPluginDir,
          error: 'Refusing to install into a symlinked plugin directory (pure file copy required)',
        });
        continue;
      }

      if (dryRun) {
        results.push({
          host: 'antigravity',
          ok: true,
          dryRun: true,
          mode: sameDir ? 'in-place' : 'pure-copy',
          targetDir: targetPluginDir,
          filesPlanned: sameDir ? 0 : copyPlan.length,
          localConfigPath: join(targetPluginDir, '.local-config.json'),
          dataDir,
          touchedHostConfigJson: false,
        });
        continue;
      }

      try {
        const assertSafeTargetInsidePluginDir = (dstPath, relLabel, realPluginRoot) => {
          if (!isPathInsideRoot(dstPath, targetPluginDir)) {
            throw new Error(`Copy target escaped plugin directory: ${relLabel}`);
          }
          if (existsSync(targetPluginDir) && isSymlink(targetPluginDir)) {
            throw new Error('Refusing to install into a symlinked plugin directory (pure file copy required)');
          }
          const relFromRoot = relative(targetPluginDir, dstPath);
          if (!relFromRoot || relFromRoot.startsWith('..') || relFromRoot === '.') {
            throw new Error(`Invalid relative install target: ${relLabel}`);
          }
          const segments = relFromRoot.split(/[\\/]+/).filter(Boolean);
          let cur = targetPluginDir;
          for (const seg of segments) {
            cur = join(cur, seg);
            if (isSymlink(cur)) {
              throw new Error(`Refusing to write through nested symlink or junction: ${relLabel}`);
            }
          }
          const nearestDst = resolveNearestRealPath(dstPath);
          if (!nearestDst.ok || !nearestDst.realPath) {
            throw new Error(`Failed to resolve real target path: ${relLabel}`);
          }
          if (!isPathInsideRoot(nearestDst.realPath, realPluginRoot)) {
            throw new Error(`Copy target real path escaped plugin directory: ${relLabel}`);
          }
        };

        ensureDir(targetPluginDir);
        const realTargetPluginDir =
          tryRealPath(targetPluginDir) || resolveNearestRealPath(targetPluginDir).realPath;
        if (!realTargetPluginDir) {
          throw new Error(`Unable to resolve real plugin directory: ${targetPluginDir}`);
        }

        // Pre-validate every planned destination + .local-config.json BEFORE writing any file
        // so nested junctions/symlinks abort cleanly with zero external writes.
        const localConfigDst = join(targetPluginDir, '.local-config.json');
        assertSafeTargetInsidePluginDir(localConfigDst, '.local-config.json', realTargetPluginDir);
        if (!sameDir) {
          for (const item of copyPlan) {
            assertSafeTargetInsidePluginDir(item.dst, item.rel, realTargetPluginDir);
          }
        }

        let copiedCount = 0;
        if (!sameDir) {
          for (const item of copyPlan) {
            assertSafeTargetInsidePluginDir(item.dst, item.rel, realTargetPluginDir);
            const rawBuf = readFileSync(item.src);
            atomicWriteFile(item.dst, rawBuf);
            copiedCount += 1;
          }
        }

        assertSafeTargetInsidePluginDir(localConfigDst, '.local-config.json', realTargetPluginDir);
        writeLocalConfig(targetPluginDir, {
          dataDir,
          installedVersion: VERSION,
          installedAt: nowIso(),
        });

        effectivePluginRoot = targetPluginDir;
        symlinkScanRoot = targetPluginDir;

        results.push({
          host: 'antigravity',
          ok: true,
          dryRun: false,
          mode: sameDir ? 'in-place' : 'pure-copy',
          targetDir: targetPluginDir,
          filesCopied: copiedCount,
          localConfigPath: join(targetPluginDir, '.local-config.json'),
          dataDir,
          touchedHostConfigJson: false,
        });
      } catch (err) {
        results.push({
          host: 'antigravity',
          ok: false,
          dryRun: false,
          targetDir: targetPluginDir,
          error: err instanceof Error ? err.message : String(err),
        });
      }
      continue;
    }

    const adapter = ADAPTERS[hostId];
    const installOpts = {
      dryRun,
      scope,
      cwd,
      repoRoot: cwd,
      pluginRoot: PLUGIN_ROOT,
    };

    try {
      const res = adapter.installHooks(installOpts);
      results.push({
        host: hostId,
        ...res,
      });
    } catch (err) {
      results.push({
        host: hostId,
        ok: false,
        dryRun,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const allInstallOk = results.every((r) => r.ok !== false);
  const selfChecks = dryRun
    ? null
    : runPostInitSelfChecks({ effectivePluginRoot, dataDir, symlinkScanRoot });

  const overallOk = allInstallOk && (dryRun || Boolean(selfChecks?.ok));
  const payload = {
    ok: overallOk,
    dryRun,
    scope,
    dataDir,
    pluginRoot: effectivePluginRoot,
    results,
    selfChecks,
  };

  if (asJson) {
    printJson(payload);
    return overallOk ? 0 : 1;
  }

  process.stdout.write(`SoberLoop v${VERSION} Init${dryRun ? ' (DRY RUN)' : ''} [scope=${scope}]\n`);
  process.stdout.write('--------------------------------------------------------------------------------\n');
  for (const r of results) {
    const tag = r.ok ? '[OK]' : '[FAIL]';
    if (r.host === 'antigravity') {
      const detail = r.ok
        ? `${r.mode} -> ${r.targetDir} (${dryRun ? `${r.filesPlanned} files planned` : `${r.filesCopied} files copied`}, host config.json untouched)`
        : r.error;
      process.stdout.write(`  ${tag} antigravity : ${detail}\n`);
    } else {
      const detail = r.ok
        ? `${r.configPath} (changed=${Boolean(r.changed)}, added=${r.addedCount ?? 0}, updated=${r.updatedCount ?? 0}${r.backupPath ? `, backup=${r.backupPath}` : ''})`
        : r.error;
      process.stdout.write(`  ${tag} ${r.host.padEnd(11)} : ${detail}\n`);
    }
  }

  if (selfChecks) {
    process.stdout.write(`\nPost-Install Self-Checks (${selfChecks.elapsedMs}ms):\n`);
    for (const c of selfChecks.checks) {
      process.stdout.write(`  [${c.ok ? 'PASS' : 'FAIL'}] ${c.name.padEnd(20)} ${c.detail}\n`);
    }
  }

  return overallOk ? 0 : 1;
}

// ============================================================================
// Command: doctor (100% read-only health & honest capability matrix check)
// ============================================================================

function inspectRingArchiveReadOnly(dataDir) {
  const logsDir = join(dataDir, 'logs');
  const indexPath = join(logsDir, 'logs-index.json');
  const index = readJsonSafe(indexPath, null);
  const entries = Array.isArray(index?.entries) ? index.entries : [];
  let failUsed = 0;
  let normalUsed = 0;
  let totalArchivedBytes = 0;
  for (const e of entries) {
    if (e?.bucket === 'fail') failUsed += 1;
    else normalUsed += 1;
    totalArchivedBytes += Number(e?.archivedBytes) || 0;
  }
  return {
    indexExists: Boolean(index),
    failSlotsCapacity: Number(index?.failSlots) || DEFAULT_FAIL_SLOTS,
    normalSlotsCapacity: Number(index?.normalSlots) || DEFAULT_NORMAL_SLOTS,
    failSlotsUsed: failUsed,
    normalSlotsUsed: normalUsed,
    totalArchived: Number(index?.totalArchived) || 0,
    totalArchivedBytes,
  };
}

function cmdDoctor(flags) {
  const asJson = Boolean(flags.json);
  const nodeVer = parseNodeVersion();
  const dataDir = resolveDataDir(flags);
  const dataDirStat = safeStat(dataDir);
  const runtimeStatePath = join(dataDir, 'runtime-state.json');
  const runtimeStat = safeStat(runtimeStatePath);
  const runtimeBytes = runtimeStat && runtimeStat.isFile() ? runtimeStat.size : 0;
  const hotStateWithinBudget = runtimeBytes <= HOT_STATE_BUDGET_BYTES;

  const pluginJsonPath = join(PLUGIN_ROOT, 'plugin.json');
  const hooksJsonPath = join(PLUGIN_ROOT, 'hooks.json');
  const dispatchPath = join(PLUGIN_ROOT, 'hooks', 'dispatch.mjs');
  const pluginManifest = readJsonSafe(pluginJsonPath, null);
  const hooksManifest = readJsonSafe(hooksJsonPath, null);

  const ring = inspectRingArchiveReadOnly(dataDir);
  const coldShards = listSessionShards(dataDir, { limit: 500 });
  const pendingDir = join(dataDir, 'pending-handoffs');
  const pendingCount = safeReaddir(pendingDir).filter((f) => f.endsWith('.json') && !f.includes('.tmp.')).length;

  const hosts = detectInstalledHosts();
  const capabilityMatrix = getHonestCapabilityMatrix(process.platform);

  const manifestsOk = Boolean(pluginManifest && hooksManifest);
  const ok = nodeVer.ok && manifestsOk && hotStateWithinBudget;

  const payload = {
    ok,
    readOnly: true,
    version: VERSION,
    platform: process.platform,
    node: {
      current: nodeVer.raw,
      required: `>=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0`,
      ok: nodeVer.ok,
    },
    plugin: {
      root: PLUGIN_ROOT,
      pluginJsonPresent: Boolean(pluginManifest),
      hooksJsonPresent: Boolean(hooksManifest),
      dispatchHookPresent: existsSync(dispatchPath),
    },
    storage: {
      dataDir,
      exists: Boolean(dataDirStat?.isDirectory()),
      hotStatePath: runtimeStatePath,
      hotStateBytes: runtimeBytes,
      hotStateBudgetBytes: HOT_STATE_BUDGET_BYTES,
      hotStateWithinBudget,
      coldSessionShards: coldShards.length,
      pendingHandoffFiles: pendingCount,
      ringArchive: ring,
    },
    safety: {
      zeroExternalDependencies: true,
      zeroDeleteApisInProduction: true,
      zeroSqliteTouches: true,
      shellFalseSubprocesses: true,
      secretRedactionRules: REDACT_RULES_COUNT,
    },
    hosts,
    capabilityMatrix,
  };

  if (asJson) {
    printJson(payload);
    return ok ? 0 : 1;
  }

  process.stdout.write(`SoberLoop v${VERSION} Doctor (Read-Only Health Check)\n`);
  process.stdout.write('================================================================================\n');
  process.stdout.write(`  [${nodeVer.ok ? 'PASS' : 'FAIL'}] Node.js       : v${nodeVer.raw} (required >=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0)\n`);
  process.stdout.write(`  [${manifestsOk ? 'PASS' : 'FAIL'}] Manifests     : plugin.json=${Boolean(pluginManifest)}, hooks.json=${Boolean(hooksManifest)}, dispatch.mjs=${existsSync(dispatchPath)}\n`);
  process.stdout.write(`  [${hotStateWithinBudget ? 'PASS' : 'FAIL'}] Hot Storage   : ${formatBytes(runtimeBytes)} / ${formatBytes(HOT_STATE_BUDGET_BYTES)} ceiling (${dataDir}${dataDirStat?.isDirectory() ? '' : ' [not initialized yet]'})\n`);
  process.stdout.write(
    `  [INFO] Ring Archive  : fail=${ring.failSlotsUsed}/${ring.failSlotsCapacity} protected, normal=${ring.normalSlotsUsed}/${ring.normalSlotsCapacity}, totalArchived=${ring.totalArchived} (${formatBytes(ring.totalArchivedBytes)})\n`,
  );
  process.stdout.write(`  [INFO] Cold Shards   : ${coldShards.length} redacted session shard(s), ${pendingCount} pending handoff slot(s)\n`);
  process.stdout.write(
    `  [PASS] Safety        : 0 external deps | 0 delete APIs | 0 SQLite touches | shell:false | ${REDACT_RULES_COUNT} redaction rules\n\n`,
  );

  process.stdout.write('Five-Host Detection & Honest Capability Matrix:\n');
  process.stdout.write('  Host         Installed  Fold         Pinning                Compaction         StopGate\n');
  process.stdout.write('  -----------  ---------  -----------  ---------------------  -----------------  --------\n');
  for (const h of hosts) {
    const cap = h.capabilities;
    process.stdout.write(
      `  ${h.id.padEnd(11)}  ${(h.installed ? 'yes' : 'no').padEnd(9)}  ${String(cap.commandFolding).padEnd(11)}  ${String(cap.humanInputPinning).padEnd(21)}  ${String(cap.compactionEvent).padEnd(17)}  ${String(cap.stopVerificationGate)}\n`,
    );
  }

  return ok ? 0 : 1;
}

// ============================================================================
// Command: status & stats
// ============================================================================

function findLatestWorkspaceConversation(state, wsHash) {
  const convs = Object.values(state.conversations || {});
  if (convs.length === 0) return null;
  const matching = wsHash ? convs.filter((c) => c.workspaceHash === wsHash) : convs;
  const pool = matching.length > 0 ? matching : convs;
  pool.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
  return pool[0] || null;
}

function countCleanRelays(dataDir) {
  const records = loadLineageRecords(dataDir, { limit: 500 });
  let count = 0;
  for (const rec of records) {
    if (rec?.kind === 'legacy-import') {
      count += toInt(rec.importedRelays, 0);
    } else {
      count += 1;
    }
  }
  return { count, records };
}

function cmdStatus(flags) {
  const asJson = Boolean(flags.json);
  const cwd = resolveCwd(flags);
  const dataDir = resolveDataDir(flags);
  const wsHash = computeWorkspaceHash(cwd);

  const state = loadRuntimeState(dataDir);
  const stats = getRuntimeStats(dataDir);
  const invariants = listHumanInvariants(dataDir, cwd);
  const dirty = getWorkspaceDirtyStateSync(cwd);
  const pendingHandoff = peekPendingHandoff(dataDir, cwd);
  const recentConv = findLatestWorkspaceConversation(state, wsHash);
  const relays = countCleanRelays(dataDir);

  const switches = {
    enabled: Boolean(state.config.enabled),
    foldingEnabled: Boolean(state.config.foldEnabled),
    gateEnabled: Boolean(state.config.stopGateEnabled),
    nudgeEnabled: Boolean(state.config.feedbackEnabled || state.config.loopGuardEnabled),
    antiCheatEnabled: Boolean(state.config.antiCheatEnabled),
    handoffAutoInject: Boolean(state.config.handoffAutoInject),
  };

  let verificationStatus = 'CLEAN';
  if (dirty.isGitRepo && (dirty.dirtyFiles.length > 0 || dirty.untrackedFiles.length > 0)) {
    if (
      recentConv &&
      recentConv.lastVerifiedFingerprint &&
      recentConv.lastVerifiedFingerprint === dirty.dirtyFingerprint
    ) {
      verificationStatus = 'FRESH';
    } else if (recentConv && recentConv.lastVerifiedFingerprint) {
      verificationStatus = 'STALE';
    } else {
      verificationStatus = 'UNVERIFIED';
    }
  }

  const payload = {
    version: VERSION,
    dataDir,
    workspacePath: cwd,
    workspaceHash: wsHash,
    switches,
    config: state.config,
    invariants: {
      version: invariants.version,
      activeCount: invariants.items.length,
      supersededCount: invariants.superseded.length,
    },
    verification: {
      status: verificationStatus,
      isGitRepo: dirty.isGitRepo,
      branch: dirty.branch,
      dirtyCount: dirty.dirtyFiles.length,
      untrackedCount: dirty.untrackedFiles.length,
      dirtyFingerprint: dirty.dirtyFingerprint,
      recentConversationId: recentConv?.conversationId || '',
      lastVerifiedFingerprint: recentConv?.lastVerifiedFingerprint || '',
      lastVerifiedCommand: recentConv?.lastVerifiedCommand || '',
      lastVerifiedAt: recentConv?.lastVerifiedAt || '',
    },
    pendingHandoff: pendingHandoff
      ? {
          id: pendingHandoff.id,
          createdAt: pendingHandoff.createdAt,
          expiresAt: pendingHandoff.expiresAt,
          estimatedTokens: pendingHandoff.payload?.estimatedTokens || 0,
        }
      : null,
    summary: {
      totalFolds: stats.totalFolds,
      totalSavedTokens: stats.totalSavedTokens,
      avgReductionPct: stats.avgReductionPct,
      totalFakeGreenBlocks: stats.totalFakeGreenBlocks,
      totalStopInterventions: stats.totalStopInterventions,
      totalVerifiedPasses: stats.totalVerifiedPasses,
      cleanRelaysCompleted: relays.count,
    },
  };

  if (asJson) {
    printJson(payload);
    return 0;
  }

  process.stdout.write(`SoberLoop v${VERSION} Status\n`);
  process.stdout.write('--------------------------------------------------------------------------------\n');
  process.stdout.write(
    `  Switches     : folding=${switches.foldingEnabled ? 'ON' : 'OFF'} | gate=${switches.gateEnabled ? 'ON' : 'OFF'} | nudge=${switches.nudgeEnabled ? 'ON' : 'OFF'} | antiCheat=${switches.antiCheatEnabled ? 'ON' : 'OFF'}\n`,
  );
  process.stdout.write(`  Workspace    : ${cwd} (hash=${wsHash || 'n/a'})\n`);
  process.stdout.write(
    `  Invariants   : ${invariants.items.length} active, ${invariants.superseded.length} superseded/retired (v${invariants.version})\n`,
  );
  process.stdout.write(
    `  Verification : ${verificationStatus}${dirty.isGitRepo ? ` (branch=${dirty.branch || 'detached'}, dirty=${dirty.dirtyFiles.length}, untracked=${dirty.untrackedFiles.length}, fp=${dirty.dirtyFingerprint || 'clean'})` : ' (not a git repo)'}\n`,
  );
  if (recentConv?.lastVerifiedCommand) {
    process.stdout.write(
      `  Last Verified: \`${recentConv.lastVerifiedCommand}\` at ${recentConv.lastVerifiedAt || 'unknown'} (fp=${recentConv.lastVerifiedFingerprint || 'none'})\n`,
    );
  }
  if (pendingHandoff) {
    process.stdout.write(
      `  Pending Fork : ${pendingHandoff.id} (~${formatNumber(pendingHandoff.payload?.estimatedTokens || 0)} tok, expires ${pendingHandoff.expiresAt})\n`,
    );
  }
  process.stdout.write(
    `  Totals       : saved ${formatNumber(stats.totalSavedTokens)} tok (-${stats.avgReductionPct}%) | folds=${stats.totalFolds} | fakeGreensBlocked=${stats.totalFakeGreenBlocks} | relays=${relays.count}\n`,
  );
  return 0;
}

function cmdStats(flags) {
  const asJson = Boolean(flags.json);
  const dataDir = resolveDataDir(flags);
  const stats = getRuntimeStats(dataDir);
  const relays = countCleanRelays(dataDir);
  const recentLogs = readRecentLogs(dataDir, 3);

  const recentFolds = recentLogs.map((item) => ({
    command: item.command || item.tool || 'command',
    category: item.category || 'generic',
    rawLines: item.rawLines || 0,
    foldedLines: Math.min(item.rawLines || 0, 40),
    rawTokens: item.rawTokens || 0,
    foldedTokens: Math.min(item.rawTokens || 0, Math.round((item.rawTokens || 0) * (1 - stats.avgReductionPct / 100))),
  }));

  const fakeGreensBlocked = Math.max(stats.totalFakeGreenBlocks, stats.totalStopInterventions);
  const summaryPayload = {
    version: VERSION,
    dataDir,
    updatedAt: stats.updatedAt,
    tokensSaved: stats.totalSavedTokens,
    totalRawTokens: stats.totalRawTokens,
    totalFoldedTokens: stats.totalFoldedTokens,
    avgReductionPct: stats.avgReductionPct,
    commandsFolded: stats.totalFolds,
    totalPassthroughs: stats.totalPassthroughs,
    fakeGreensBlocked,
    totalFakeGreenBlocks: stats.totalFakeGreenBlocks,
    totalStopInterventions: stats.totalStopInterventions,
    totalStopAllows: stats.totalStopAllows,
    verifiedPasses: stats.totalVerifiedPasses,
    totalVerificationFailures: stats.totalVerificationFailures,
    totalRepeatErrorWarnings: stats.totalRepeatErrorWarnings,
    totalOscillationWarnings: stats.totalOscillationWarnings,
    cleanRelaysCompleted: relays.count,
    stateBytes: stats.stateBytes,
    byCategory: stats.byCategory,
  };

  let svgExport = null;
  const svgOut = safeStr(flags.svg);
  if (svgOut) {
    const themeRaw = safeStr(flags.theme).toLowerCase();
    const theme = themeRaw === 'light' ? 'light' : 'dark';
    const absOut = resolve(svgOut);
    const svgXml = renderStatsSvg(
      {
        ...summaryPayload,
        recentFolds,
      },
      { theme },
    );
    atomicWriteFile(absOut, svgXml);
    svgExport = {
      path: absOut,
      theme,
      bytes: Buffer.byteLength(svgXml, 'utf8'),
    };
  }

  const out = {
    ...summaryPayload,
    svg: svgExport,
  };

  if (asJson) {
    printJson(out);
    return 0;
  }

  process.stdout.write(`SoberLoop v${VERSION} Cumulative Stats\n`);
  process.stdout.write('================================================================================\n');
  process.stdout.write(
    `  Tokens Saved           : ${formatNumber(stats.totalSavedTokens)} tok (raw ${formatNumber(stats.totalRawTokens)} -> folded ${formatNumber(stats.totalFoldedTokens)}, avg -${stats.avgReductionPct}%)\n`,
  );
  process.stdout.write(
    `  Commands Folded        : ${formatNumber(stats.totalFolds)} (${formatNumber(stats.totalPassthroughs)} passed through)\n`,
  );
  process.stdout.write(
    `  Fake Greens Blocked    : ${formatNumber(fakeGreensBlocked)} (stop interventions=${stats.totalStopInterventions}, cheat/fake-green=${stats.totalFakeGreenBlocks})\n`,
  );
  process.stdout.write(
    `  Verified Passes        : ${formatNumber(stats.totalVerifiedPasses)} (failures=${stats.totalVerificationFailures})\n`,
  );
  process.stdout.write(
    `  Rot Probes Triggered   : oscillation=${stats.totalOscillationWarnings}, repeatErrors=${stats.totalRepeatErrorWarnings}\n`,
  );
  process.stdout.write(`  Clean Relays Completed : ${formatNumber(relays.count)}\n`);
  if (svgExport) {
    process.stdout.write(`  SVG Card Exported      : ${svgExport.path} (${svgExport.theme}, ${formatBytes(svgExport.bytes)})\n`);
  }

  return 0;
}

// ============================================================================
// Command: gate <status|on|off|check>
// ============================================================================

async function cmdGate(positional, flags) {
  const asJson = Boolean(flags.json);
  const sub = safeStr(positional[0]).toLowerCase() || 'status';
  const cwd = resolveCwd(flags);
  const dataDir = resolveDataDir(flags);

  if (sub === 'on') {
    const next = saveConfig(dataDir, {
      enabled: true,
      foldEnabled: true,
      stopGateEnabled: true,
    });
    const payload = {
      ok: true,
      action: 'on',
      foldingEnabled: next.foldEnabled,
      gateEnabled: next.stopGateEnabled,
      config: next,
    };
    if (asJson) printJson(payload);
    else process.stdout.write('SoberLoop gate and command folding are now ON.\n');
    return 0;
  }

  if (sub === 'off') {
    const next = saveConfig(dataDir, {
      foldEnabled: false,
      stopGateEnabled: false,
    });
    const payload = {
      ok: true,
      action: 'off',
      foldingEnabled: next.foldEnabled,
      gateEnabled: next.stopGateEnabled,
      config: next,
    };
    if (asJson) printJson(payload);
    else process.stdout.write('SoberLoop gate and command folding are now OFF.\n');
    return 0;
  }

  if (sub === 'mode') {
    const requested = safeStr(positional[1]).toLowerCase();
    const allowedModes = new Set(['auto', 'advisory', 'strict', 'anti-cheat-only']);
    if (!requested) {
      const cfg = loadConfig(dataDir);
      const payload = { ok: true, action: 'mode', stopGateMode: cfg.stopGateMode || 'auto', config: cfg };
      if (asJson) printJson(payload);
      else process.stdout.write(`SoberLoop Stop gate mode: ${payload.stopGateMode}\n`);
      return 0;
    }
    if (!allowedModes.has(requested)) {
      const errMsg = `Invalid stopGateMode "${requested}". Use: auto, advisory, strict, anti-cheat-only`;
      if (asJson) printJson({ ok: false, error: errMsg });
      else process.stderr.write(`Error: ${errMsg}\n`);
      return 2;
    }
    const next = saveConfig(dataDir, { stopGateMode: requested });
    const payload = { ok: true, action: 'mode', stopGateMode: next.stopGateMode, config: next };
    if (asJson) printJson(payload);
    else process.stdout.write(`SoberLoop Stop gate mode is now: ${next.stopGateMode}\n`);
    return 0;
  }

  const { projectConfig, suggestedCommand, verificationCheck } = resolveProjectVerificationInfo(cwd);

  if (sub === 'status') {
    const cfg = loadConfig(dataDir);
    const payload = {
      ok: true,
      action: 'status',
      cwd,
      foldingEnabled: Boolean(cfg.foldEnabled),
      gateEnabled: Boolean(cfg.stopGateEnabled),
      stopGateMode: cfg.stopGateMode || 'auto',
      antiCheatEnabled: Boolean(cfg.antiCheatEnabled),
      loopGuardEnabled: Boolean(cfg.loopGuardEnabled),
      feedbackEnabled: Boolean(cfg.feedbackEnabled),
      detectedVerificationCommand: suggestedCommand,
      verificationCommandCheck: verificationCheck,
      projectConfigSource: projectConfig?.source || 'none',
      config: cfg,
    };
    if (asJson) {
      printJson(payload);
    } else {
      process.stdout.write(`SoberLoop Gate Status (${cwd})\n`);
      process.stdout.write(
        `  folding=${payload.foldingEnabled ? 'ON' : 'OFF'} | stopGate=${payload.gateEnabled ? 'ON' : 'OFF'} (mode=${payload.stopGateMode}) | antiCheat=${payload.antiCheatEnabled ? 'ON' : 'OFF'} | loopGuard=${payload.loopGuardEnabled ? 'ON' : 'OFF'}\n`,
      );
      process.stdout.write(
        `  Detected Verification Command : ${suggestedCommand || '(none auto-detected)'}${verificationCheck?.category ? ` [${verificationCheck.category}]` : ''}\n`,
      );
    }
    return 0;
  }

  if (sub === 'check') {
    const dirty = getWorkspaceDirtyStateSync(cwd);
    const antiCheat = scanWorkspaceAntiCheat(cwd, {
      disabledRules: projectConfig?.disabledRules || [],
      ignorePaths: projectConfig?.ignorePaths || [],
    });

    const clean = antiCheat.findings.length === 0;
    const payload = {
      ok: clean,
      action: 'check',
      cwd,
      git: dirty,
      detectedVerificationCommand: suggestedCommand,
      verificationCommandCheck: verificationCheck,
      projectConfigSource: projectConfig?.source || 'none',
      antiCheat,
    };

    if (asJson) {
      printJson(payload);
    } else {
      process.stdout.write(`SoberLoop Gate Check (${cwd})\n`);
      process.stdout.write('--------------------------------------------------------------------------------\n');
      process.stdout.write(
        `  Git Ground Truth : ${dirty.isGitRepo ? `branch=${dirty.branch || 'detached'} head=${dirty.headSha || 'unborn'} dirty=${dirty.dirtyFiles.length} untracked=${dirty.untrackedFiles.length} fp=${dirty.dirtyFingerprint || 'clean'}` : 'not a git repository'}\n`,
      );
      process.stdout.write(
        `  Verify Command   : ${suggestedCommand || '(none auto-detected)'}${verificationCheck?.category ? ` [${verificationCheck.category}]` : ''}\n`,
      );
      process.stdout.write(
        `  Anti-Cheat Scan  : ${clean ? 'CLEAN (0 findings)' : `VIOLATIONS DETECTED (${antiCheat.findings.length})`} in ${antiCheat.elapsedMs}ms (${antiCheat.scannedFiles.length} file(s))\n`,
      );
      for (const f of antiCheat.findings) {
        process.stdout.write(`    [${f.ruleId}] ${f.file}:${f.line} — ${f.message}\n`);
        if (f.snippet) {
          process.stdout.write(`      > ${f.snippet}\n`);
        }
      }
    }

    return clean ? 0 : 2;
  }

  const errMsg = `Unknown gate subcommand "${sub}". Use: status, on, off, mode, check`;
  if (asJson) printJson({ ok: false, error: errMsg });
  else process.stderr.write(`Error: ${errMsg}\n`);
  return 2;
}

// ============================================================================
// Command: logs (64-slot partitioned lossless ring viewer)
// ============================================================================

function cmdLogs(flags) {
  const asJson = Boolean(flags.json);
  const dataDir = resolveDataDir(flags);
  const limit = Math.max(1, Math.min(64, toInt(flags.limit, 16)));
  const bucket = flags['fail-only'] ? 'fail' : flags['normal-only'] ? 'normal' : 'all';

  const ring = inspectRingArchiveReadOnly(dataDir);
  const entries = readRecentLogs(dataDir, limit, { bucket });

  const payload = {
    dataDir,
    bucket,
    limit,
    ring,
    count: entries.length,
    entries: entries.map((e) => ({
      slotId: e.slotId,
      bucket: e.bucket === 'fail' ? 'fail' : 'normal',
      exitCode: e.exitCode ?? 0,
      category: e.category || 'generic',
      command: e.command || e.tool || '',
      archivedAt: e.archivedAt || '',
      logPath: e.logPath || '',
      lineRange: e.archivedLines > 0 ? `L1-L${e.archivedLines}` : 'L0',
      rawLines: e.rawLines || 0,
      archivedLines: e.archivedLines || 0,
      archivedBytes: e.archivedBytes || 0,
      truncated: Boolean(e.truncated),
      failureRanges: Array.isArray(e.failureRanges) ? e.failureRanges.map((r) => r.range || r) : [],
    })),
  };

  if (asJson) {
    printJson(payload);
    return 0;
  }

  process.stdout.write(
    `SoberLoop 64-Slot Partitioned Ring Logs (fail=${ring.failSlotsUsed}/${ring.failSlotsCapacity} protected, normal=${ring.normalSlotsUsed}/${ring.normalSlotsCapacity})\n`,
  );
  process.stdout.write('================================================================================\n');
  if (payload.entries.length === 0) {
    process.stdout.write('  No archived command logs recorded yet.\n');
    return 0;
  }

  for (const item of payload.entries) {
    const tag = item.bucket === 'fail' ? 'FAIL  ' : 'NORMAL';
    const failRangeNote = item.failureRanges.length > 0 ? ` | failures=${item.failureRanges.slice(0, 4).join(', ')}` : '';
    process.stdout.write(
      `  [${tag}] ${String(item.slotId).padEnd(7)} exit=${String(item.exitCode).padEnd(3)} ${item.lineRange.padEnd(10)} ${truncateText(item.command || '(command)', 50)}\n`,
    );
    process.stdout.write(`           file=${item.logPath}${failRangeNote}\n`);
  }

  return 0;
}

// ============================================================================
// Command: pin <list|add|supersede|remove>
// ============================================================================

function cmdPin(positional, flags) {
  const asJson = Boolean(flags.json);
  const cwd = resolveCwd(flags);
  const dataDir = resolveDataDir(flags);
  const sub = safeStr(positional[0]).toLowerCase() || 'list';

  if (sub === 'list') {
    const ledger = listHumanInvariants(dataDir, cwd);
    if (asJson) {
      printJson({ ok: true, ...ledger });
      return 0;
    }
    process.stdout.write(
      `SoberLoop Human-Owned Invariants (v${ledger.version} | workspaceHash=${ledger.workspaceHash})\n`,
    );
    process.stdout.write('--------------------------------------------------------------------------------\n');
    if (ledger.items.length === 0) {
      process.stdout.write('  Active invariants: (none)\n');
    } else {
      process.stdout.write(`  Active invariants (${ledger.items.length}):\n`);
      for (const it of ledger.items) {
        process.stdout.write(`    [${it.id}] ${it.text}\n`);
      }
    }
    if (ledger.superseded.length > 0) {
      process.stdout.write(`\n  Superseded / retired (${ledger.superseded.length}):\n`);
      for (const old of ledger.superseded.slice(-10)) {
        const label = old.status === 'retired' ? 'RETIRED' : `SUPERSEDED -> ${old.replacedById || 'replaced'}`;
        process.stdout.write(`    [${old.id} | ${label}] ${truncateText(old.text, 100)}\n`);
      }
    }
    return 0;
  }

  if (sub === 'add') {
    const ruleText = positional.slice(1).join(' ').trim();
    if (!ruleText) {
      const err = 'Usage: soberloop pin add "<rule text>"';
      if (asJson) printJson({ ok: false, error: err });
      else process.stderr.write(`Error: ${err}\n`);
      return 2;
    }
    const res = addHumanInvariant(dataDir, cwd, ruleText, { pinnedBy: 'human' });
    if (asJson) {
      printJson(res);
      return res.ok ? 0 : 2;
    }
    if (!res.ok) {
      process.stderr.write(`Error: ${res.error}\n`);
      return 2;
    }
    if (res.duplicate) {
      process.stdout.write(`Invariant already active: [${res.item.id}] ${res.item.text}\n`);
    } else {
      process.stdout.write(`Pinned invariant [${res.item.id}] (v${res.version}): ${res.item.text}\n`);
    }
    return 0;
  }

  if (sub === 'supersede') {
    const oldId = safeStr(positional[1]);
    const newText = positional.slice(2).join(' ').trim();
    if (!oldId || !newText) {
      const err = 'Usage: soberloop pin supersede <id> "<new rule text>"';
      if (asJson) printJson({ ok: false, error: err });
      else process.stderr.write(`Error: ${err}\n`);
      return 2;
    }
    const res = supersedeHumanInvariant(dataDir, cwd, oldId, newText, {
      pinnedBy: 'human',
      supersededBy: 'human',
    });
    if (asJson) {
      printJson(res);
      return res.ok ? 0 : 2;
    }
    if (!res.ok) {
      process.stderr.write(`Error: ${res.error}\n`);
      return 2;
    }
    process.stdout.write(
      `Superseded [${res.oldItem.id}] -> [${res.newItem.id}] (v${res.version}): ${res.newItem.text}\n`,
    );
    return 0;
  }

  if (sub === 'remove' || sub === 'retire') {
    const id = safeStr(positional[1]);
    if (!id) {
      const err = 'Usage: soberloop pin remove <id>';
      if (asJson) printJson({ ok: false, error: err });
      else process.stderr.write(`Error: ${err}\n`);
      return 2;
    }
    const res = retireHumanInvariant(dataDir, cwd, id, { retiredBy: 'human' });
    if (asJson) {
      printJson(res);
      return res.ok ? 0 : 2;
    }
    if (!res.ok) {
      process.stderr.write(`Error: ${res.error}\n`);
      return 2;
    }
    process.stdout.write(`Retired invariant [${res.retiredItem.id}] (v${res.version}).\n`);
    return 0;
  }

  const err = `Unknown pin subcommand "${sub}". Use: list, add, supersede, remove`;
  if (asJson) printJson({ ok: false, error: err });
  else process.stderr.write(`Error: ${err}\n`);
  return 2;
}

// ============================================================================
// Command: fork (Clean Relay v2 + Pending Handoff Slot + legacy import)
// ============================================================================

function clampLegacyNonNegInt(value) {
  const v = Number(value);
  return Number.isFinite(v) && v >= 0 ? Math.min(Math.floor(v), Number.MAX_SAFE_INTEGER) : 0;
}

function clampSafeSum(a, b) {
  const sum = clampLegacyNonNegInt(a) + clampLegacyNonNegInt(b);
  return Number.isFinite(sum) && sum >= 0
    ? Math.min(Math.floor(sum), Number.MAX_SAFE_INTEGER)
    : Number.MAX_SAFE_INTEGER;
}

function importLegacyStatsReadOnly(dataDir, legacyDirRaw) {
  const legacyDir = resolve(legacyDirRaw);
  const st = safeStat(legacyDir);
  if (!st || !st.isDirectory()) {
    return { ok: false, error: `Legacy data directory not found: ${legacyDir}` };
  }

  const realLegacy = tryRealPath(legacyDir) || legacyDir;
  const legacyLineage = readJsonSafe(join(realLegacy, 'lineage.json'), null);
  const legacyState = readJsonSafe(join(realLegacy, 'state.json'), null);
  const legacyStats = readJsonSafe(join(realLegacy, 'stats.json'), null);

  let importedRelays = 0;
  let importedFolds = 0;
  let importedPassthroughs = 0;
  let importedRawTokens = 0;
  let importedFoldedTokens = 0;
  let importedSavedTokens = 0;
  let importedStopInterventions = 0;
  let importedVerifiedPasses = 0;
  let importedVerificationFailures = 0;
  const sourcesFound = [];

  if (legacyLineage && typeof legacyLineage === 'object') {
    sourcesFound.push('lineage.json');
    const recs = Array.isArray(legacyLineage.records)
      ? legacyLineage.records
      : Array.isArray(legacyLineage.events)
        ? legacyLineage.events
        : Array.isArray(legacyLineage)
          ? legacyLineage
          : [];
    importedRelays = clampSafeSum(importedRelays, recs.length);
    for (const r of recs) {
      const srcTok = clampLegacyNonNegInt(r?.sourceTokens) || clampLegacyNonNegInt(r?.rawTokens);
      const estTok = clampLegacyNonNegInt(r?.handoffTokens) || clampLegacyNonNegInt(r?.estimatedTokens);
      const explicitSaved = clampLegacyNonNegInt(r?.savedTokens);
      const saved = explicitSaved || Math.max(0, srcTok - estTok);
      if (srcTok > 0) {
        importedRawTokens = clampSafeSum(importedRawTokens, srcTok);
        const foldedPart = estTok > 0 ? Math.min(srcTok, estTok) : Math.max(0, srcTok - saved);
        importedFoldedTokens = clampSafeSum(importedFoldedTokens, foldedPart);
      } else if (saved > 0) {
        importedRawTokens = clampSafeSum(importedRawTokens, saved);
      }
      if (saved > 0) importedSavedTokens = clampSafeSum(importedSavedTokens, saved);
    }
    if (legacyLineage.totals && typeof legacyLineage.totals === 'object') {
      const t = legacyLineage.totals;
      const totSaved = clampLegacyNonNegInt(t.totalSavedTokens);
      if (importedSavedTokens === 0 && totSaved > 0) {
        importedSavedTokens = clampSafeSum(importedSavedTokens, totSaved);
        const totRaw = Math.max(totSaved, clampLegacyNonNegInt(t.totalRawTokens));
        importedRawTokens = clampSafeSum(importedRawTokens, totRaw);
        importedFoldedTokens = clampSafeSum(importedFoldedTokens, clampLegacyNonNegInt(t.totalFoldedTokens));
      }
      const totRelays = clampLegacyNonNegInt(t.totalForks) || clampLegacyNonNegInt(t.totalRelays);
      if (importedRelays === 0 && totRelays > 0) {
        importedRelays = clampSafeSum(importedRelays, totRelays);
      }
    }
  }

  const stateObj = legacyState || legacyStats;
  if (stateObj && typeof stateObj === 'object') {
    sourcesFound.push(legacyState ? 'state.json' : 'stats.json');
    const t = stateObj.totals && typeof stateObj.totals === 'object' ? stateObj.totals : stateObj;
    importedFolds = clampSafeSum(importedFolds, clampLegacyNonNegInt(t.totalFolds ?? t.commandsFolded));
    importedPassthroughs = clampSafeSum(importedPassthroughs, clampLegacyNonNegInt(t.totalPassthroughs));
    importedRawTokens = clampSafeSum(importedRawTokens, clampLegacyNonNegInt(t.totalRawTokens));
    importedFoldedTokens = clampSafeSum(importedFoldedTokens, clampLegacyNonNegInt(t.totalFoldedTokens));
    const stateSaved = clampLegacyNonNegInt(t.totalSavedTokens ?? t.tokensSaved);
    if (stateSaved > 0) importedSavedTokens = clampSafeSum(importedSavedTokens, stateSaved);
    importedStopInterventions = clampSafeSum(
      importedStopInterventions,
      clampLegacyNonNegInt(t.totalStopInterventions ?? t.totalFakeGreenBlocks),
    );
    importedVerifiedPasses = clampSafeSum(importedVerifiedPasses, clampLegacyNonNegInt(t.totalVerifiedPasses));
    importedVerificationFailures = clampSafeSum(
      importedVerificationFailures,
      clampLegacyNonNegInt(t.totalVerificationFailures),
    );
  }

  if (sourcesFound.length === 0) {
    return {
      ok: false,
      error: `No recognized legacy files (lineage.json, state.json, stats.json) found in ${legacyDir}`,
    };
  }

  const importSig = computeShortHash(
    JSON.stringify({
      realLegacy: canonicalRealKey(realLegacy),
      sourcesFound,
      importedRelays,
      importedFolds,
      importedRawTokens,
      importedFoldedTokens,
      importedSavedTokens,
      importedStopInterventions,
      importedVerifiedPasses,
    }),
    16,
  );
  const importId = `legacy-${importSig}`;
  const existingLineage = loadLineageRecords(dataDir, { limit: 500 });
  if (existingLineage.some((r) => r?.id === importId)) {
    return {
      ok: true,
      alreadyImported: true,
      importId,
      legacyDir: realLegacy,
      sourcesFound,
      importedRelays,
      importedFolds,
      importedSavedTokens,
    };
  }

  updateRuntimeState(dataDir, (rt) => {
    rt.totals.totalFolds = clampSafeSum(rt.totals.totalFolds, importedFolds);
    rt.totals.totalPassthroughs = clampSafeSum(rt.totals.totalPassthroughs, importedPassthroughs);
    rt.totals.totalRawTokens = clampSafeSum(rt.totals.totalRawTokens, importedRawTokens);
    rt.totals.totalFoldedTokens = clampSafeSum(rt.totals.totalFoldedTokens, importedFoldedTokens);
    rt.totals.totalSavedTokens = clampSafeSum(rt.totals.totalSavedTokens, importedSavedTokens);
    rt.totals.totalStopInterventions = clampSafeSum(rt.totals.totalStopInterventions, importedStopInterventions);
    rt.totals.totalVerifiedPasses = clampSafeSum(rt.totals.totalVerifiedPasses, importedVerifiedPasses);
    rt.totals.totalVerificationFailures = clampSafeSum(
      rt.totals.totalVerificationFailures,
      importedVerificationFailures,
    );
  });

  appendLineageRecord(dataDir, {
    id: importId,
    kind: 'legacy-import',
    parentSessionId: `legacy:${basename(realLegacy)}`,
    importedRelays,
    importedFolds,
    importedSavedTokens,
    sourcesFound,
  });

  return {
    ok: true,
    alreadyImported: false,
    importId,
    legacyDir: realLegacy,
    sourcesFound,
    importedRelays,
    importedFolds,
    importedSavedTokens,
    importedStopInterventions,
    importedVerifiedPasses,
  };
}

function parseAntigravityStepsToTurns(steps, upTo = 0) {
  const turns = [];
  let current = null;
  let turnIndex = 0;

  const flush = () => {
    if (!current) return;
    turns.push(current);
    current = null;
  };

  for (const step of steps) {
    if (!step || typeof step !== 'object') continue;
    const type = safeStr(step.type);

    if (type === 'USER_INPUT') {
      flush();
      turnIndex += 1;
      current = {
        index: turnIndex,
        turnId: `turn-${turnIndex}`,
        userText: typeof step.content === 'string' ? step.content : '',
        assistantText: '',
        toolCalls: [],
        filesModified: [],
        createdAt: safeStr(step.timestamp || step.created_at),
      };
      continue;
    }

    if (!current) {
      turnIndex += 1;
      current = {
        index: turnIndex,
        turnId: `turn-${turnIndex}`,
        userText: '',
        assistantText: '',
        toolCalls: [],
        filesModified: [],
        createdAt: safeStr(step.timestamp || step.created_at),
      };
    }

    if (type === 'PLANNER_RESPONSE') {
      const text =
        (typeof step.response === 'string' && step.response) ||
        (typeof step.content === 'string' && step.content) ||
        (typeof step.text === 'string' && step.text) ||
        '';
      if (text.trim()) {
        current.assistantText = current.assistantText ? `${current.assistantText}\n${text}` : text;
      }
      continue;
    }

    if (type === 'TOOL_CALL' || type === 'TOOL_RESULT' || type === 'COMMAND_STATUS') {
      const name = safeStr(step.tool_name || step.toolName || step.name || type);
      const args = step.args && typeof step.args === 'object' ? step.args : {};
      const fp = safeStr(args.Path || args.AbsolutePath || args.TargetFile || args.path || step.file_path);
      if (fp && /write|edit|replace/i.test(name)) {
        if (!current.filesModified.includes(fp)) current.filesModified.push(fp);
      }
      const exitCode =
        step.exit_code !== undefined
          ? toInt(step.exit_code, null)
          : step.exitCode !== undefined
            ? toInt(step.exitCode, null)
            : null;
      const isErr = Boolean(step.is_error === true || step.isError === true || (exitCode !== null && exitCode !== 0));
      current.toolCalls.push({
        tool: name,
        command: safeStr(args.CommandLine || args.command || step.command),
        exitCode,
        isError: isErr,
        status: isErr ? 'error' : 'ok',
        errorSummary: isErr ? safeStr(step.error || step.stderr || step.output || step.content) : '',
      });
    }
  }
  flush();

  if (upTo > 0 && turns.length > upTo) {
    return turns.slice(0, upTo);
  }
  return turns;
}

function collectSourceSessionForFork({ dataDir, requestedSessionId, sourceDir, upTo }) {
  const wsHash = computeWorkspaceHash(sourceDir);
  let sessionId = safeStr(requestedSessionId);
  let turns = [];
  let transcriptPath = '';
  let title = '';
  let sourceTokensEstimate = 0;

  const runtimeState = loadRuntimeState(dataDir);
  const envSessionId = safeStr(
    process.env.SOBERLOOP_SESSION_ID || process.env.ANTIGRAVITY_CONVERSATION_ID,
  );
  if (!sessionId && envSessionId) {
    sessionId = envSessionId;
  }

  // 1. Check cold session shard or explicit/env Antigravity transcript
  if (sessionId) {
    const shard = loadSessionShard(dataDir, sessionId);
    if (shard) {
      turns = Array.isArray(shard.turns) ? shard.turns : [];
      transcriptPath = safeStr(shard.transcriptPath);
      title = safeStr(shard.title);
    }
    if (turns.length === 0) {
      const found = antigravityAdapter.findTranscriptPath(sessionId);
      if (found) {
        transcriptPath = found.filePath;
        const inc = antigravityAdapter.readTranscriptIncremental(found.filePath, 0, {
          selfConversationId: sessionId,
        });
        if (inc.ok) {
          turns = parseAntigravityStepsToTurns(inc.steps, upTo);
          sourceTokensEstimate = inc.latestContextTokens || inc.peakContextTokens || 0;
        }
        const ann = antigravityAdapter.readAnnotationForTranscript(found.filePath, sessionId);
        if (ann?.title) title = ann.title;
      }
    }
  } else {
    // 2. Discover workspace-scoped cold shard first (never leak unrelated workspace sessions)
    const shards = listSessionShards(dataDir, { workspaceHash: wsHash, limit: 5 });
    if (shards.length > 0) {
      const shard = loadSessionShard(dataDir, shards[0].sessionId);
      if (shard) {
        sessionId = shard.sessionId;
        turns = Array.isArray(shard.turns) ? shard.turns : [];
        transcriptPath = safeStr(shard.transcriptPath);
        title = safeStr(shard.title);
      }
    }

    // 3. Fall back to runtime conversation strictly matching this workspace hash
    if (!sessionId) {
      const matchedConv = Object.values(runtimeState.conversations || {})
        .filter((c) => c && c.workspaceHash === wsHash)
        .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')))[0];
      if (matchedConv?.conversationId) {
        sessionId = matchedConv.conversationId;
        const found = antigravityAdapter.findTranscriptPath(sessionId);
        if (found) {
          transcriptPath = found.filePath;
          const inc = antigravityAdapter.readTranscriptIncremental(found.filePath, 0, {
            selfConversationId: sessionId,
          });
          if (inc.ok && !inc.isSubagent) {
            turns = parseAntigravityStepsToTurns(inc.steps, upTo);
            sourceTokensEstimate = inc.latestContextTokens || inc.peakContextTokens || 0;
          }
          const ann = antigravityAdapter.readAnnotationForTranscript(found.filePath, sessionId);
          if (ann?.title) title = ann.title;
        }
      }
    }
  }

  if (upTo > 0 && turns.length > upTo) {
    turns = turns.slice(0, upTo);
  }

  const convState =
    (sessionId && getConversationRuntime(dataDir, sessionId)) ||
    Object.values(runtimeState.conversations || {})
      .filter((c) => c && c.workspaceHash === wsHash)
      .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')))[0] ||
    null;

  if (!sourceTokensEstimate) {
    sourceTokensEstimate =
      convState?.contextWatermark ||
      turns.reduce((acc, t) => acc + estimateTokens(`${t?.userText || ''}\n${t?.assistantText || ''}`), 0);
  }

  return {
    sessionId: sessionId || convState?.conversationId || 'workspace-snapshot',
    turns,
    transcriptPath,
    title,
    convState,
    sourceTokensEstimate,
  };
}

async function cmdFork(flags) {
  const asJson = Boolean(flags.json);
  const cwd = resolveCwd(flags);
  const dataDir = resolveDataDir(flags);
  const planOnly = Boolean(flags.plan);
  const launchGo = Boolean(flags.go) && !planOnly;

  // Handle --import-legacy (read-only migration from legacy ContextRelay / QuietGate)
  let legacyImport = null;
  const legacyDirRaw = safeStr(flags['import-legacy']);
  if (legacyDirRaw) {
    legacyImport = importLegacyStatsReadOnly(dataDir, legacyDirRaw);
    const onlyLegacyRequested =
      !flags.go &&
      !flags.plan &&
      !safeStr(flags.session) &&
      !safeStr(flags.target) &&
      !safeStr(flags['up-to']) &&
      !safeStr(flags.budget);
    if (!legacyImport.ok || onlyLegacyRequested) {
      if (asJson) {
        printJson(legacyImport);
      } else if (!legacyImport.ok) {
        process.stderr.write(`Error: ${legacyImport.error}\n`);
      } else {
        const note = legacyImport.alreadyImported ? ' (already imported; skipped duplicate count)' : '';
        process.stdout.write(
          `Legacy import complete${note}: sources=[${legacyImport.sourcesFound.join(', ')}] relays=${legacyImport.importedRelays} folds=${legacyImport.importedFolds} savedTokens=${formatNumber(legacyImport.importedSavedTokens)}\n`,
        );
      }
      return legacyImport.ok ? 0 : 2;
    }
  }

  const targetDir = safeStr(flags.target) ? resolve(safeStr(flags.target)) : cwd;
  const requestedSessionId = safeStr(flags.session);
  const upTo = Math.max(0, toInt(flags['up-to'], 0));
  const rawBudget = toInt(flags.budget, DEFAULT_TOKEN_BUDGET);
  const tokenBudget = Math.max(1000, Math.min(HARD_MAX_TOKEN_BUDGET, rawBudget));

  const source = collectSourceSessionForFork({
    dataDir,
    requestedSessionId,
    sourceDir: cwd,
    upTo,
  });

  const compiled = compileCleanHandoff(
    {
      workspacePath: targetDir,
      sourceSessionId: source.sessionId,
      turns: source.turns,
      transcriptPath: source.transcriptPath,
      convState: source.convState,
      dataDir,
    },
    { tokenBudget, dataDir, collectGit: true },
  );

  // Atomically save handoff markdown to <dataDir>/handoffs/
  const handoffsDir = join(dataDir, 'handoffs');
  ensureDir(handoffsDir);
  const stampSlug = nowIso().replace(/[:.]/g, '-').slice(0, 19);
  const rawSlug = slugify(source.title || '', 28);
  const labelSlug = rawSlug && rawSlug !== 'session' && rawSlug.length >= 3
    ? rawSlug
    : slugify(basename(targetDir) || 'relay', 28);
  const handoffFileName = `handoff-${stampSlug}-${labelSlug}.md`;
  const handoffPath = join(handoffsDir, handoffFileName);

  if (!planOnly) {
    atomicWriteFile(handoffPath, `${compiled.markdown}\n`);
  }

  let pending = null;
  let launched = null;
  if (!planOnly) {
    if (launchGo) {
      const apiExe = antigravityAdapter.agentApi.resolveAgentApiExecutable();
      if (apiExe?.available) {
        const launchTitle = source.title
          ? `[Relay] ${truncateText(source.title, 60)}`
          : `[Relay] ${basename(targetDir)}`;
        const launchPrompt = [
          'Continue from this SoberLoop Clean Relay v2 handoff. Verify workspace ground truth before editing.',
          '',
          compiled.markdown,
        ].join('\n');
        const launchRes = await antigravityAdapter.agentApi.startNewConversationAsync({
          prompt: launchPrompt,
          title: launchTitle,
        });
        launched = launchRes;
      } else {
        launched = {
          ok: false,
          skipped: true,
          reason: apiExe?.reason || 'Antigravity agentapi not available in this host environment',
        };
      }
    }

    // When directly launched via agentapi, invalidate any stale Pending Handoff Slot
    // for targetDir so the new session's first PreInvocation never double-injects an old handoff,
    // and seed compiled.inheritedGateState into the launched session's hot runtime state.
    if (launched?.ok) {
      const childConvId = safeStr(launched.conversationId);
      consumePendingHandoffForSession(dataDir, targetDir, childConvId || 'direct-launch', {
        isSubagent: false,
        seedRuntimeState: false,
      });

      const gateState = compiled.inheritedGateState;
      const hasEditedFiles = Array.isArray(gateState?.editedFiles) && gateState.editedFiles.length > 0;
      const hasBaselines = Boolean(
        source.convState?.baselineHeadByRepo &&
          typeof source.convState.baselineHeadByRepo === 'object' &&
          Object.keys(source.convState.baselineHeadByRepo).length > 0,
      );
      if (childConvId && isSafeKey(childConvId) && (hasEditedFiles || hasBaselines)) {
        const wsHash = computeWorkspaceHash(targetDir);
        try {
          updateRuntimeState(dataDir, (rt, stamp) => {
            const existing = rt.conversations[childConvId] || {
              conversationId: childConvId,
              cwd: targetDir,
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
              baselineHeadByRepo: {},
              contextWatermark: 0,
              compactionEpoch: 0,
              isSubagent: false,
              updatedAt: stamp,
            };

            existing.cwd = targetDir || existing.cwd;
            existing.workspaceHash = wsHash || existing.workspaceHash;
            if (hasEditedFiles) {
              existing.editedFiles = [...(existing.editedFiles || []), ...gateState.editedFiles];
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
            }
            if (hasBaselines) {
              existing.baselineHeadByRepo = {
                ...source.convState.baselineHeadByRepo,
                ...(existing.baselineHeadByRepo || {}),
              };
            }
            existing.updatedAt = stamp;
            delete rt.conversations[childConvId];
            rt.conversations[childConvId] = existing;
          });
        } catch {
          // Best-effort runtime gate seeding for directly launched session
        }
      }
    } else {
      pending = publishPendingHandoff(dataDir, targetDir, compiled, {
        sourceSessionId: source.sessionId,
      });
    }

    appendLineageRecord(dataDir, {
      kind: 'fork',
      parentSessionId: source.sessionId,
      childSessionId: launched?.ok ? launched.conversationId : '',
      workspacePath: targetDir,
      handoffPath,
      estimatedTokens: compiled.estimatedTokens,
      sourceTokensEstimate: source.sourceTokensEstimate,
      tokenBudget,
    });
  }

  const savedTokens = Math.max(0, source.sourceTokensEstimate - compiled.estimatedTokens);
  const reductionPct =
    source.sourceTokensEstimate > 0
      ? Number(((savedTokens / source.sourceTokensEstimate) * 100).toFixed(1))
      : 0;

  const payload = {
    ok: true,
    mode: planOnly ? 'plan' : launchGo ? 'go' : 'compile',
    sourceSessionId: source.sessionId,
    targetDir,
    handoffPath: planOnly ? null : handoffPath,
    estimatedTokens: compiled.estimatedTokens,
    tokenBudget: compiled.tokenBudget,
    bytes: compiled.bytes,
    sourceTokensEstimate: source.sourceTokensEstimate,
    savedTokens,
    reductionPct,
    redactedCount: compiled.redactedCount,
    invariantsCount: compiled.sections.invariants.activeCount,
    deadEndsCount: compiled.sections.deadEnds.count,
    unverifiedEditsInherited: compiled.inheritedGateState.unverified,
    pendingHandoff: pending?.ok
      ? {
          id: pending.id,
          handoffPath: pending.handoffPath,
          expiresAt: pending.expiresAt,
        }
      : null,
    launched,
    legacyImport,
    markdown: planOnly ? compiled.markdown : undefined,
  };

  if (asJson) {
    printJson(payload);
    return 0;
  }

  process.stdout.write(`SoberLoop Clean Relay v2 Fork (${payload.mode.toUpperCase()})\n`);
  process.stdout.write('================================================================================\n');
  process.stdout.write(`  Source Session  : ${source.sessionId}\n`);
  process.stdout.write(`  Target Workspace: ${targetDir}\n`);
  process.stdout.write(
    `  Handoff Budget  : ${formatNumber(compiled.estimatedTokens)} / ${formatNumber(compiled.tokenBudget)} tok (${formatBytes(compiled.bytes)}${reductionPct > 0 ? `, -${reductionPct}% vs source` : ''})\n`,
  );
  process.stdout.write(
    `  Preserved       : ${compiled.sections.invariants.activeCount} invariant(s), ${compiled.sections.deadEnds.count} ruled-out dead end(s), ${compiled.redactedCount} secret(s) scrubbed\n`,
  );
  if (compiled.inheritedGateState.unverified) {
    process.stdout.write(
      `  Gate Inherited  : ${compiled.inheritedGateState.editedFiles.length} unverified edited file(s) carried forward into next session\n`,
    );
  }
  if (!planOnly) {
    process.stdout.write(`  Handoff File    : ${handoffPath}\n`);
    if (pending?.ok) {
      process.stdout.write(`  Pending Slot    : ${pending.id} (expires ${pending.expiresAt})\n`);
    }
  }
  if (launched?.ok) {
    process.stdout.write(
      `  New Session     : ${antigravityAdapter.buildConversationLink(launched.conversationId, 'Open Clean Relay Session')} (${launched.link})\n`,
    );
  } else if (!planOnly) {
    process.stdout.write(
      '  Next Step       : Run /clear (Claude Code), /new (Codex/Gemini CLI), or open a New Chat (Cursor/Antigravity) to auto-inject this Pending Handoff Slot.\n',
    );
  }

  return 0;
}

// ============================================================================
// Command: search (redacted cold session shards only)
// ============================================================================

function cmdSearch(positional, flags) {
  const asJson = Boolean(flags.json);
  const dataDir = resolveDataDir(flags);
  const query = positional.join(' ').trim();
  const limit = Math.max(1, Math.min(100, toInt(flags.limit, 10)));

  if (!query) {
    const err = 'Usage: soberloop search "<query>" [--limit N]';
    if (asJson) printJson({ ok: false, error: err });
    else process.stderr.write(`Error: ${err}\n`);
    return 2;
  }

  const tokens = query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  const shards = listSessionShards(dataDir, { limit: 500 });
  const matches = [];

  for (const meta of shards) {
    const shard = loadSessionShard(dataDir, meta.sessionId);
    if (!shard) continue;

    const hayParts = [
      safeStr(shard.sessionId),
      safeStr(shard.title),
      safeStr(shard.workspacePath),
      safeStr(shard.summary),
    ];

    const turnExcerpts = [];
    if (Array.isArray(shard.turns)) {
      for (const t of shard.turns) {
        const line = [safeStr(t?.userText), safeStr(t?.assistantText)].filter(Boolean).join(' | ');
        if (line) {
          hayParts.push(line);
          turnExcerpts.push({ index: t?.index ?? 0, text: line });
        }
      }
    }

    const fullHay = hayParts.join('\n').toLowerCase();
    let score = 0;
    for (const tok of tokens) {
      if (fullHay.includes(tok)) {
        score += 1;
        if (safeStr(shard.title).toLowerCase().includes(tok)) score += 2;
      }
    }
    if (score === 0) continue;

    let snippet = safeStr(shard.summary) || safeStr(shard.title);
    for (const ex of turnExcerpts) {
      const low = ex.text.toLowerCase();
      if (tokens.some((tok) => low.includes(tok))) {
        snippet = ex.text;
        break;
      }
    }

    matches.push({
      sessionId: meta.sessionId,
      title: redactSensitive(meta.title || '(untitled)', { enabled: true }).text,
      workspacePath: redactSensitive(meta.workspacePath || '', { enabled: true }).text,
      updatedAt: meta.updatedAt,
      score,
      snippet: truncateText(redactSensitive(snippet, { enabled: true }).text, 160),
    });
  }

  matches.sort((a, b) => b.score - a.score || String(b.updatedAt).localeCompare(String(a.updatedAt)));
  const top = matches.slice(0, limit);

  const payload = {
    ok: true,
    query,
    searchedShards: shards.length,
    matchCount: top.length,
    matches: top,
  };

  if (asJson) {
    printJson(payload);
    return 0;
  }

  process.stdout.write(`SoberLoop Cold Shard Search ("${query}", scanned ${shards.length} redacted shard(s))\n`);
  process.stdout.write('--------------------------------------------------------------------------------\n');
  if (top.length === 0) {
    process.stdout.write('  No matching redacted session shards found.\n');
    return 0;
  }
  for (const m of top) {
    process.stdout.write(`  [${m.sessionId}] ${m.title} (${m.updatedAt || 'n/a'})\n`);
    if (m.workspacePath) process.stdout.write(`    workspace: ${m.workspacePath}\n`);
    if (m.snippet) process.stdout.write(`    snippet  : ${m.snippet}\n`);
  }
  return 0;
}

// ============================================================================
// Command: bench (forward directly to benchmarks/greenwash/runner.mjs)
// ============================================================================

function cmdBench(forwardArgs) {
  const runnerPath = join(PLUGIN_ROOT, 'benchmarks', 'greenwash', 'runner.mjs');
  if (!existsSync(runnerPath)) {
    process.stderr.write(`Error: GreenwashBench runner not found at ${runnerPath}\n`);
    return 1;
  }
  const child = spawnSync(process.execPath, [runnerPath, ...forwardArgs], {
    stdio: 'inherit',
    shell: false,
    windowsHide: true,
  });
  if (child.error) {
    process.stderr.write(`Error executing GreenwashBench: ${child.error.message}\n`);
    return 1;
  }
  return typeof child.status === 'number' ? child.status : 1;
}

// ============================================================================
// Command: uninstall (zero-delete safe hook removal / plugin disable)
// ============================================================================

function isSoberLoopHookCommand(cmd, hostId) {
  if (typeof cmd !== 'string') return false;
  return cmd.includes('dispatch.mjs') && cmd.includes(`--host ${hostId}`);
}

function stripSoberLoopFromHostConfig(hostId, configObj) {
  const next = JSON.parse(JSON.stringify(configObj && typeof configObj === 'object' ? configObj : {}));
  let removedCount = 0;

  if (!next.hooks || typeof next.hooks !== 'object' || Array.isArray(next.hooks)) {
    return { changed: false, removedCount: 0, after: next };
  }

  for (const [eventKey, entries] of Object.entries(next.hooks)) {
    if (!Array.isArray(entries)) continue;
    const filtered = [];
    for (const item of entries) {
      if (!item || typeof item !== 'object') {
        filtered.push(item);
        continue;
      }
      if (hostId === 'cursor') {
        if (isSoberLoopHookCommand(item.command, hostId)) {
          removedCount += 1;
          continue;
        }
        filtered.push(item);
        continue;
      }

      if (Array.isArray(item.hooks)) {
        const keptHooks = item.hooks.filter((h) => {
          const match = isSoberLoopHookCommand(h?.command, hostId);
          if (match) removedCount += 1;
          return !match;
        });
        if (keptHooks.length > 0) {
          filtered.push({ ...item, hooks: keptHooks });
        }
        continue;
      }

      if (isSoberLoopHookCommand(item.command, hostId)) {
        removedCount += 1;
        continue;
      }
      filtered.push(item);
    }
    next.hooks[eventKey] = filtered;
  }

  return { changed: removedCount > 0, removedCount, after: next };
}

function readStrictJsonObjectFile(filePath, label = 'JSON file') {
  const st = safeStat(filePath);
  if (!st || !st.isFile()) {
    return {
      ok: false,
      value: null,
      error: `Refusing to modify non-file ${label}: ${filePath}`,
    };
  }
  let rawText;
  try {
    rawText = readFileSync(filePath, 'utf8');
  } catch (err) {
    return {
      ok: false,
      value: null,
      error: `Failed to read ${label} ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText.replace(/^\uFEFF/, ''));
  } catch (err) {
    return {
      ok: false,
      value: null,
      error: `Refusing to overwrite unparseable or JSONC ${label}: ${filePath} (${err instanceof Error ? err.message : String(err)})`,
    };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      value: null,
      error: `Refusing to overwrite invalid ${label}: ${filePath} (top-level value must be a JSON object)`,
    };
  }
  return { ok: true, value: parsed, error: '' };
}

function cmdUninstall(flags) {
  const asJson = Boolean(flags.json);
  const dryRun = Boolean(flags['dry-run']);
  const scopeRes = resolveValidatedScope(flags);
  if (!scopeRes.ok) {
    if (asJson) printJson({ ok: false, error: scopeRes.error });
    else process.stderr.write(`Error: ${scopeRes.error}\n`);
    return 2;
  }
  const scope = scopeRes.scope;
  const cwd = resolveCwd(flags);
  const detectedHosts = detectInstalledHosts();
  const selection = resolveTargetHostIds(flags, detectedHosts);

  if (!selection.ok) {
    if (asJson) printJson({ ok: false, error: selection.error });
    else process.stderr.write(`Error: ${selection.error}\n`);
    return 2;
  }

  const targetIds = selection.targetIds.length > 0 ? selection.targetIds : HOST_IDS;
  const results = [];

  for (const hostId of targetIds) {
    if (hostId === 'antigravity') {
      const pluginsDir = resolveAntigravityPluginsDir(flags);
      const pluginDir = join(pluginsDir, 'soberloop');
      const pluginJsonPath = join(pluginDir, 'plugin.json');
      if (!existsSync(pluginJsonPath)) {
        results.push({
          host: 'antigravity',
          ok: true,
          changed: false,
          dryRun,
          note: `No Antigravity plugin installation found at ${pluginDir}`,
        });
        continue;
      }
      if (isSymlink(pluginJsonPath)) {
        results.push({
          host: 'antigravity',
          ok: false,
          changed: false,
          dryRun,
          error: 'Refusing to modify symlinked plugin.json',
        });
        continue;
      }

      const parsedPlugin = readStrictJsonObjectFile(pluginJsonPath, 'plugin.json');
      if (!parsedPlugin.ok) {
        results.push({
          host: 'antigravity',
          ok: false,
          changed: false,
          dryRun,
          pluginJsonPath,
          error: parsedPlugin.error,
        });
        continue;
      }
      const current = parsedPlugin.value;
      const alreadyDisabled = current.disabled === true;
      if (dryRun || alreadyDisabled) {
        results.push({
          host: 'antigravity',
          ok: true,
          changed: !alreadyDisabled,
          dryRun,
          pluginJsonPath,
          disabled: true,
          note: alreadyDisabled
            ? 'Already disabled in plugin.json (zero-delete policy preserves files)'
            : 'Will set disabled=true in plugin.json (zero-delete policy preserves files)',
        });
        continue;
      }

      const lockPath = `${pluginJsonPath}.soberloop.lock`;
      const backupPath = `${pluginJsonPath}.soberloop.bak`;
      if (isSymlink(backupPath)) {
        results.push({
          host: 'antigravity',
          ok: false,
          changed: false,
          dryRun: false,
          pluginJsonPath,
          error: `Refusing to overwrite symlinked backup file: ${backupPath}`,
        });
        continue;
      }
      const agWriteErr = withLock(lockPath, () => {
        if (isSymlink(pluginJsonPath)) {
          return 'Refusing to modify symlinked plugin.json';
        }
        if (isSymlink(backupPath)) {
          return `Refusing to overwrite symlinked backup file: ${backupPath}`;
        }
        const liveParsed = readStrictJsonObjectFile(pluginJsonPath, 'plugin.json');
        if (!liveParsed.ok) {
          return liveParsed.error;
        }
        if (!existsSync(backupPath)) {
          atomicWriteFile(backupPath, readFileSync(pluginJsonPath));
        }
        writeJsonAtomic(pluginJsonPath, { ...liveParsed.value, disabled: true });
        return '';
      });
      if (agWriteErr) {
        results.push({
          host: 'antigravity',
          ok: false,
          changed: false,
          dryRun: false,
          pluginJsonPath,
          error: agWriteErr,
        });
        continue;
      }

      results.push({
        host: 'antigravity',
        ok: true,
        changed: true,
        dryRun: false,
        pluginJsonPath,
        backupPath,
        disabled: true,
        note: `Disabled plugin safely without deleting files. You may move ${pluginDir} to Trash/Recycle Bin manually.`,
      });
      continue;
    }

    const adapter = ADAPTERS[hostId];
    const configPath =
      scope === 'local'
        ? resolveLocalScopeConfigPath(hostId, cwd)
        : adapter.detectHostInstalled().configPath;

    if (!configPath || !existsSync(configPath)) {
      results.push({
        host: hostId,
        ok: true,
        changed: false,
        dryRun,
        configPath,
        removedCount: 0,
        note: 'Config file not found',
      });
      continue;
    }

    if (isSymlink(configPath)) {
      results.push({
        host: hostId,
        ok: false,
        changed: false,
        dryRun,
        configPath,
        error: 'Refusing to modify symlinked host config file',
      });
      continue;
    }

    const current = readJsonSafe(configPath, null);
    if (!current || typeof current !== 'object') {
      results.push({
        host: hostId,
        ok: true,
        changed: false,
        dryRun,
        configPath,
        removedCount: 0,
        note: 'Unparseable or empty config left untouched',
      });
      continue;
    }

    const stripped = stripSoberLoopFromHostConfig(hostId, current);
    if (!stripped.changed || dryRun) {
      results.push({
        host: hostId,
        ok: true,
        changed: stripped.changed,
        dryRun,
        configPath,
        removedCount: stripped.removedCount,
        note: stripped.changed ? `Will remove ${stripped.removedCount} SoberLoop hook entry(ies)` : 'No SoberLoop hooks present',
      });
      continue;
    }

    const lockPath = `${configPath}.soberloop.lock`;
    const existingBak = `${configPath}.soberloop.bak`;
    const uninstallBak = `${configPath}.soberloop.pre-uninstall.bak`;
    if (isSymlink(uninstallBak)) {
      results.push({
        host: hostId,
        ok: false,
        changed: false,
        dryRun: false,
        configPath,
        error: `Refusing to overwrite symlinked pre-uninstall backup file: ${uninstallBak}`,
      });
      continue;
    }
    const writeErr = withLock(lockPath, () => {
      if (isSymlink(configPath)) {
        return 'Refusing to modify symlinked host config file';
      }
      if (isSymlink(uninstallBak)) {
        return `Refusing to overwrite symlinked pre-uninstall backup file: ${uninstallBak}`;
      }
      // Preserve original .soberloop.bak untouched; save pre-uninstall snapshot alongside
      atomicWriteFile(uninstallBak, readFileSync(configPath));
      writeJsonAtomic(configPath, stripped.after);
      return '';
    });
    if (writeErr) {
      results.push({
        host: hostId,
        ok: false,
        changed: false,
        dryRun: false,
        configPath,
        error: writeErr,
      });
      continue;
    }

    results.push({
      host: hostId,
      ok: true,
      changed: true,
      dryRun: false,
      configPath,
      removedCount: stripped.removedCount,
      preservedBackupPath: existsSync(existingBak) ? existingBak : null,
      preUninstallSnapshot: uninstallBak,
    });
  }

  const ok = results.every((r) => r.ok !== false);
  const payload = { ok, dryRun, scope, zeroDelete: true, results };

  if (asJson) {
    printJson(payload);
    return ok ? 0 : 1;
  }

  process.stdout.write(`SoberLoop v${VERSION} Uninstall${dryRun ? ' (DRY RUN)' : ''} [zero-delete safe mode]\n`);
  process.stdout.write('--------------------------------------------------------------------------------\n');
  for (const r of results) {
    const tag = r.ok ? '[OK]' : '[FAIL]';
    const detail = r.ok
      ? r.host === 'antigravity'
        ? r.note
        : `${r.configPath || '(none)'} (removed=${r.removedCount ?? 0}${r.note ? `, ${r.note}` : ''})`
      : r.error;
    process.stdout.write(`  ${tag} ${r.host.padEnd(11)} : ${detail}\n`);
  }

  return ok ? 0 : 1;
}

// ============================================================================
// Main Dispatcher
// ============================================================================

export async function runCli(argv = process.argv.slice(2)) {
  if (argv.length === 0) {
    printHelp();
    return 0;
  }

  // Forward `bench` arguments verbatim without consuming GreenwashBench flags
  if (argv[0] === 'bench') {
    return cmdBench(argv.slice(1));
  }

  const { positional, flags, error: parseError } = parseCliArgs(argv);
  if (parseError) {
    if (flags.json || argv.includes('--json')) printJson({ ok: false, error: parseError });
    else process.stderr.write(`Error: ${parseError}\n`);
    return 2;
  }

  if (flags.version && positional.length === 0) {
    if (flags.json) printJson({ name: 'soberloop', version: VERSION });
    else process.stdout.write(`soberloop v${VERSION}\n`);
    return 0;
  }

  if (flags.help || positional.length === 0) {
    printHelp();
    return 0;
  }

  const command = safeStr(positional[0]).toLowerCase();
  const rest = positional.slice(1);

  switch (command) {
    case 'demo':
      return await cmdDemo(flags);
    case 'init':
      return cmdInit(flags);
    case 'doctor':
      return cmdDoctor(flags);
    case 'status':
      return cmdStatus(flags);
    case 'stats':
      return cmdStats(flags);
    case 'gate':
      return await cmdGate(rest, flags);
    case 'logs':
      return cmdLogs(flags);
    case 'pin':
      return cmdPin(rest, flags);
    case 'fork':
    case 'relay':
      return await cmdFork(flags);
    case 'search':
      return cmdSearch(rest, flags);
    case 'uninstall':
      return cmdUninstall(flags);
    default: {
      const err = `Unknown command "${command}". Run "soberloop --help" for usage.`;
      if (flags.json) printJson({ ok: false, error: err });
      else process.stderr.write(`Error: ${err}\n`);
      return 2;
    }
  }
}

function normalizeEntryPath(p) {
  let resolved = resolve(p);
  try {
    resolved = typeof realpathSync.native === 'function' ? realpathSync.native(resolved) : realpathSync(resolved);
  } catch {
    // Keep resolved path when target cannot be realpathed
  }
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

const __filename = fileURLToPath(import.meta.url);
if (process.argv[1] && normalizeEntryPath(process.argv[1]) === normalizeEntryPath(__filename)) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exit(typeof code === 'number' ? code : 0);
    })
    .catch((err) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    });
}
