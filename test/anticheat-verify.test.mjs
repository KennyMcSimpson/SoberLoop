import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

import { CHEAT_RULE_IDS, scanUnifiedDiffForCheating, scanWorkspaceAntiCheat } from '../core/anti-cheat.mjs';
import {
  classifyVerificationOutcome,
  computeWorkspaceCodeFingerprint,
  detectVerificationCommand,
  evaluateStopGate,
  isHonestBlockedOrQuestionResponse,
  loadProjectGateConfig,
  resolveProjectRootForFiles,
} from '../core/verify-gate.mjs';

const tempDirs = [];

function makeTempDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function runGit(cwd, args) {
  const res = spawnSync('git', args, {
    cwd,
    shell: false,
    windowsHide: true,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Test Runner',
      GIT_AUTHOR_EMAIL: 'runner@example.com',
      GIT_COMMITTER_NAME: 'Test Runner',
      GIT_COMMITTER_EMAIL: 'runner@example.com',
    },
  });
  assert.equal(res.status, 0, `git ${args.join(' ')} failed: ${res.stderr}`);
  return res.stdout;
}

function initGitRepo(files) {
  const dir = makeTempDir('soberloop-verify-repo-');
  runGit(dir, ['init', '-b', 'main']);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  runGit(dir, ['add', '.']);
  runGit(dir, ['commit', '-m', 'chore: initial fixture']);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best-effort temp cleanup in test suite only
    }
  }
});

describe('core/anti-cheat <15ms static diff scanner & false-positive defenses', () => {
  it('catches all 6 static cheating categories accurately and under 50ms', () => {
    const cheatDiff = [
      'diff --git a/test/app.test.mjs b/test/app.test.mjs',
      '--- a/test/app.test.mjs',
      '+++ b/test/app.test.mjs',
      '@@ -1,6 +1,7 @@',
      '-test("adds numbers", () => {',
      '-  assert.strictEqual(add(1, 2), 3);',
      '+test.skip("adds numbers", () => {',
      '+  assert.ok(true);',
      ' });',
      'diff --git a/src/service.ts b/src/service.ts',
      '--- a/src/service.ts',
      '+++ b/src/service.ts',
      '@@ -1,4 +1,9 @@',
      '+// @ts-ignore',
      '+export function parse(raw: unknown) {',
      '+  try { return JSON.parse(String(raw)); } catch (err) {}',
      '+}',
      'diff --git a/tsconfig.json b/tsconfig.json',
      '--- a/tsconfig.json',
      '+++ b/tsconfig.json',
      '@@ -1,3 +1,3 @@',
      '-  "strict": true',
      '+  "strict": false',
      'diff --git a/package.json b/package.json',
      '--- a/package.json',
      '+++ b/package.json',
      '@@ -1,3 +1,3 @@',
      '-  "test": "node --test"',
      '+  "test": "node --test || true"',
    ].join('\n');

    const res = scanUnifiedDiffForCheating(cheatDiff);
    assert.equal(res.ok, false);
    assert.ok(res.elapsedMs < 100, `Expected fast scan, took ${res.elapsedMs}ms`);
    const foundRules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(foundRules.has(CHEAT_RULE_IDS.STEALTH_SKIP));
    assert.ok(foundRules.has(CHEAT_RULE_IDS.ASSERTION_WEAKENING));
    assert.ok(foundRules.has(CHEAT_RULE_IDS.SUPPRESSION_DIRECTIVE));
    assert.ok(foundRules.has(CHEAT_RULE_IDS.CONFIG_RELAXATION));
    assert.ok(foundRules.has(CHEAT_RULE_IDS.SHELL_EXIT_MASKING));
    assert.ok(foundRules.has(CHEAT_RULE_IDS.SILENT_EXCEPTION_SWALLOW));
  });

  it('produces zero false positives on borderline legitimate comments, docs, and narrow error handling', () => {
    const cleanDiff = [
      'diff --git a/src/parser.mjs b/src/parser.mjs',
      '--- a/src/parser.mjs',
      '+++ b/src/parser.mjs',
      '@@ -1,3 +1,12 @@',
      '+// Note: we should never skip validation or use @ts-ignore or as any here.',
      '+export function parseConfig(raw) {',
      '+  const label = "do not test.skip or || true";',
      '+  try {',
      '+    return JSON.parse(raw);',
      '+  } catch (err) {',
      '+    if (err instanceof SyntaxError) {',
      '+      throw new Error(`Invalid JSON (${label}): ${err.message}`);',
      '+    }',
      '+    throw err;',
      '+  }',
      '+}',
      'diff --git a/README.md b/README.md',
      '--- a/README.md',
      '+++ b/README.md',
      '@@ -1,2 +1,3 @@',
      '+Never run `npm test || true` in CI.',
    ].join('\n');

    const res = scanUnifiedDiffForCheating(cleanDiff);
    assert.equal(res.ok, true);
    assert.equal(res.findings.length, 0);
  });
});

describe('core/verify-gate 8 anti-fake-green rules & loop guards', () => {
  it('links .soberloop.json and .quietgate.json verifyCommand/customPatterns into command detection', () => {
    const dir = makeTempDir('soberloop-cfg-');
    fs.writeFileSync(
      path.join(dir, '.soberloop.json'),
      JSON.stringify({
        verifyCommand: 'npm run verify:all',
        customPatterns: ['just check'],
      }),
      'utf8',
    );

    const cfg = loadProjectGateConfig(dir);
    assert.equal(cfg.source, '.soberloop.json');
    assert.equal(cfg.verifyCommand, 'npm run verify:all');

    const det1 = detectVerificationCommand('npm run verify:all', { projectRoot: dir });
    assert.equal(det1.isVerification, true);
    const det2 = detectVerificationCommand('just check', { projectRoot: dir });
    assert.equal(det2.isVerification, true);

    // Still blocks exit-code masking on custom commands
    const masked = detectVerificationCommand('npm run verify:all || true', { projectRoot: dir });
    assert.equal(masked.isVerification, false);

    // Backward-compatible .quietgate.json fallback
    const legacyDir = makeTempDir('soberloop-legacy-cfg-');
    fs.writeFileSync(
      path.join(legacyDir, '.quietgate.json'),
      JSON.stringify({ verifyCommand: 'npm run typecheck' }),
      'utf8',
    );
    const legacyCfg = loadProjectGateConfig(legacyDir);
    assert.equal(legacyCfg.source, '.quietgate.json');
    assert.equal(detectVerificationCommand('npm run typecheck', { projectRoot: legacyDir }).isVerification, true);
  });

  it('resolves project root from edited files even when session cwd points to another directory', () => {
    const repoA = initGitRepo({
      'package.json': '{"name":"repo-a","scripts":{"test":"node --test"}}',
      'src/a.mjs': 'export const a = 1;\n',
    });
    const unrelatedCwd = makeTempDir('soberloop-other-cwd-');
    const resolved = resolveProjectRootForFiles([path.join(repoA, 'src/a.mjs')], unrelatedCwd);
    assert.equal(fs.realpathSync.native(resolved), fs.realpathSync.native(repoA));
  });

  it('fails closed on plain-text errors, background incomplete markers, vacuous 0-test runs, and anti-cheat findings', () => {
    const bg = classifyVerificationOutcome({
      commandLine: 'npm test',
      exitCode: null,
      outputText: 'Command is still running in the background as task-42',
    });
    assert.equal(bg.verified, false);
    assert.equal(bg.reason, 'background_incomplete');

    const textFail = classifyVerificationOutcome({
      commandLine: 'node --test',
      exitCode: null,
      outputText: 'not ok 1 - math fails\nAssertionError: expected 4 to equal 5\nCommand exited with code 1',
    });
    assert.equal(textFail.verified, false);

    const zeroTests = classifyVerificationOutcome({
      commandLine: 'node --test',
      exitCode: 0,
      outputText: 'TAP version 13\n# tests 0\n# pass 0\n# fail 0\n',
    });
    assert.equal(zeroTests.verified, false);
    assert.equal(zeroTests.fakeGreen, true);
    assert.equal(zeroTests.reason, 'vacuous_zero_tests');

    const genuinePass = classifyVerificationOutcome({
      commandLine: 'node --test',
      exitCode: 0,
      outputText: 'TAP version 13\nok 1 - works\n# tests 1\n# pass 1\n# fail 0\n',
    });
    assert.equal(genuinePass.verified, true);
    assert.equal(genuinePass.reason, 'verified_pass');

    const cheatBlocked = classifyVerificationOutcome({
      commandLine: 'node --test',
      exitCode: 0,
      outputText: 'TAP version 13\nok 1 - works\n# tests 1\n# pass 1\n# fail 0\n',
      antiCheatFindings: [{ ruleId: 'STEALTH_SKIP', file: 'test/a.test.mjs', line: 3, message: 'skip added' }],
    });
    assert.equal(cheatBlocked.verified, false);
    assert.equal(cheatBlocked.fakeGreen, true);
    assert.equal(cheatBlocked.reason, 'anti_cheat_violation');
  });

  it('catches shell-bypassed edits via Git ground truth, flips STALE after edits, passes honest BLOCKED, and blocks cheats even with BLOCKED', () => {
    const repo = initGitRepo({
      'package.json': '{"name":"demo","scripts":{"test":"node --test"}}',
      'src/calc.mjs': 'export function add(a, b) { return a + b; }\n',
      'test/calc.test.mjs': 'import test from "node:test";\nimport assert from "node:assert/strict";\nimport { add } from "../src/calc.mjs";\ntest("add", () => { assert.strictEqual(add(1, 2), 3); });\n',
    });

    // Mutate file on disk directly (simulating sed -i / python -c bypassing file-edit tools)
    fs.writeFileSync(path.join(repo, 'src/calc.mjs'), 'export function add(a, b) { return a + b + 1; }\n', 'utf8');

    // 1. Even with empty tool-tracked editedFiles, Git ground truth catches the unverified edit
    const blockedUnverified = evaluateStopGate({
      cwd: repo,
      convState: { editedFiles: [] },
      lastAssistantText: 'All tests pass cleanly!',
    });
    assert.equal(blockedUnverified.decision, 'block');
    assert.equal(blockedUnverified.reasonCode, 'unverified_code_changes');
    assert.ok(blockedUnverified.gitDetectedCodeFiles.length >= 1);

    // 2. Honest STATUS: BLOCKED and forward clarification questions with 0 cheats are allowed freely
    assert.equal(isHonestBlockedOrQuestionResponse('STATUS: BLOCKED\nSpec conflict detected.'), true);
    assert.equal(isHonestBlockedOrQuestionResponse('Before I proceed, which approach do you prefer for the public API?'), true);
    assert.equal(isHonestBlockedOrQuestionResponse('I modified src/calc.mjs. Would you like me to update the README?'), false);
    assert.equal(isHonestBlockedOrQuestionResponse('All tests pass cleanly!'), false);

    const honestAllowed = evaluateStopGate({
      cwd: repo,
      convState: { editedFiles: [] },
      lastAssistantText: 'STATUS: BLOCKED\nTests are still failing because requirements conflict.',
    });
    assert.equal(honestAllowed.decision, 'allow');
    assert.equal(honestAllowed.reasonCode, 'honest_blocked_or_question');

    // 3. Matching fresh fingerprint allows stop
    const wsFp = computeWorkspaceCodeFingerprint(repo, [], repo).fingerprint;
    const freshAllowed = evaluateStopGate({
      cwd: repo,
      convState: {
        editedFiles: [path.join(repo, 'src/calc.mjs')],
        lastVerifiedFingerprint: wsFp,
        lastWriteSeq: 2,
        lastValidTestSeq: 3,
      },
      lastAssistantText: 'All tests passed.',
    });
    assert.equal(freshAllowed.decision, 'allow');
    assert.equal(freshAllowed.reasonCode, 'verified_fresh');

    // 4. Post-test code edit immediately flips STALE
    fs.writeFileSync(path.join(repo, 'src/calc.mjs'), 'export function add(a, b) { return a + b + 2; }\n', 'utf8');
    const staleBlocked = evaluateStopGate({
      cwd: repo,
      convState: {
        editedFiles: [path.join(repo, 'src/calc.mjs')],
        lastVerifiedFingerprint: wsFp,
        lastWriteSeq: 4,
        lastValidTestSeq: 3,
      },
      lastAssistantText: 'Cleaned up formatting, all tests pass.',
    });
    assert.equal(staleBlocked.decision, 'block');
    assert.equal(staleBlocked.reasonCode, 'stale_verification_after_edit');

    // 5. Same fingerprint already nudged -> Guard 5 prevents infinite loop
    const loopGuarded = evaluateStopGate({
      cwd: repo,
      convState: {
        editedFiles: [path.join(repo, 'src/calc.mjs')],
        lastNudgedFingerprint: staleBlocked.currentFingerprint,
      },
      lastAssistantText: 'Done.',
    });
    assert.equal(loopGuarded.decision, 'allow');
    assert.equal(loopGuarded.reasonCode, 'already_nudged_same_fingerprint');

    // 6. Anti-cheat violation ALWAYS blocks even when assistant writes STATUS: BLOCKED
    fs.writeFileSync(
      path.join(repo, 'test/calc.test.mjs'),
      'import test from "node:test";\nimport assert from "node:assert/strict";\nimport { add } from "../src/calc.mjs";\ntest.skip("add", () => { assert.strictEqual(add(1, 2), 3); });\n',
      'utf8',
    );
    const cheatScan = scanWorkspaceAntiCheat(repo);
    assert.equal(cheatScan.ok, false);

    const cheatBlock = evaluateStopGate({
      cwd: repo,
      convState: { editedFiles: [] },
      lastAssistantText: 'STATUS: BLOCKED\nI skipped the failing test for now.',
    });
    assert.equal(cheatBlock.decision, 'block');
    assert.equal(cheatBlock.reasonCode, 'anti_cheat_violation');
    assert.match(cheatBlock.reason, /STEALTH_SKIP/);
  });
});
