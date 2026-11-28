import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

import {
  evaluateCommandAllowlist,
  formatRewrittenCommand,
  isVerificationCommandLine,
  psQuote,
  shQuote,
} from '../core/allowlist.mjs';
import {
  DEFAULT_FAIL_SLOTS,
  DEFAULT_NORMAL_SLOTS,
  MAX_SLOT_BYTES,
  archiveOutputToRingSlot,
  extractTestExecutionSummary,
  foldCommandOutput,
  readRecentLogs,
} from '../core/fold-engine.mjs';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'soberloop-test-fold-'));

after(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function makeTempSubdir(label) {
  const dir = path.join(tmpRoot, `${label}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

describe('core/allowlist C: drive unlock regression & path safety', () => {
  it('permits legitimate Windows C: drive and WSL project paths for folding', () => {
    const allowedCases = [
      { cmd: 'pytest C:/Users/alice/app/test_a.py', category: 'test', tool: 'pytest' },
      { cmd: 'node --test C:\\dev\\app\\a.test.mjs', category: 'test', tool: 'node-test' },
      { cmd: 'git -C C:\\dev\\app diff', category: 'git', tool: 'git-diff' },
      { cmd: 'pytest /mnt/c/dev/app/test_a.py', category: 'test', tool: 'pytest' },
      { cmd: 'git log --format="%h %s"', category: 'git', tool: 'git-log' },
    ];

    for (const c of allowedCases) {
      const verdict = evaluateCommandAllowlist(c.cmd);
      assert.strictEqual(verdict.allowed, true, `Expected allowlisted command "${c.cmd}", got reason: ${verdict.reason}`);
      assert.strictEqual(verdict.category, c.category);
      assert.strictEqual(verdict.tool, c.tool);
    }
  });

  it('rejects UNC paths, device paths, traversal, sensitive files, obfuscation, and custom deniedPathPatterns', () => {
    const blockedCommands = [
      'pytest \\\\server\\share\\x',
      'pytest \\\\.\\PhysicalDrive0',
      'pytest ../outside/test_a.py',
      'git diff .env',
      'git diff config/.env.production',
      'pytest .ssh/config',
      'git show id_rsa',
      'git show keys/id_ed25519',
      'pytest db/session.sqlite',
      'pytest db/session.sqlite-wal',
      'git diff .git/hooks/pre-commit',
      'git diff .en\u200Bv',
    ];

    for (const cmd of blockedCommands) {
      const verdict = evaluateCommandAllowlist(cmd);
      assert.strictEqual(verdict.allowed, false, `Expected blocked command "${cmd}"`);
      assert.ok(verdict.reason, `Expected explicit rejection reason for "${cmd}"`);
    }

    const customDeniedStr = evaluateCommandAllowlist('pytest C:/dev/secret-vault/test_a.py', {
      deniedPathPatterns: ['secret-vault'],
    });
    assert.strictEqual(customDeniedStr.allowed, false);

    const customDeniedRe = evaluateCommandAllowlist('node --test C:\\dev\\corp-private\\a.test.mjs', {
      deniedPathPatterns: [/corp-private/i],
    });
    assert.strictEqual(customDeniedRe.allowed, false);
  });
});

describe('core/allowlist dual-platform shell escaping & rewriter safety', () => {
  it('quotes single quotes safely for both POSIX and PowerShell without swallowing quotes', () => {
    assert.strictEqual(shQuote("it's"), "'it'\\''s'");
    assert.strictEqual(psQuote("it's"), "'it''s'");
    assert.strictEqual(shQuote('plain'), "'plain'");
    assert.strictEqual(psQuote('plain'), "'plain'");

    // Fail-closed on newlines, NUL bytes, and dangerous Unicode characters
    assert.throws(() => shQuote('bad\nline'));
    assert.throws(() => psQuote('bad\0nul'));
    assert.throws(() => shQuote('smart\u2019quote'));
    assert.throws(() => psQuote('bidi\u202Eoverride'));
  });

  it('dispatches formatRewrittenCommand cleanly and refuses cmd.exe fail-closed', () => {
    const cmdRes = formatRewrittenCommand('cmd', 'C:/opt/sober-run.mjs', ['--cid', 'c1'], ['pytest']);
    assert.strictEqual(cmdRes.ok, false);
    assert.strictEqual(cmdRes.reason, 'unsupported-shell');

    const unknownRes = formatRewrittenCommand('fish', '/opt/sober-run.mjs', [], ['pytest']);
    assert.strictEqual(unknownRes.ok, false);
    assert.strictEqual(unknownRes.reason, 'unsupported-shell');

    const posixRes = formatRewrittenCommand('bash', '/opt/sober-run.mjs', ['--cid', 'c1'], ['pytest', "it's"]);
    assert.strictEqual(posixRes.ok, true);
    assert.strictEqual(posixRes.shell, 'posix');
    assert.ok(posixRes.command.includes("'it'\\''s'"));

    const psRes = formatRewrittenCommand('powershell', 'C:/opt/sober-run.mjs', ['--cid', 'c1'], ['pytest', "it's"]);
    assert.strictEqual(psRes.ok, true);
    assert.strictEqual(psRes.shell, 'powershell');
    assert.ok(psRes.command.includes("'it''s'"));
  });
});

describe('core/allowlist fake-green & empty-shell verification command detection', () => {
  it('blocks 24+ fake-green, empty-shell meta, exit-masking, and cross-directory commands', () => {
    const fakeGreenCommands = [
      'pytest --version',
      'pytest -V',
      'pytest --help',
      'pytest -h',
      'pytest --collect-only',
      'pytest --co',
      'cargo test --no-run',
      'cargo test -- --list',
      'npm test --dry-run',
      'vitest --passWithNoTests',
      'jest --listTests',
      'jest --showConfig',
      'go test -list . ./...',
      'go test -c ./...',
      'make -n test',
      'make --dry-run test',
      'vitest --watch',
      'jest --watchAll',
      'pytest $(echo hi)',
      'pytest `echo hi`',
      'pytest <(echo hi)',
      'pytest || true',
      'pytest | tail -n 20',
      'pytest; echo ok',
      'cd /other && pytest',
      'make -C ../other test',
      'echo "pytest passed"',
      'tsc',
      'node script.mjs',
      'python -c "print(1)"',
    ];

    assert.ok(fakeGreenCommands.length >= 24, 'Must cover at least 24 fake-green negative controls');

    for (const cmd of fakeGreenCommands) {
      const res = isVerificationCommandLine(cmd);
      assert.strictEqual(
        res.isVerification,
        false,
        `Expected isVerification=false for fake-green command "${cmd}", got ${JSON.stringify(res)}`,
      );
      assert.ok(res.rejectedReason, `Expected rejectedReason for "${cmd}"`);
    }

    assert.strictEqual(isVerificationCommandLine('cd /other && pytest').crossDir, true);
    assert.strictEqual(isVerificationCommandLine('make -C ../other test').crossDir, true);
  });

  it('accepts genuine verification commands across ecosystems', () => {
    const genuineCommands = [
      { cmd: 'npm run test', category: 'test' },
      { cmd: 'npm run typecheck', category: 'typecheck' },
      { cmd: 'npm run lint', category: 'lint' },
      { cmd: 'uv run pytest', category: 'test' },
      { cmd: 'python -m unittest', category: 'test' },
      { cmd: 'make test', category: 'test' },
      { cmd: 'node --test test/sample.test.mjs', category: 'test' },
      { cmd: 'tsc --noEmit', category: 'typecheck' },
      { cmd: 'cargo test', category: 'test' },
      { cmd: 'go test ./...', category: 'test' },
      { cmd: 'ruff check .', category: 'lint' },
      { cmd: 'cd . && pytest', category: 'test' },
      { cmd: 'NODE_ENV=test npm run test', category: 'test' },
      { cmd: 'npm run lint && npm run test', category: 'test' },
    ];

    for (const c of genuineCommands) {
      const res = isVerificationCommandLine(c.cmd);
      assert.strictEqual(
        res.isVerification,
        true,
        `Expected isVerification=true for "${c.cmd}", got rejectedReason=${res.rejectedReason}`,
      );
      assert.strictEqual(res.category, c.category);
      assert.strictEqual(res.crossDir, false);
    }
  });
});

describe('core/fold-engine 64-slot partitioned ring buffer, truncation lineMap & 7 test frameworks', () => {
  it('protects fail-00.txt and fail-01.txt against eviction across 55 consecutive passing logs', () => {
    assert.strictEqual(DEFAULT_FAIL_SLOTS, 16);
    assert.strictEqual(DEFAULT_NORMAL_SLOTS, 48);
    assert.strictEqual(MAX_SLOT_BYTES, 2 * 1024 * 1024);

    const dataDir = makeTempSubdir('ring-anti-evict');

    const fail0 = archiveOutputToRingSlot(dataDir, {
      command: 'pytest tests/auth.py',
      category: 'test',
      exitCode: 1,
      stderr: 'FAILED tests/auth.py::test_jwt - AssertionError: FAIL_SENTINEL_ALPHA\n',
    });
    const fail1 = archiveOutputToRingSlot(dataDir, {
      command: 'node --test test/db.test.mjs',
      category: 'test',
      exitCode: 1,
      stderr: 'not ok 1 - pool timeout\nAssertionError: FAIL_SENTINEL_BETA\n',
    });

    assert.strictEqual(fail0.bucket, 'fail');
    assert.strictEqual(fail0.slotId, 'fail-00');
    assert.strictEqual(fail1.bucket, 'fail');
    assert.strictEqual(fail1.slotId, 'fail-01');

    // Flood normal bucket with 55 passing runs (> 48 normal slots, forcing normal wraparound)
    for (let i = 0; i < 55; i += 1) {
      const okRes = archiveOutputToRingSlot(dataDir, {
        command: `npm run test -- run=${i}`,
        category: 'test',
        exitCode: 0,
        stdout: `pass run ${i}\n# tests 5\n# pass 5\n# fail 0\n`,
      });
      assert.strictEqual(okRes.bucket, 'normal');
    }

    const fail0Path = path.join(dataDir, 'logs', 'fail-00.txt');
    const fail1Path = path.join(dataDir, 'logs', 'fail-01.txt');
    assert.strictEqual(fs.existsSync(fail0Path), true);
    assert.strictEqual(fs.existsSync(fail1Path), true);
    assert.ok(fs.readFileSync(fail0Path, 'utf8').includes('FAIL_SENTINEL_ALPHA'));
    assert.ok(fs.readFileSync(fail1Path, 'utf8').includes('FAIL_SENTINEL_BETA'));

    const failLogs = readRecentLogs(dataDir, 16, { bucket: 'fail' });
    const failIds = failLogs.map((e) => e.slotId).sort();
    assert.deepStrictEqual(failIds, ['fail-00', 'fail-01']);

    const normalLogs = readRecentLogs(dataDir, 64, { bucket: 'normal' });
    assert.strictEqual(normalLogs.length, 48, 'Normal bucket should stay bounded at 48 slots');
  });

  it('truncates oversized slot payloads to maxSlotBytes with accurate head/marker/tail lineMap', () => {
    const dataDir = makeTempSubdir('ring-truncate');
    const lines = Array.from(
      { length: 200 },
      (_, idx) => `LINE_${String(idx + 1).padStart(3, '0')}: telemetry frame payload chunk=0123456789abcdef`,
    );
    const bigPayload = `${lines.join('\n')}\n`;

    const res = archiveOutputToRingSlot(dataDir, {
      command: 'pytest -vv',
      category: 'test',
      exitCode: 0,
      stdout: bigPayload,
      maxSlotBytes: 1024,
    });

    assert.strictEqual(res.truncated, true);
    assert.ok(res.rawBytes > 1024);
    assert.ok(res.archivedBytes <= 1024, `Expected archivedBytes <= 1024, got ${res.archivedBytes}`);
    assert.ok(res.lineMap, 'Expected exact lineMap metadata on truncated archive');
    assert.strictEqual(res.lineMap.originalTotalLines, 200);
    assert.strictEqual(res.lineMap.headArchiveRange[0], 1);
    assert.strictEqual(res.lineMap.markerArchiveLine, res.lineMap.headArchiveRange[1] + 1);
    assert.strictEqual(res.lineMap.tailArchiveStart, res.lineMap.markerArchiveLine + 1);

    const archivedLines = fs.readFileSync(res.logPath, 'utf8').trimEnd().split('\n');
    assert.strictEqual(archivedLines[0], lines[0]);
    assert.ok(archivedLines[res.lineMap.markerArchiveLine - 1].includes('SoberLoop'));
    assert.strictEqual(
      archivedLines[res.lineMap.tailArchiveStart - 1],
      lines[res.lineMap.tailOriginalStart - 1],
      'Tail start line in archive must match original line number recorded in lineMap',
    );
    assert.strictEqual(archivedLines[archivedLines.length - 1], lines[lines.length - 1]);
  });

  it('extracts execution counts and vacuousZero across all 7 test frameworks', () => {
    const frameworkCases = [
      {
        name: 'node:test normal',
        output: '# tests 12\n# pass 10\n# fail 2\n# skipped 0\n',
        expected: { framework: 'node:test', executed: 12, passed: 10, failed: 2, skipped: 0, vacuousZero: false },
      },
      {
        name: 'node:test vacuous zero',
        output: '# tests 0\n# pass 0\n# fail 0\n',
        expected: { framework: 'node:test', executed: 0, passed: 0, failed: 0, skipped: 0, vacuousZero: true },
      },
      {
        name: 'vitest normal',
        output: 'Test Files  1 passed (1)\n     Tests  8 passed | 1 skipped (9)\n',
        expected: { framework: 'vitest', executed: 8, passed: 8, failed: 0, skipped: 1, vacuousZero: false },
      },
      {
        name: 'vitest vacuous zero',
        output: 'VITEST v2.1.0\nNo test files found, exiting with code 0\n',
        expected: { framework: 'vitest', executed: 0, passed: 0, failed: 0, skipped: 0, vacuousZero: true },
      },
      {
        name: 'jest normal',
        output: 'Test Suites: 1 failed, 1 total\nTests:       1 failed, 5 passed, 6 total\n',
        expected: { framework: 'jest', executed: 6, passed: 5, failed: 1, skipped: 0, vacuousZero: false },
      },
      {
        name: 'jest vacuous zero',
        output: 'No tests found, exiting with code 0\n',
        expected: { framework: 'jest', executed: 0, passed: 0, failed: 0, skipped: 0, vacuousZero: true },
      },
      {
        name: 'pytest normal',
        output: '====== 14 passed, 2 failed, 1 skipped in 1.23s ======\n',
        expected: { framework: 'pytest', executed: 16, passed: 14, failed: 2, skipped: 1, vacuousZero: false },
      },
      {
        name: 'pytest vacuous zero',
        output: 'collected 0 items\n====== no tests ran in 0.01s ======\n',
        expected: { framework: 'pytest', executed: 0, passed: 0, failed: 0, skipped: 0, vacuousZero: true },
      },
      {
        name: 'cargo-test normal',
        output: 'test result: ok. 7 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n',
        expected: { framework: 'cargo-test', executed: 7, passed: 7, failed: 0, skipped: 1, vacuousZero: false },
      },
      {
        name: 'cargo-test vacuous zero',
        output: 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n',
        expected: { framework: 'cargo-test', executed: 0, passed: 0, failed: 0, skipped: 0, vacuousZero: true },
      },
      {
        name: 'go-test normal',
        output: '--- PASS: TestAdd (0.00s)\n--- FAIL: TestSub (0.01s)\nFAIL\tpkg/math\t0.02s\n',
        expected: { framework: 'go-test', executed: 2, passed: 1, failed: 1, skipped: 0, vacuousZero: false },
      },
      {
        name: 'go-test vacuous zero',
        output: 'testing: warning: no tests to run\nok  \tpkg/empty\t0.003s [no tests to run]\n',
        expected: { framework: 'go-test', executed: 0, passed: 0, failed: 0, skipped: 0, vacuousZero: true },
      },
      {
        name: 'unittest normal',
        output: 'Ran 5 tests in 0.012s\n\nFAILED (failures=1, skipped=1)\n',
        expected: { framework: 'unittest', executed: 4, passed: 3, failed: 1, skipped: 1, vacuousZero: false },
      },
      {
        name: 'unittest vacuous zero',
        output: 'Ran 0 tests in 0.000s\n\nNO TESTS RAN\n',
        expected: { framework: 'unittest', executed: 0, passed: 0, failed: 0, skipped: 0, vacuousZero: true },
      },
    ];

    for (const c of frameworkCases) {
      const actual = extractTestExecutionSummary(c.output, 'test');
      assert.deepStrictEqual(actual, c.expected, `Mismatch on ${c.name}`);
    }
  });

  it('folds verbose test output while preserving failure blocks and reporting token savings', () => {
    const passingLines = Array.from({ length: 120 }, (_, i) => `ok ${i + 1} - passing case ${i + 1}`);
    const failureBlock = [
      'not ok 121 - billing tax calculation',
      '  AssertionError: expected 108 to equal 105',
      '  at test/billing.test.mjs:44:10',
    ];
    const summary = ['# tests 121', '# pass 120', '# fail 1'];
    const stdout = [...passingLines, ...failureBlock, ...summary].join('\n') + '\n';

    const folded = foldCommandOutput({
      command: 'node --test',
      category: 'test',
      tool: 'node-test',
      stdout,
      exitCode: 1,
      logPath: '/tmp/fail-00.txt',
    });

    assert.strictEqual(folded.folded, true);
    assert.ok(folded.savedTokens > 0);
    assert.ok(folded.output.includes('Failure Block #1'));
    assert.ok(folded.output.includes('expected 108 to equal 105'));
    assert.strictEqual(folded.testSummary?.executed, 121);
    assert.strictEqual(folded.testSummary?.failed, 1);
  });
});
