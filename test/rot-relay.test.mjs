import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

import { archiveOutputToRingSlot } from '../core/fold-engine.mjs';
import {
  HARD_MAX_BYTES,
  HARD_MAX_TOKEN_BUDGET,
  compileCleanHandoff,
  consumePendingHandoffForSession,
  publishPendingHandoff,
} from '../core/handoff-compiler.mjs';
import {
  INJECTION_TRIGGERS,
  ROT_LEVELS,
  addHumanInvariant,
  computeDeltaInvariantInjection,
  evaluateErrorLoop,
  evaluateFileOscillation,
  evaluateRotHealth,
  isProtectedSoberLoopPath,
  listHumanInvariants,
  retireHumanInvariant,
  supersedeHumanInvariant,
} from '../core/rot-probes.mjs';
import { getConversationRuntime } from '../core/state-store.mjs';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'soberloop-test-rot-'));

after(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function makeTempSubdir(label) {
  const dir = path.join(tmpRoot, `${label}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

describe('core/rot-probes protected path enforcement', () => {
  it('blocks direct, traversal, NTFS ADS, trailing dot/space, and shell redirection tampering while allowing source & logs', () => {
    const dataDir = makeTempSubdir('protected-data');
    const projectDir = makeTempSubdir('project-src');
    fs.mkdirSync(path.join(dataDir, 'invariants'), { recursive: true });
    fs.mkdirSync(path.join(dataDir, 'logs'), { recursive: true });

    const runtimeFile = path.join(dataDir, 'runtime-state.json');
    const invFile = path.join(dataDir, 'invariants', 'ws1234567890abcd.json');
    const probeFile = path.join(dataDir, 'rot-probes-state.json');

    // Direct protected targets
    assert.strictEqual(isProtectedSoberLoopPath(runtimeFile, dataDir), true);
    assert.strictEqual(isProtectedSoberLoopPath(invFile, dataDir), true);
    assert.strictEqual(isProtectedSoberLoopPath(probeFile, dataDir), true);

    // Parent traversal bypasses
    assert.strictEqual(isProtectedSoberLoopPath(path.join(dataDir, 'logs', '..', 'runtime-state.json'), dataDir), true);
    assert.strictEqual(isProtectedSoberLoopPath(path.join(dataDir, 'logs', '..', 'invariants', 'rule.json'), dataDir), true);

    // NTFS Alternate Data Stream bypasses
    assert.strictEqual(isProtectedSoberLoopPath(`${runtimeFile}:stream`, dataDir), true);
    assert.strictEqual(isProtectedSoberLoopPath(`${invFile}:$DATA`, dataDir), true);

    // Windows trailing dot/space bypass (verified cross-platform using Windows-style path pair)
    const winDataDir = 'C:\\sandbox\\soberloop-data';
    assert.strictEqual(
      isProtectedSoberLoopPath('C:\\sandbox\\soberloop-data\\runtime-state.json.  ', winDataDir),
      true,
    );
    assert.strictEqual(
      isProtectedSoberLoopPath('C:\\sandbox\\soberloop-data\\invariants\\ws.json... ', winDataDir),
      true,
    );

    // Shell command redirection targeting invariants/ or runtime-state.json
    assert.strictEqual(isProtectedSoberLoopPath(`echo "{}" > "${runtimeFile}"`, dataDir), true);
    assert.strictEqual(isProtectedSoberLoopPath(`cat evil.json >> "${invFile}"`, dataDir), true);
    assert.strictEqual(isProtectedSoberLoopPath(`cp fake.json ${probeFile}`, dataDir), true);

    // Ordinary project source files and read-only logs/ must be allowed
    assert.strictEqual(isProtectedSoberLoopPath(path.join(projectDir, 'src', 'index.mjs'), dataDir), false);
    assert.strictEqual(isProtectedSoberLoopPath(path.join(dataDir, 'logs', 'fail-00.txt'), dataDir), false);
    assert.strictEqual(isProtectedSoberLoopPath(path.join(dataDir, 'logs', 'logs-index.json'), dataDir), false);
  });
});

describe('core/rot-probes /pin invariants ledger & delta-only injection', () => {
  it('monotonically increments versions across add/supersede/retire and injects only on deltas', () => {
    const dataDir = makeTempSubdir('pin-ledger');
    const wsDir = makeTempSubdir('pin-ws');

    // Agents cannot mutate human-owned invariants
    const agentDenied = addHumanInvariant(dataDir, wsDir, 'Sneaky rule', { actor: 'agent' });
    assert.strictEqual(agentDenied.ok, false);

    // Add v1
    const r1 = addHumanInvariant(dataDir, wsDir, 'Never weaken assertions in locked tests');
    assert.strictEqual(r1.ok, true);
    assert.strictEqual(r1.added, true);
    assert.strictEqual(r1.version, 1);

    // Duplicate add does not bump version
    const dup = addHumanInvariant(dataDir, wsDir, 'Never weaken assertions in locked tests');
    assert.strictEqual(dup.ok, true);
    assert.strictEqual(dup.duplicate, true);
    assert.strictEqual(dup.version, 1);

    // Supersede v1 -> v2
    const r2 = supersedeHumanInvariant(
      dataDir,
      wsDir,
      r1.item.id,
      'Never edit locked tests or strict compiler configs',
    );
    assert.strictEqual(r2.ok, true);
    assert.strictEqual(r2.version, 2);
    assert.strictEqual(r2.oldItem.status, 'superseded');
    assert.strictEqual(r2.newItem.supersedesId, r1.item.id);

    // Add second invariant -> v3, then retire -> v4
    const r3 = addHumanInvariant(dataDir, wsDir, 'Always keep runtime zero-dependency');
    assert.strictEqual(r3.ok, true);
    assert.strictEqual(r3.version, 3);

    const r4 = retireHumanInvariant(dataDir, wsDir, r3.item.id, { reason: 'Moved to CI check' });
    assert.strictEqual(r4.ok, true);
    assert.strictEqual(r4.version, 4);
    assert.strictEqual(r4.retiredItem.status, 'retired');

    const listed = listHumanInvariants(dataDir, wsDir);
    assert.strictEqual(listed.version, 4);
    assert.strictEqual(listed.active.length, 1);
    assert.strictEqual(listed.superseded.length, 2);
    assert.strictEqual(listed.retired.length, 1);

    // Routine turn triggers MUST return null (KV-cache prefix protection)
    assert.strictEqual(computeDeltaInvariantInjection(dataDir, wsDir, {}, 'routine'), null);
    assert.strictEqual(computeDeltaInvariantInjection(dataDir, wsDir, {}, 'tool_call'), null);

    // invariants_changed emits versioned snapshot
    const inj1 = computeDeltaInvariantInjection(
      dataDir,
      wsDir,
      { lastInjectedInvariantVersion: 0, compactionEpoch: 0, lastInjectedCompactionEpoch: 0 },
      INJECTION_TRIGGERS.INVARIANTS_CHANGED,
    );
    assert.ok(inj1);
    assert.strictEqual(inj1.version, 4);
    assert.ok(inj1.text.includes('[SoberLoop Invariants v4'));
    assert.ok(inj1.text.includes('Never edit locked tests or strict compiler configs'));
    assert.ok(inj1.text.includes('SUPERSEDED'));
    assert.ok(inj1.text.includes('RETIRED'));

    // Repeat call with updated state returns null (anti-stacking)
    const inj1Repeat = computeDeltaInvariantInjection(
      dataDir,
      wsDir,
      { ...inj1.nextState, compactionEpoch: 0 },
      INJECTION_TRIGGERS.INVARIANTS_CHANGED,
    );
    assert.strictEqual(inj1Repeat, null);

    // post_compaction emits snapshot once compactionEpoch advances
    const injCompact = computeDeltaInvariantInjection(
      dataDir,
      wsDir,
      { ...inj1.nextState, compactionEpoch: 1 },
      INJECTION_TRIGGERS.POST_COMPACTION,
    );
    assert.ok(injCompact);
    assert.strictEqual(injCompact.version, 4);
    assert.ok(injCompact.text.includes('compactionEpoch=1'));

    // Repeat post_compaction with same compactionEpoch returns null
    const injCompactRepeat = computeDeltaInvariantInjection(
      dataDir,
      wsDir,
      { ...injCompact.nextState, compactionEpoch: 1 },
      INJECTION_TRIGGERS.POST_COMPACTION,
    );
    assert.strictEqual(injCompactRepeat, null);
  });
});

describe('core/rot-probes oscillation, error loop & per-epoch nudge cap', () => {
  it('detects same-epoch A->B->A oscillation and avoids false positives across human epochs', () => {
    const dataDir = makeTempSubdir('osc-probe');
    const filePath = path.join(dataDir, 'app.mjs');

    fs.writeFileSync(filePath, 'export const mode = "A";\n', 'utf8');
    const step1 = evaluateFileOscillation(dataDir, 'conv-osc', filePath, 'epoch-1');
    assert.strictEqual(step1.ok, true);
    assert.strictEqual(step1.oscillated, false);

    fs.writeFileSync(filePath, 'export const mode = "B";\n', 'utf8');
    const step2 = evaluateFileOscillation(dataDir, 'conv-osc', filePath, 'epoch-1');
    assert.strictEqual(step2.oscillated, false);

    // Revert back to A in the SAME epoch -> FILE_OSCILLATION
    fs.writeFileSync(filePath, 'export const mode = "A";\n', 'utf8');
    const step3 = evaluateFileOscillation(dataDir, 'conv-osc', filePath, 'epoch-1');
    assert.strictEqual(step3.oscillated, true);
    assert.strictEqual(step3.code, 'FILE_OSCILLATION');
    assert.strictEqual(step3.pattern, 'ABA');
    assert.strictEqual(step3.severity, ROT_LEVELS.ORANGE);

    // Cross-epoch human revert: A -> B in epoch-2, then revert to A in epoch-3 must NOT false-positive
    fs.writeFileSync(filePath, 'export const mode = "A";\n', 'utf8');
    assert.strictEqual(evaluateFileOscillation(dataDir, 'conv-osc', filePath, 'epoch-2').oscillated, false);
    fs.writeFileSync(filePath, 'export const mode = "B";\n', 'utf8');
    assert.strictEqual(evaluateFileOscillation(dataDir, 'conv-osc', filePath, 'epoch-2').oscillated, false);
    fs.writeFileSync(filePath, 'export const mode = "A";\n', 'utf8');
    const crossEpoch = evaluateFileOscillation(dataDir, 'conv-osc', filePath, 'epoch-3');
    assert.strictEqual(crossEpoch.oscillated, false, 'Cross-epoch human revert must not trigger FILE_OSCILLATION');
  });

  it('strips timestamp/PID/hex noise in evaluateErrorLoop and triggers ERROR_LOOP_STALL on 3rd hit', () => {
    const dataDir = makeTempSubdir('err-loop');
    const e1 = '2026-11-28T01:02:03.111Z pid=1001 0xdeadbeef TypeError: Cannot read properties of undefined (reading "token") at src/auth.mjs:41:9 (12ms)';
    const e2 = '2026-11-28T01:02:11.456Z pid=2048 0xcafebabe TypeError: Cannot read properties of undefined (reading "token") at src/auth.mjs:44:15 (87ms)';
    const e3 = '2026-11-28T01:02:19.999Z pid=3999 0x1234abcd TypeError: Cannot read properties of undefined (reading "token") at src/auth.mjs:48:3 (215ms)';

    const r1 = evaluateErrorLoop(dataDir, 'conv-err', e1, 'npm test');
    const r2 = evaluateErrorLoop(dataDir, 'conv-err', e2, 'npm test');
    const r3 = evaluateErrorLoop(dataDir, 'conv-err', e3, 'npm test');

    assert.strictEqual(r1.looped, false);
    assert.strictEqual(r2.looped, false);
    assert.strictEqual(r1.signature, r2.signature, 'Noise-normalized signatures must match across runs');
    assert.strictEqual(r2.signature, r3.signature);

    assert.strictEqual(r3.looped, true);
    assert.strictEqual(r3.code, 'ERROR_LOOP_STALL');
    assert.strictEqual(r3.countInWindow, 3);
    assert.strictEqual(r3.severity, ROT_LEVELS.ORANGE);
  });

  it('enforces strict max 2 corrective nudges per epoch in evaluateRotHealth', () => {
    const dataDir = makeTempSubdir('nudge-cap');
    const conv = { conversationId: 'conv-cap', contextTokens: 45_000 };

    const n1 = evaluateRotHealth(conv, {
      dataDir,
      epochId: 'epoch-cap',
      maxNudgesPerEpoch: 2,
      recordNudge: true,
      oscillationResult: { oscillated: true, oscillationEvents: 1 },
    });
    assert.strictEqual(n1.canInjectNudge, true);
    assert.strictEqual(n1.action, 'nudge');
    assert.strictEqual(n1.nudgesUsedInEpoch, 1);
    assert.strictEqual(n1.remainingNudges, 1);

    const n2 = evaluateRotHealth(conv, {
      dataDir,
      epochId: 'epoch-cap',
      maxNudgesPerEpoch: 2,
      recordNudge: true,
      oscillationResult: { oscillated: true, oscillationEvents: 1 },
    });
    assert.strictEqual(n2.canInjectNudge, true);
    assert.strictEqual(n2.action, 'nudge');
    assert.strictEqual(n2.nudgesUsedInEpoch, 2);
    assert.strictEqual(n2.nudgeCapReached, true);

    const n3 = evaluateRotHealth(conv, {
      dataDir,
      epochId: 'epoch-cap',
      maxNudgesPerEpoch: 2,
      recordNudge: true,
      oscillationResult: { oscillated: true, oscillationEvents: 1 },
    });
    assert.strictEqual(n3.canInjectNudge, false, '3rd corrective nudge in same epoch must be capped');
    assert.strictEqual(n3.level, ROT_LEVELS.RED);
    assert.strictEqual(n3.action, 'recommend_fork');
    assert.strictEqual(n3.recommendFork, true);
    assert.strictEqual(n3.nudgesUsedInEpoch, 2);
  });
});

describe('core/handoff-compiler Clean Relay v2 budget, dead-end preservation & slot guards', () => {
  it('compiles >120 KB noisy history into <=8,000 tokens & <=32 KB with zero secret leaks and early failure pointers intact', () => {
    const dataDir = makeTempSubdir('relay-data');
    const wsDir = makeTempSubdir('relay-ws');
    const otherWsDir = makeTempSubdir('relay-ws-other');

    addHumanInvariant(dataDir, wsDir, 'Keep SQL migrations strictly idempotent');

    const failSlot = archiveOutputToRingSlot(dataDir, {
      command: 'pytest tests/early_auth.py',
      category: 'test',
      exitCode: 1,
      stderr: 'AssertionError: EARLY_DEAD_END_MARKER_404 token signature mismatch\n',
    });
    assert.strictEqual(failSlot.slotId, 'fail-00');

    const fakeSk = ['sk', '-proj-', 'Zy9xWv8uTs7rQp6oNm5lKj4iHg3fEd2c'].join('');
    const fakeGhp = ['gh', 'p_', 'Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8'].join('');

    // Build >120 KB conversation history with an early failed test on turn 1
    const fillerBlock = 'Diagnostic build trace telemetry payload chunk 0123456789abcdef. '.repeat(140);
    const turns = [
      {
        index: 1,
        turnId: 'turn-1',
        userText: `Fix auth middleware using test harness key ${fakeSk}`,
        assistantText: `Attempted initial patch. ${fillerBlock}`,
        toolCalls: [
          {
            tool: 'run_command',
            command: 'pytest tests/early_auth.py',
            isError: true,
            exitCode: 1,
            errorText: `AssertionError: EARLY_DEAD_END_MARKER_404 with leaked ${fakeSk}`,
            slotId: 'fail-00',
            slotFile: 'fail-00.txt',
            logPath: failSlot.logPath,
          },
        ],
      },
    ];

    for (let i = 2; i <= 16; i += 1) {
      turns.push({
        index: i,
        turnId: `turn-${i}`,
        userText: `Continue refactor step ${i} (token ref ${fakeGhp})`,
        assistantText: `Completed incremental edit ${i}. ${fillerBlock}`,
        filesModified: ['src/auth.mjs'],
      });
    }

    const rawHistoryBytes = Buffer.byteLength(JSON.stringify(turns), 'utf8');
    assert.ok(rawHistoryBytes > 120 * 1024, `Expected fake history > 120 KB, got ${rawHistoryBytes} bytes`);

    const compiled = compileCleanHandoff(
      {
        workspacePath: wsDir,
        dataDir,
        sourceSessionId: 'sess-origin-1',
        turns,
        editedFiles: ['src/auth.mjs', 'src/session.mjs'],
        convState: {
          conversationId: 'sess-origin-1',
          cwd: wsDir,
          editedFiles: ['src/auth.mjs', 'src/session.mjs'],
          lastWriteSeq: 4,
          lastValidTestSeq: 1,
        },
      },
      { dataDir, collectGit: false },
    );

    assert.ok(
      compiled.estimatedTokens <= HARD_MAX_TOKEN_BUDGET,
      `Expected <= ${HARD_MAX_TOKEN_BUDGET} tokens, got ${compiled.estimatedTokens}`,
    );
    assert.ok(
      compiled.bytes <= HARD_MAX_BYTES,
      `Expected <= ${HARD_MAX_BYTES} bytes, got ${compiled.bytes}`,
    );
    assert.strictEqual(compiled.markdown.includes(fakeSk), false, 'Provider secret leaked into handoff markdown');
    assert.strictEqual(compiled.markdown.includes(fakeGhp), false, 'GitHub token leaked into handoff markdown');
    assert.ok(compiled.redactedCount > 0, 'Expected deterministic redaction count > 0');

    // Verify early failure dead-end and fail-00.txt pointer survived compaction
    assert.ok(compiled.markdown.includes('EARLY_DEAD_END_MARKER_404'), 'Early failure dead-end must be preserved');
    assert.ok(compiled.markdown.includes('pytest tests/early_auth.py'), 'Early failing command must be preserved');
    assert.ok(compiled.markdown.includes('fail-00.txt'), 'fail-00.txt verbatim log pointer must be preserved');
    assert.ok(compiled.markdown.includes('Keep SQL migrations strictly idempotent'), 'Pinned invariant must be preserved');

    // Publish pending handoff and test all 4 slot guards + editedFiles inheritance
    const pub = publishPendingHandoff(dataDir, wsDir, compiled, { ttlMs: 60_000 });
    assert.strictEqual(pub.ok, true);

    // 1. Subagent theft blocked
    const subAttempt1 = consumePendingHandoffForSession(dataDir, wsDir, 'sub-1', { isSubagent: true });
    assert.strictEqual(subAttempt1.consumed, false);
    assert.strictEqual(subAttempt1.reason, 'subagent_skipped');

    const subAttempt2 = consumePendingHandoffForSession(dataDir, wsDir, 'sub-2', {
      hookPayload: { parentConversationId: 'sess-origin-1' },
    });
    assert.strictEqual(subAttempt2.consumed, false);
    assert.strictEqual(subAttempt2.reason, 'subagent_skipped');

    // 2. Wrong workspace isolated
    const wrongWs = consumePendingHandoffForSession(dataDir, otherWsDir, 'main-other');
    assert.strictEqual(wrongWs.consumed, false);
    assert.strictEqual(wrongWs.reason, 'not_found');

    // 3. Expired rejected
    const expired = consumePendingHandoffForSession(dataDir, wsDir, 'main-expired', {
      nowMs: Date.now() + 120_000,
    });
    assert.strictEqual(expired.consumed, false);
    assert.strictEqual(expired.reason, 'expired');

    // 4. Legitimate main session consumes once and inherits unverified editedFiles across fork
    const consumed = consumePendingHandoffForSession(dataDir, wsDir, 'main-forked-2');
    assert.strictEqual(consumed.consumed, true);
    assert.strictEqual(consumed.reason, 'consumed');
    assert.ok(consumed.inheritedGateState.editedFiles.includes('src/auth.mjs'));
    assert.strictEqual(consumed.inheritedGateState.unverified, true);
    assert.ok(consumed.injectionBlock.includes('Inherited Verification Gate'));

    const seededRuntime = getConversationRuntime(dataDir, 'main-forked-2');
    assert.ok(seededRuntime, 'Forked session should have seeded runtime gate state');
    assert.ok(seededRuntime.editedFiles.includes('src/auth.mjs'));
    assert.ok(seededRuntime.lastWriteSeq > seededRuntime.lastValidTestSeq);

    // 5. Re-consumption rejected
    const secondConsume = consumePendingHandoffForSession(dataDir, wsDir, 'main-forked-3');
    assert.strictEqual(secondConsume.consumed, false);
    assert.strictEqual(secondConsume.reason, 'already_consumed');
  });
});
