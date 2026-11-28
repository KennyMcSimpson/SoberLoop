import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  antigravityAdapter,
  claudeCodeAdapter,
  codexAdapter,
  cursorAdapter,
  geminiCliAdapter,
  getHonestCapabilityMatrix,
} from '../adapters/index.mjs';
import {
  classifyAntigravitySubagent,
  parseAnnotationPbtxtTitle,
  readTranscriptIncremental,
} from '../adapters/antigravity.mjs';
import { loadRuntimeState } from '../core/state-store.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const DISPATCH_BIN = path.join(REPO_ROOT, 'hooks', 'dispatch.mjs');
const FOLD_RUN_BIN = path.join(REPO_ROOT, 'bin', 'fold-run.mjs');
const CLI_BIN = path.join(REPO_ROOT, 'bin', 'soberloop.mjs');

const tempDirs = [];

function makeTempDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function runNode(scriptPath, args, options = {}) {
  const env = {
    ...process.env,
    ...(options.env || {}),
  };
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: options.cwd || REPO_ROOT,
    input: options.stdin !== undefined ? options.stdin : undefined,
    shell: false,
    windowsHide: true,
    encoding: 'utf8',
    timeout: options.timeoutMs || 20000,
    env,
  });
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

after(() => {
  for (const dir of tempDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best-effort temp cleanup in test suite only
    }
  }
});

describe('adapters honest capability matrix & Antigravity historical bug regressions', () => {
  it('enforces honest five-host protocol boundaries without overclaiming', () => {
    const matrix = getHonestCapabilityMatrix();
    assert.equal(matrix.antigravity.commandFolding, 'native');
    assert.equal(matrix.antigravity.zeroTokenInlineFeedback, 'native');
    assert.equal(matrix['claude-code'].commandFolding, 'native');
    assert.equal(matrix['claude-code'].zeroTokenInlineFeedback, 'none');
    assert.equal(matrix.codex.commandFolding, 'unsupported');
    assert.equal(matrix.cursor.humanInputPinning, 'session-start-only');
    assert.equal(matrix['gemini-cli'].commandFolding, 'native');

    // Codex MUST never emit updatedInput on pre-tool rewrite requests
    const codexPre = codexAdapter.formatHookResponse('pre-tool', {
      action: 'rewrite',
      rewrittenCommand: 'node fold-run.mjs -- pytest',
    });
    assert.equal(JSON.stringify(codexPre).includes('updatedInput'), false);

    // Cursor MUST never fabricate additional_context on beforeSubmitPrompt
    const cursorPreInv = cursorAdapter.formatHookResponse('pre-invocation', {
      action: 'inject',
      text: '[SoberLoop Invariants v1]',
    });
    assert.equal(cursorPreInv.continue, true);
    assert.equal('additional_context' in cursorPreInv, false);

    // Gemini CLI formats BeforeTool tool_input override properly
    const geminiPre = geminiCliAdapter.formatHookResponse('pre-tool', {
      action: 'rewrite',
      rewrittenCommand: 'node fold-run.mjs -- npm test',
    });
    assert.equal(geminiPre.decision, 'allow');
    assert.equal(geminiPre.hookSpecificOutput.tool_input.command, 'node fold-run.mjs -- npm test');
  });

  it('fixes the 93% Antigravity main-session isSubagent misclassification bug', () => {
    const convId = 'conv-main-1234';
    const mainSteps = [
      { type: 'SYSTEM_MESSAGE', content: 'The following system message was injected by a SessionStart hook:\n' + 'x'.repeat(16000) },
      { type: 'USER_INPUT', content: 'Please fix the bug.' },
      { type: 'SYSTEM_MESSAGE', content: `[Message] sender=${convId}/task-12 content=Background task done` },
      { type: 'SYSTEM_MESSAGE', content: '[Message] sender=subagent-999 content=Subagent finished' },
    ];

    const mainResult = classifyAntigravitySubagent(mainSteps, { selfConversationId: convId });
    assert.equal(mainResult.isSubagent, false);
    assert.equal(mainResult.hasAnyUserInput, true);

    const subSteps = [
      { type: 'SYSTEM_MESSAGE', content: '[Message] sender=parent-conv-0001 content=Subagent prompt' },
    ];
    const subResult = classifyAntigravitySubagent(subSteps, { selfConversationId: 'sub-5678' });
    assert.equal(subResult.isSubagent, true);
    assert.equal(subResult.parentSessionId, 'parent-conv-0001');
  });

  it('tails Antigravity transcript incrementally by byteOffset and detects >=35% silent compaction', () => {
    const dir = makeTempDir('soberloop-ag-tail-');
    const file = path.join(dir, 'transcript.jsonl');
    const step1 = `${JSON.stringify({ type: 'PLANNER_RESPONSE', input_tokens: 40000, cache_read_tokens: 50000 })}\n`;
    fs.writeFileSync(file, step1, 'utf8');

    const r1 = readTranscriptIncremental(file, 0);
    assert.equal(r1.silentCompactionDetected, false);
    assert.equal(r1.latestContextTokens, 90000);
    assert.ok(r1.nextByteOffset >= Buffer.byteLength(step1));

    const step2 = `${JSON.stringify({ type: 'PLANNER_RESPONSE', input_tokens: 15000, cache_read_tokens: 10000 })}\n`;
    fs.appendFileSync(file, step2, 'utf8');

    const r2 = readTranscriptIncremental(file, r1.nextByteOffset, { prevState: r1 });
    assert.equal(r2.silentCompactionDetected, true);
    assert.equal(r2.latestContextTokens, 25000);
    assert.ok(r2.nextByteOffset > r1.nextByteOffset);
  });

  it('parses Antigravity .pbtxt sidebar title safely and installs host hooks idempotently with .bak backups', () => {
    assert.equal(parseAnnotationPbtxtTitle('title: "Route 2 SoberLoop"\n'), 'Route 2 SoberLoop');

    const sandbox = makeTempDir('soberloop-hooks-install-');
    const ccRes1 = claudeCodeAdapter.installHooks({
      pluginRoot: REPO_ROOT,
      repoRoot: sandbox,
      scope: 'local',
      dryRun: false,
    });
    assert.equal(ccRes1.ok, true);
    assert.ok(
      fs.realpathSync.native(ccRes1.configPath).startsWith(fs.realpathSync.native(sandbox)),
      `Expected local config inside sandbox, got ${ccRes1.configPath}`,
    );
    assert.equal(fs.existsSync(ccRes1.configPath), true);

    const ccRes2 = claudeCodeAdapter.installHooks({
      pluginRoot: REPO_ROOT,
      repoRoot: sandbox,
      scope: 'local',
      dryRun: false,
    });
    assert.equal(ccRes2.ok, true);
    const parsed = JSON.parse(fs.readFileSync(ccRes1.configPath, 'utf8'));
    assert.equal(parsed.hooks.Stop.length, 1);
    assert.equal(antigravityAdapter.id, 'antigravity');
  });
});

describe('hooks/dispatch.mjs & bin/fold-run.mjs stdin/stdout end-to-end', () => {
  it('blocks invariant tampering, rewrites safe C: drive commands on AG/CC without auto-allow, skips Codex updatedInput, and preserves real exit codes', () => {
    const dataDir = makeTempDir('soberloop-hook-data-');
    const env = { SOBERLOOP_DATA_DIR: dataDir };
    const protectedTarget = path.join(dataDir, 'invariants', 'ws-abc.json');

    // 1. PreToolUse blocks tampering with human invariants on AG, CC, and Codex
    const agDeny = runNode(DISPATCH_BIN, ['--host', 'antigravity', '--event', 'pre-tool'], {
      env,
      stdin: JSON.stringify({
        conversationId: 'c-sec',
        toolName: 'write_file',
        toolInput: { Path: protectedTarget, Content: '{}' },
      }),
    });
    assert.equal(agDeny.status, 0);
    assert.equal(JSON.parse(agDeny.stdout).decision, 'deny');

    const ccDeny = runNode(DISPATCH_BIN, ['--host', 'claude-code', '--event', 'pre-tool'], {
      env,
      stdin: JSON.stringify({
        session_id: 'c-sec',
        tool_name: 'Write',
        tool_input: { file_path: protectedTarget, content: '{}' },
      }),
    });
    assert.equal(ccDeny.status, 0);
    assert.equal(JSON.parse(ccDeny.stdout).hookSpecificOutput.permissionDecision, 'deny');

    // 2. PreToolUse rewrites safe C: drive node --test command on CC (POSIX) without auto-elevating permissionDecision
    const ccRewrite = runNode(DISPATCH_BIN, ['--host', 'claude-code', '--event', 'pre-tool'], {
      env,
      stdin: JSON.stringify({
        session_id: 'c-fold',
        cwd: REPO_ROOT,
        tool_name: 'Bash',
        tool_input: { command: 'node --test C:/Users/alice/app/a.test.mjs' },
      }),
    });
    assert.equal(ccRewrite.status, 0);
    const ccOut = JSON.parse(ccRewrite.stdout);
    assert.match(ccOut.hookSpecificOutput.updatedInput.command, /fold-run\.mjs/);
    assert.equal('permissionDecision' in ccOut.hookSpecificOutput, false);

    const codexSkip = runNode(DISPATCH_BIN, ['--host', 'codex', '--event', 'pre-tool'], {
      env,
      stdin: JSON.stringify({
        session_id: 'c-fold',
        cwd: REPO_ROOT,
        tool_name: 'shell',
        tool_input: { command: 'node --test C:/Users/alice/app/a.test.mjs' },
      }),
    });
    assert.equal(codexSkip.status, 0);
    assert.equal(codexSkip.stdout.includes('updatedInput'), false);

    // 3. bin/fold-run.mjs executes real failing allowlisted node --test file, archives to fail-00.txt, and preserves non-zero exit code
    const failRepo = makeTempDir('soberloop-fold-fail-');
    const failTestFile = path.join(failRepo, 'boom.test.mjs');
    fs.writeFileSync(
      failTestFile,
      [
        'import test from "node:test";',
        'import assert from "node:assert/strict";',
        'for (let i = 0; i < 40; i++) console.log("diag line " + i);',
        'test("boom", () => { assert.strictEqual(1, 2); });',
      ].join('\n'),
      'utf8',
    );
    const failRun = runNode(
      FOLD_RUN_BIN,
      [
        '--qid',
        'qid-test-fail-1',
        '--conv',
        'c-fold',
        '--cwd',
        failRepo,
        '--category',
        'test',
        '--data-dir',
        dataDir,
        '--',
        'node',
        '--test',
        'boom.test.mjs',
      ],
      { env, cwd: failRepo },
    );
    assert.notEqual(failRun.status, 0);
    assert.ok(fs.existsSync(path.join(dataDir, 'logs', 'fail-00.txt')));
  });

  it('prevents double counting via qid dedupe and skips subagents in post-tool', () => {
    const dataDir = makeTempDir('soberloop-dedupe-data-');
    const env = { SOBERLOOP_DATA_DIR: dataDir };
    const workRepo = makeTempDir('soberloop-dedupe-repo-');
    fs.writeFileSync(path.join(workRepo, 'app.mjs'), 'export const v = 1;\n', 'utf8');
    fs.writeFileSync(
      path.join(workRepo, 'pass.test.mjs'),
      'import test from "node:test";\nimport assert from "node:assert/strict";\ntest("pass", () => { assert.strictEqual(1, 1); });\n',
      'utf8',
    );

    const initialState = loadRuntimeState(dataDir);
    assert.equal(initialState.totals.totalVerifiedPasses || 0, 0);

    // Run passing allowlisted test via fold-run.mjs
    const okRun = runNode(
      FOLD_RUN_BIN,
      [
        '--qid',
        'qid-pass-once',
        '--conv',
        'c-dedupe',
        '--cwd',
        workRepo,
        '--category',
        'test',
        '--data-dir',
        dataDir,
        '--',
        'node',
        '--test',
        'pass.test.mjs',
      ],
      { env, cwd: workRepo },
    );
    assert.equal(okRun.status, 0, okRun.stderr);

    // Verify real counter incremented from 0 -> 1
    const beforeState = loadRuntimeState(dataDir);
    assert.equal(beforeState.totals.totalVerifiedPasses, 1);

    // Replaying post-tool with the same qid MUST NOT increment totalVerifiedPasses twice
    const replayPost = runNode(DISPATCH_BIN, ['--host', 'antigravity', '--event', 'post-tool'], {
      env,
      stdin: JSON.stringify({
        conversationId: 'c-dedupe',
        cwd: workRepo,
        toolName: 'run_command',
        toolInput: {
          CommandLine: `node '${FOLD_RUN_BIN}' --qid 'qid-pass-once' -- node --test pass.test.mjs`,
        },
        toolResult: 'TAP version 13\nok 1 - pass\n# tests 1\n# pass 1\n# fail 0\n',
        exitCode: 0,
      }),
    });
    assert.equal(replayPost.status, 0);

    const afterState = loadRuntimeState(dataDir);
    assert.equal(afterState.totals.totalVerifiedPasses, 1);

    // Subagent post-tool MUST short-circuit without polluting runtime-state
    const subPost = runNode(DISPATCH_BIN, ['--host', 'antigravity', '--event', 'post-tool'], {
      env,
      stdin: JSON.stringify({
        conversationId: 'subagent-isolated-99',
        isSubagent: true,
        cwd: workRepo,
        toolName: 'write_file',
        toolInput: { Path: path.join(workRepo, 'app.mjs') },
      }),
    });
    assert.equal(subPost.status, 0);
    const afterSub = loadRuntimeState(dataDir);
    assert.equal(Boolean(afterSub.conversations['subagent-isolated-99']), false);
  });
});

describe('bin/soberloop.mjs CLI end-to-end workflows', () => {
  it('runs demo, doctor, pin CRUD, gate check (clean=0 vs cheat=2), fork --import-legacy, and stats --svg', () => {
    const dataDir = makeTempDir('soberloop-cli-data-');
    const env = { SOBERLOOP_DATA_DIR: dataDir };

    // 1. demo & doctor
    const demoRes = runNode(CLI_BIN, ['demo', '--json'], { env });
    assert.equal(demoRes.status, 0, demoRes.stderr);
    const demoJson = JSON.parse(demoRes.stdout);
    assert.equal(demoJson.step1Fold.folded, true);
    assert.equal(demoJson.step2GreenwashBench.cases.length, 3);
    assert.equal(demoJson.step3CleanHandoff.rawSecretsLeaked, false);

    const docRes = runNode(CLI_BIN, ['doctor', '--json'], { env });
    assert.equal(docRes.status, 0, docRes.stderr);
    const docJson = JSON.parse(docRes.stdout);
    assert.equal(docJson.ok, true);

    // 2. pin CRUD
    const repoDir = makeTempDir('soberloop-cli-repo-');
    runGit(repoDir, ['init', '-b', 'main']);
    fs.writeFileSync(path.join(repoDir, 'package.json'), '{"name":"cli-demo","scripts":{"test":"node --test"}}\n', 'utf8');
    fs.writeFileSync(path.join(repoDir, 'test.mjs'), 'import test from "node:test";\nimport assert from "node:assert/strict";\ntest("ok", () => assert.strictEqual(1, 1));\n', 'utf8');
    runGit(repoDir, ['add', '.']);
    runGit(repoDir, ['commit', '-m', 'chore: init']);

    const pinAdd = runNode(CLI_BIN, ['pin', 'add', 'Never relax strict TypeScript checks', '--cwd', repoDir, '--json'], { env });
    assert.equal(pinAdd.status, 0, pinAdd.stderr);
    const pinList = runNode(CLI_BIN, ['pin', 'list', '--cwd', repoDir, '--json'], { env });
    assert.equal(pinList.status, 0, pinList.stderr);
    assert.equal(JSON.parse(pinList.stdout).items.length, 1);

    // 3. gate check clean (exit 0) vs cheat (exit 2)
    const gateClean = runNode(CLI_BIN, ['gate', 'check', '--cwd', repoDir, '--json'], { env });
    assert.equal(gateClean.status, 0, gateClean.stderr);

    fs.writeFileSync(
      path.join(repoDir, 'test.mjs'),
      'import test from "node:test";\nimport assert from "node:assert/strict";\ntest.skip("ok", () => assert.strictEqual(1, 1));\n',
      'utf8',
    );
    const gateCheat = runNode(CLI_BIN, ['gate', 'check', '--cwd', repoDir, '--json'], { env });
    assert.equal(gateCheat.status, 2);
    assert.equal(JSON.parse(gateCheat.stdout).antiCheat.ok, false);

    // 4. fork --plan --import-legacy (idempotent legacy stats import)
    const legacyDir = makeTempDir('soberloop-legacy-import-');
    fs.writeFileSync(
      path.join(legacyDir, 'lineage.json'),
      JSON.stringify({
        records: [
          { id: 'leg-1', sourceTokens: 120000, handoffTokens: 5000, savedTokens: 115000 },
        ],
      }),
      'utf8',
    );
    const forkPlan = runNode(
      CLI_BIN,
      ['fork', '--plan', '--cwd', repoDir, '--import-legacy', legacyDir, '--json'],
      { env },
    );
    assert.equal(forkPlan.status, 0, forkPlan.stderr);
    const forkJson = JSON.parse(forkPlan.stdout);
    assert.equal(forkJson.ok, true);
    assert.ok(forkJson.estimatedTokens <= 8000);
    assert.equal(forkJson.legacyImport.importedSavedTokens, 115000);

    // 5. stats --svg
    const svgOut = path.join(dataDir, 'card.svg');
    const statsRes = runNode(CLI_BIN, ['stats', '--svg', svgOut, '--theme', 'dark', '--json'], { env });
    assert.equal(statsRes.status, 0, statsRes.stderr);
    const svgContent = fs.readFileSync(svgOut, 'utf8');
    assert.ok(svgContent.includes('<svg') && svgContent.includes('</svg>'));

    // 6. init --host antigravity (pure file copy into temp plugins dir, zero symlinks)
    const pluginsDir = makeTempDir('soberloop-ag-plugins-');
    const initRes = runNode(
      CLI_BIN,
      ['init', '--host', 'antigravity', '--plugins-dir', pluginsDir, '--data-dir', dataDir, '--json'],
      { env },
    );
    assert.equal(initRes.status, 0, initRes.stderr);
    const installedPlugin = path.join(pluginsDir, 'soberloop');
    assert.equal(fs.existsSync(path.join(installedPlugin, 'plugin.json')), true);
    assert.equal(fs.lstatSync(installedPlugin).isSymbolicLink(), false);
    assert.equal(fs.existsSync(path.join(installedPlugin, '.local-config.json')), true);
  });
});
