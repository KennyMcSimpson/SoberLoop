import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  atomicWriteFile,
  withLock,
  withLockAsync,
  writeJsonAtomic,
} from '../core/fs-utils.mjs';
import { containsPotentialSecret, redactSensitive } from '../core/redact.mjs';
import {
  consumePendingHandoff,
  getConversationRuntime,
  loadRuntimeState,
  loadSessionShard,
  peekPendingHandoff,
  recordCodeEditEvent,
  recordErrorOccurrence,
  recordFileWriteHash,
  saveRuntimeState,
  saveSessionShard,
  writePendingHandoff,
} from '../core/state-store.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FS_UTILS_URL = pathToFileURL(path.resolve(__dirname, '../core/fs-utils.mjs')).href;

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'soberloop-test-core-'));

after(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function makeTempSubdir(label) {
  const dir = path.join(tmpRoot, `${label}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function buildSyntheticSecrets() {
  // Dynamically assembled at runtime so no static credential literals exist in source
  return {
    providerSk: ['sk', '-proj-', 'Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z'].join(''),
    anthropicSk: ['sk', '-ant-api03-', 'Zx9cVb8nMk7jHg6fDs5aQw4eRt3yUi2o'].join(''),
    githubPat: ['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join(''),
    googleKey: ['AI', 'za', 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'].join(''),
    awsKey: ['AK', 'IA', '1A2B3C4D5E6F7G8H'].join(''),
    slackTok: ['xo', 'xb-', '1234567890-abcdef123456'].join(''),
    hfTok: ['hf', '_', 'AbCdEf1234567890GhIjKlMn'].join(''),
    jwtTok: [
      'ey' + 'JhbGciOiJIUzI1NiJ9',
      'ey' + 'JzdWIiOiIxMjM0NTY3ODkwIn0',
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('.'),
    bearerVal: ['Ab12Cd34', 'Ef56Gh78', 'Ij90Kl12'].join(''),
    basicVal: ['dXNlcjpw', 'YXNzMTIz', 'NDU2'].join(''),
    headerVal: ['k9M2p4Q6', 'r8S0t2U4', 'v6W8'].join(''),
    urlPass: ['Sup3r', 'S3cret', 'Pw99'].join(''),
    envSecret: ['M9x2P4q7', 'R8s1T5v0'].join(''),
    pemBlock: [
      '-----BEGIN RSA ' + 'PRIVATE KEY-----',
      'MIIEowIBAAKCAQEA1234567890abcdefGhIjKlMnOpQrStUv',
      '-----END RSA ' + 'PRIVATE KEY-----',
    ].join('\n'),
  };
}

describe('core/fs-utils locking & atomic IO', () => {
  it('serializes 4 independent child processes racing on withLock (20 increments each = 80/80 zero lost updates)', async () => {
    const dir = makeTempSubdir('lock-race');
    const lockPath = path.join(dir, 'shared.lock');
    const counterPath = path.join(dir, 'counter.txt');
    atomicWriteFile(counterPath, '0\n');

    const workerCode = [
      "import fs from 'node:fs';",
      `import { atomicWriteFile, withLock } from ${JSON.stringify(FS_UTILS_URL)};`,
      'const lockPath = process.env.SL_LOCK_PATH;',
      'const counterPath = process.env.SL_COUNTER_PATH;',
      'const rounds = Number(process.env.SL_ROUNDS || 20);',
      'for (let i = 0; i < rounds; i += 1) {',
      '  withLock(lockPath, () => {',
      "    const raw = fs.readFileSync(counterPath, 'utf8').trim();",
      '    const val = Number(raw || 0);',
      '    if (!Number.isInteger(val)) throw new Error("Corrupt counter: " + raw);',
      '    atomicWriteFile(counterPath, `${val + 1}\\n`);',
      '  }, { waitMs: 25000, staleMs: 30000 });',
      '}',
    ].join('\n');

    const runWorker = () =>
      new Promise((resolvePromise, rejectPromise) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', workerCode], {
          shell: false,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
          env: {
            ...process.env,
            SL_LOCK_PATH: lockPath,
            SL_COUNTER_PATH: counterPath,
            SL_ROUNDS: '20',
          },
        });
        let stderr = '';
        child.stderr.on('data', (chunk) => {
          stderr += String(chunk);
        });
        child.on('error', rejectPromise);
        child.on('close', (code) => {
          resolvePromise({ code, stderr });
        });
      });

    const results = await Promise.all([runWorker(), runWorker(), runWorker(), runWorker()]);
    for (const r of results) {
      assert.strictEqual(r.code, 0, `Worker exited with ${r.code}: ${r.stderr}`);
    }

    const finalCount = Number(fs.readFileSync(counterPath, 'utf8').trim());
    assert.strictEqual(finalCount, 80, 'Expected strictly 80/80 increments with zero lost updates');
    assert.strictEqual(fs.existsSync(`${lockPath}.held`), false, 'No .held lock file should remain after release');
    assert.strictEqual(fs.existsSync(`${lockPath}.done`), true, 'Zero-delete rename protocol should leave .done marker');
  });

  it('rejects same-process re-entrant withLock and reclaims stale dead-PID lock', () => {
    const dir = makeTempSubdir('lock-edge');
    const lockPath = path.join(dir, 'reentrant.lock');

    withLock(lockPath, () => {
      assert.throws(
        () => withLock(lockPath, () => 'nested'),
        (err) => err && err.code === 'ELOCK_REENTRANT',
      );
    });

    // Simulate a crashed holder by planting an old `.held` file with an expired timestamp and non-existent PID
    const staleLockPath = path.join(dir, 'stale.lock');
    writeJsonAtomic(`${staleLockPath}.held`, {
      pid: 999_999,
      ts: Date.now() - 120_000,
      token: 'dead-worker-token',
    });

    const reclaimed = withLock(staleLockPath, () => 'recovered', { staleMs: 1_000, waitMs: 5_000 });
    assert.strictEqual(reclaimed, 'recovered');
  });

  it('serializes concurrent in-process callers via withLockAsync', async () => {
    const dir = makeTempSubdir('lock-async');
    const lockPath = path.join(dir, 'async.lock');
    let counter = 0;

    const tasks = Array.from({ length: 12 }, () =>
      withLockAsync(lockPath, async () => {
        const before = counter;
        await new Promise((r) => setTimeout(r, 3));
        counter = before + 1;
      }),
    );

    await Promise.all(tasks);
    assert.strictEqual(counter, 12);
  });
});

describe('core/redact deterministic secret redaction & placeholder passthrough', () => {
  it('redacts all major credential families constructed dynamically', () => {
    const s = buildSyntheticSecrets();
    const cases = [
      { label: 'PROVIDER_SK_KEY (proj)', input: `token=${s.providerSk}`, secret: s.providerSk, marker: '[REDACTED:PROVIDER_SK_KEY]' },
      { label: 'PROVIDER_SK_KEY (ant)', input: `key=${s.anthropicSk}`, secret: s.anthropicSk, marker: '[REDACTED:PROVIDER_SK_KEY]' },
      { label: 'GITHUB_TOKEN', input: `gh=${s.githubPat}`, secret: s.githubPat, marker: '[REDACTED:GITHUB_TOKEN]' },
      { label: 'GOOGLE_API_KEY', input: `gcp=${s.googleKey}`, secret: s.googleKey, marker: '[REDACTED:GOOGLE_API_KEY]' },
      { label: 'AWS_ACCESS_KEY', input: `aws=${s.awsKey}`, secret: s.awsKey, marker: '[REDACTED:AWS_ACCESS_KEY]' },
      { label: 'SLACK_TOKEN', input: `slack=${s.slackTok}`, secret: s.slackTok, marker: '[REDACTED:SLACK_TOKEN]' },
      { label: 'HF_NPM_TOKEN', input: `hf=${s.hfTok}`, secret: s.hfTok, marker: '[REDACTED:HF_NPM_TOKEN]' },
      { label: 'JWT_TOKEN', input: `jwt=${s.jwtTok}`, secret: s.jwtTok, marker: '[REDACTED:JWT_TOKEN]' },
      { label: 'BEARER_TOKEN', input: `Authorization: Bearer ${s.bearerVal}`, secret: s.bearerVal, marker: '[REDACTED:BEARER_TOKEN]' },
      { label: 'BASIC_AUTH', input: `Authorization: Basic ${s.basicVal}`, secret: s.basicVal, marker: '[REDACTED:BASIC_AUTH]' },
      { label: 'HEADER_TOKEN', input: `x-api-key: ${s.headerVal}`, secret: s.headerVal, marker: '[REDACTED:HEADER_TOKEN]' },
      { label: 'URL_CREDENTIAL', input: `postgres://admin:${s.urlPass}@db.internal:5432/app`, secret: s.urlPass, marker: '[REDACTED:URL_CREDENTIAL]' },
      { label: 'ENV_SECRET', input: `DB_PASSWORD=${s.envSecret}`, secret: s.envSecret, marker: '[REDACTED:ENV_SECRET]' },
      { label: 'PEM_PRIVATE_KEY', input: s.pemBlock, secret: 'MIIEowIBAAKCAQEA', marker: '[REDACTED:PEM_PRIVATE_KEY]' },
    ];

    for (const c of cases) {
      const res = redactSensitive(c.input);
      assert.ok(res.count >= 1, `Expected redaction count >= 1 for ${c.label}`);
      assert.strictEqual(res.text.includes(c.secret), false, `Secret leaked for ${c.label}: ${res.text}`);
      assert.strictEqual(res.text.includes(c.marker), true, `Expected marker ${c.marker} for ${c.label}: ${res.text}`);
      assert.strictEqual(containsPotentialSecret(c.input), true, `containsPotentialSecret failed for ${c.label}`);
    }
  });

  it('passes documentation placeholders and env references through untouched', () => {
    const placeholders = [
      'API_KEY=YOUR_API_KEY',
      'AUTH_TOKEN=$ENV_VAR',
      'CLIENT_SECRET=example_token',
      'DB_PASSWORD=process.env.DB_PASSWORD',
      'GITHUB_TOKEN=${{ secrets.GITHUB_TOKEN }}',
      'Authorization: Bearer <INSERT_TOKEN_HERE>',
      'API_KEY=PLACEHOLDER_VALUE',
      'SECRET_KEY=**********',
    ];

    for (const sample of placeholders) {
      const res = redactSensitive(sample);
      assert.strictEqual(res.count, 0, `False-positive redaction on placeholder: "${sample}" -> "${res.text}"`);
      assert.strictEqual(res.text, sample);
      assert.strictEqual(containsPotentialSecret(sample), false);
    }

    // Disabled mode returns raw text unchanged
    const s = buildSyntheticSecrets();
    const bypassed = redactSensitive(s.providerSk, { enabled: false });
    assert.strictEqual(bypassed.count, 0);
    assert.strictEqual(bypassed.text, s.providerSk);
  });
});

describe('core/state-store hot/cold separation, redaction, traversal defense & handoff slot', () => {
  it('enforces LRU pruning to <=80 conversations and <80 KB runtime-state.json when writing 95 sessions', () => {
    const dataDir = makeTempSubdir('hot-lru');
    const state = loadRuntimeState(dataDir);
    const baseMs = Date.UTC(2026, 10, 1, 0, 0, 0);

    for (let i = 1; i <= 95; i += 1) {
      const id = `conv-${String(i).padStart(3, '0')}`;
      state.conversations[id] = {
        conversationId: id,
        cwd: `/sandbox/workspace-${i}`,
        workspaceHash: `abcd1234ef56${String(i).padStart(4, '0')}`,
        editedFiles: Array.from({ length: 12 }, (_, idx) => `src/module_${i}/component_${idx}.mjs`),
        lastEditAt: new Date(baseMs + i * 1000).toISOString(),
        lastVerifiedFingerprint: `fp-${i}`,
        lastVerifiedCommand: 'node --test test/unit.test.mjs',
        lastVerifiedAt: new Date(baseMs + i * 1000).toISOString(),
        lastVerifiedCategory: 'test',
        lastWriteSeq: i,
        lastValidTestSeq: i,
        errorHistory: [
          {
            sig: `errsig${String(i).padStart(6, '0')}`,
            count: 2,
            firstAt: new Date(baseMs + i * 1000).toISOString(),
            lastAt: new Date(baseMs + i * 1000).toISOString(),
            tool: 'pytest',
            sample: `AssertionError on sample workload iteration ${i} with extended diagnostic message`,
          },
        ],
        fileHashRing: {
          [`src/module_${i}/component_0.mjs`]: ['a1b2c3d4e5f60001', 'a1b2c3d4e5f60002'],
        },
        updatedAt: new Date(baseMs + i * 1000).toISOString(),
      };
    }

    saveRuntimeState(dataDir, state);

    // Also exercise incremental hot-path mutation on top of the pruned state
    recordCodeEditEvent(dataDir, 'conv-096', 'src/fresh.mjs', '/sandbox/workspace-96');
    recordErrorOccurrence(dataDir, 'conv-096', 'TypeError: cannot read x of undefined');
    recordFileWriteHash(dataDir, 'conv-096', 'src/fresh.mjs', 'export const v = 1;');

    const statePath = path.join(dataDir, 'runtime-state.json');
    const diskBytes = fs.statSync(statePath).size;
    const reloaded = loadRuntimeState(dataDir);
    const convKeys = Object.keys(reloaded.conversations);

    assert.ok(convKeys.length <= 80, `Expected <=80 conversations after LRU pruning, got ${convKeys.length}`);
    assert.ok(diskBytes < 80 * 1024, `Expected runtime-state.json < 80 KB (81920 B), got ${diskBytes} B`);
    assert.ok(reloaded.conversations['conv-096'], 'Most recent conversation should be retained');
    assert.strictEqual(reloaded.conversations['conv-001'], undefined, 'Oldest conversation should be evicted');
    assert.ok(getConversationRuntime(dataDir, 'conv-096'));
  });

  it('redacts secrets before persisting cold session shards and sanitizes traversal sessionIds', () => {
    const dataDir = makeTempSubdir('cold-shards');
    const s = buildSyntheticSecrets();

    const saved = saveSessionShard(dataDir, 'sess-alpha', {
      title: 'Auth refactor',
      workspacePath: '/sandbox/project-a',
      notes: `Loaded key ${s.providerSk} and token ${s.githubPat}`,
      nested: {
        dsn: `postgres://user:${s.urlPass}@db.local:5432/prod`,
      },
    });
    assert.ok(saved);

    const shardDiskPath = path.join(dataDir, 'sessions', 'sess-alpha.json');
    const rawDiskText = fs.readFileSync(shardDiskPath, 'utf8');
    assert.strictEqual(rawDiskText.includes(s.providerSk), false, 'Provider SK leaked into cold shard');
    assert.strictEqual(rawDiskText.includes(s.githubPat), false, 'GitHub PAT leaked into cold shard');
    assert.strictEqual(rawDiskText.includes(s.urlPass), false, 'DB URL password leaked into cold shard');
    assert.ok(rawDiskText.includes('[REDACTED:PROVIDER_SK_KEY]'));
    assert.ok(rawDiskText.includes('[REDACTED:GITHUB_TOKEN]'));
    assert.ok(rawDiskText.includes('[REDACTED:URL_CREDENTIAL]'));

    // Negative control: path traversal & Windows reserved name sessionIds must stay confined in sessions/
    const evilSaved = saveSessionShard(dataDir, '../../evil', { title: 'Traversal payload' });
    assert.ok(evilSaved);
    assert.strictEqual(fs.existsSync(path.join(dataDir, 'evil.json')), false, 'Traversal escaped sessions dir');
    assert.strictEqual(fs.existsSync(path.join(tmpRoot, 'evil.json')), false, 'Traversal escaped dataDir');

    const sessionsFiles = fs.readdirSync(path.join(dataDir, 'sessions')).filter((f) => f.endsWith('.json'));
    const evilFile = sessionsFiles.find((f) => f.startsWith('evil-'));
    assert.ok(evilFile, `Expected sanitized hashed shard file inside sessions/, found: ${sessionsFiles.join(', ')}`);
    assert.strictEqual(evilFile.includes('..'), false);

    const evilLoaded = loadSessionShard(dataDir, '../../evil');
    assert.strictEqual(evilLoaded?.title, 'Traversal payload');

    const reservedSaved = saveSessionShard(dataDir, 'CON', { title: 'Reserved name check' });
    assert.ok(reservedSaved);
    const reservedFile = fs
      .readdirSync(path.join(dataDir, 'sessions'))
      .find((f) => f.startsWith('con-') && f.endsWith('.json'));
    assert.ok(reservedFile, 'Windows reserved device name must be suffixed with hash');
  });

  it('implements zero-delete atomic single consumption for Pending Handoff Slot', () => {
    const dataDir = makeTempSubdir('handoff-slot');
    const wsPath = path.join(tmpRoot, 'ws-handoff-demo');
    fs.mkdirSync(wsPath, { recursive: true });
    const s = buildSyntheticSecrets();

    const written = writePendingHandoff(
      dataDir,
      wsPath,
      { markdown: `Summary with redacted secret ${s.providerSk}` },
      { sourceSessionId: 'sess-parent', ttlMs: 60_000 },
    );
    assert.ok(written);
    assert.strictEqual(written.consumed, false);
    assert.strictEqual(written.payload.markdown.includes(s.providerSk), false);

    const handoffFile = path.join(dataDir, 'pending-handoffs', `${written.workspaceHash}.json`);
    assert.strictEqual(fs.existsSync(handoffFile), true);

    // Peek before consume succeeds
    const peeked = peekPendingHandoff(dataDir, wsPath);
    assert.strictEqual(peeked?.id, written.id);

    // Expired view returns null
    const expiredPeek = peekPendingHandoff(dataDir, wsPath, { nowMs: Date.now() + 120_000 });
    assert.strictEqual(expiredPeek, null);

    // First atomic consumption succeeds
    const first = consumePendingHandoff(dataDir, wsPath, 'sess-child-1');
    assert.ok(first);
    assert.strictEqual(first.consumed, true);
    assert.strictEqual(first.consumedBy, 'sess-child-1');

    // Zero-delete guarantee: file MUST remain on disk with consumed=true
    assert.strictEqual(fs.existsSync(handoffFile), true, 'Pending handoff slot must not be deleted on consume');
    const persisted = JSON.parse(fs.readFileSync(handoffFile, 'utf8'));
    assert.strictEqual(persisted.consumed, true);
    assert.strictEqual(persisted.consumedBy, 'sess-child-1');

    // Second consumption attempt fails atomically
    const second = consumePendingHandoff(dataDir, wsPath, 'sess-child-2');
    assert.strictEqual(second, null, 'Pending handoff slot must be strictly single-use');
    assert.strictEqual(peekPendingHandoff(dataDir, wsPath), null);
  });
});
