import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { scanRepository } from '../scripts/public-scan.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const CJK_RE = /[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]/;

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'soberloop-test-hygiene-'));

after(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

describe('repository public-release hygiene & structural invariants', () => {
  it('passes scanRepository() with zero violations across the entire repository', () => {
    const report = scanRepository(REPO_ROOT);
    assert.strictEqual(
      report.ok,
      true,
      `Public hygiene violations detected:\n${report.violations.map((v) => `  [${v.rule}] ${v.file}: ${v.detail}`).join('\n')}`,
    );
    assert.strictEqual(report.violations.length, 0);
    assert.ok(report.filesScanned > 10, `Expected >10 scanned files, got ${report.filesScanned}`);
  });

  it('negative control: scanRepository() actively catches CJK, BOM, CRLF, private paths, delete APIs, SQLite, and invalid plugin.json', () => {
    const badRepo = path.join(tmpRoot, 'bad-repo');
    fs.mkdirSync(path.join(badRepo, 'core'), { recursive: true });

    // Construct forbidden fixtures dynamically so this test file remains 100% clean
    const cjkChar = String.fromCodePoint(0x4e2d);
    fs.writeFileSync(path.join(badRepo, 'README.md'), `Hello ${cjkChar}\n`, 'utf8');
    fs.writeFileSync(
      path.join(badRepo, 'bom.txt'),
      Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('bom file\n', 'utf8')]),
    );
    fs.writeFileSync(path.join(badRepo, 'crlf.txt'), `line1\r\nline2\r\n`, 'utf8');
    fs.writeFileSync(
      path.join(badRepo, 'private.txt'),
      ['C:', 'Users', 'alice', 'secret'].join('\\') + '\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(badRepo, 'core', 'bad-prod.mjs'),
      "import fs from 'node:fs';\nimport db from 'node:sqlite';\nfs.unlinkSync('x');\n",
      'utf8',
    );
    fs.writeFileSync(
      path.join(badRepo, 'plugin.json'),
      `${JSON.stringify({ name: 'demo', unknownField: true, suggestedPrompts: ['a', 'b', 'c', 'd'] }, null, 2)}\n`,
      'utf8',
    );

    const badReport = scanRepository(badRepo);
    assert.strictEqual(badReport.ok, false);
    const rules = new Set(badReport.violations.map((v) => v.rule));
    assert.ok(rules.has('zero-cjk'), 'Scanner must detect CJK characters');
    assert.ok(rules.has('utf8-bom'), 'Scanner must detect UTF-8 BOM');
    assert.ok(rules.has('crlf'), 'Scanner must detect CRLF endings');
    assert.ok(rules.has('hardcoded-windows-user-path'), 'Scanner must detect hardcoded Windows user path');
    assert.ok(rules.has('fs-rm'), 'Scanner must detect delete APIs in production dirs');
    assert.ok(rules.has('node-sqlite'), 'Scanner must detect SQLite usage in production dirs');
    assert.ok(rules.has('plugin-json-allowlist'), 'Scanner must detect unknown plugin.json keys');
    assert.ok(rules.has('plugin-json-prompts'), 'Scanner must detect >3 suggestedPrompts');
  });

  it('configures hooks.json with a single merged Stop hook process', () => {
    const hooksPath = path.join(REPO_ROOT, 'hooks.json');
    const parsed = JSON.parse(fs.readFileSync(hooksPath, 'utf8'));

    assert.ok(parsed.soberloop && typeof parsed.soberloop === 'object');
    assert.ok(Array.isArray(parsed.soberloop.Stop), 'hooks.json must define soberloop.Stop array');
    assert.strictEqual(
      parsed.soberloop.Stop.length,
      1,
      `Expected single-process merged Stop hook (length 1), got ${parsed.soberloop.Stop.length}`,
    );
    assert.strictEqual(parsed.soberloop.Stop[0].type, 'command');
    assert.ok(parsed.soberloop.Stop[0].command.includes('--event stop'));
  });

  it('ships valid, closed, zero-CJK SVG visual assets for logo, architecture, and benchmark themes', () => {
    const requiredSvgs = [
      'logo.svg',
      'architecture-dark.svg',
      'architecture-light.svg',
      'benchmark-dark.svg',
      'benchmark-light.svg',
    ];

    for (const fileName of requiredSvgs) {
      const svgPath = path.join(REPO_ROOT, 'assets', fileName);
      assert.strictEqual(fs.existsSync(svgPath), true, `Missing required asset: assets/${fileName}`);

      const raw = fs.readFileSync(svgPath, 'utf8');
      const trimmed = raw.trim();
      assert.ok(trimmed.length > 50, `SVG asset appears empty: assets/${fileName}`);
      assert.strictEqual(CJK_RE.test(raw), false, `CJK character found in assets/${fileName}`);
      assert.match(trimmed, /^<svg\b[^>]*>/, `assets/${fileName} must open with <svg>`);
      assert.match(trimmed, /<\/svg>$/, `assets/${fileName} must close with </svg>`);
      assert.ok(trimmed.includes('xmlns="http://www.w3.org/2000/svg"'), `assets/${fileName} missing SVG xmlns`);
      assert.ok(trimmed.includes('viewBox='), `assets/${fileName} missing viewBox`);

      const openCount = (trimmed.match(/<svg\b/g) || []).length;
      const closeCount = (trimmed.match(/<\/svg>/g) || []).length;
      assert.strictEqual(openCount, closeCount, `Unbalanced <svg> tags in assets/${fileName}`);
      assert.ok(openCount >= 1);
    }
  });
});
