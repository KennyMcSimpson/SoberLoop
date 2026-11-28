#!/usr/bin/env node
/**
 * Repository public-release hygiene scanner for SoberLoop.
 * Enforces:
 *   1. Zero CJK / fullwidth characters across all tracked/shipped files.
 *   2. Zero UTF-8 BOM and zero CRLF line endings.
 *   3. Zero hardcoded personal paths or private machine identifiers.
 *   4. Zero file-deletion APIs in production source code (core/, adapters/, hooks/, bin/).
 *   5. Zero SQLite database touches in production source code.
 *   6. Valid plugin.json allowlist fields only.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const IGNORED_DIRS = new Set([
  '.git',
  '.local-data',
  '.soberloop',
  'node_modules',
  'dist',
  'coverage',
]);

const IGNORED_FILES = new Set([
  '.local-config.json',
]);

const TEXT_EXTENSIONS = new Set([
  '.mjs', '.js', '.cjs', '.json', '.md', '.yml', '.yaml', '.svg',
  '.txt', '.py', '.sh', '.html', '.css', '.gitattributes', '.gitignore',
]);

const CJK_RE = /[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]/;

const PRIVATE_PATTERNS = [
  {
    name: 'hardcoded-windows-user-path',
    re: /[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+/,
    testRe: /(?:[A-Za-z]:\\Users\\[A-Za-z0-9._-]+|[A-Za-z]:\/Users\/(?!(?:alice|bob|dev|runner|user|example|sandbox)(?:\/|$))[A-Za-z0-9._-]+)/,
  },
  { name: 'hardcoded-posix-user-path', re: /\/(?:Users|home)\/(?!alice|bob|dev|runner|user|example|sandbox)[A-Za-z0-9._-]+\/(?:Documents|Desktop|\.gemini|\.claude)/ },
  { name: 'private-drive-ecosystem', re: /[DE]:[\\/]Ecosystem/i },
  { name: 'private-drive-codex', re: /[DE]:[\\/]Codex/i },
  { name: 'private-drive-class', re: /[DE]:[\\/]class\b/i },
  { name: 'private-guard-name', re: /ag-pretool-guard|cc-pretool-guard|guard-session-pass|session-passes\.json/i },
  { name: 'private-author-real-email', re: /xmu\.edu\.(?:cn|my)/i },
];

const DELETE_API_PATTERNS = [
  { name: 'fs-rm', re: /\bfs\s*\.\s*(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync)\b/ },
  { name: 'fs-promises-rm', re: /\bpromises\s*\.\s*(?:rm|unlink|rmdir)\b/ },
  { name: 'named-rm-call', re: /\b(?:unlinkSync|rmSync|rmdirSync)\s*\(/ },
  { name: 'named-rm-import', re: /\bimport\s*\{[^}]*\b(?:unlink|rm|rmdir|unlinkSync|rmSync|rmdirSync)\b/ },
  { name: 'fs-promises-delete-call', re: /from\s+['"](?:node:)?fs\/promises['"][\s\S]*?(?:\.(?:rm|unlink|rmdir)|\b(?:rm|unlink|rmdir)\s*\()/ },
  { name: 'dynamic-fs-delete', re: /import\s*\(\s*['"](?:node:)?fs(?:\/promises)?['"]\s*\)[\s\S]*?\b(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync)\b/ },
  { name: 'dynamic-bracket-delete', re: /\[\s*['"`](?:unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync)['"`]\s*\]/ },
];

const SQLITE_PROD_PATTERNS = [
  { name: 'node-sqlite', re: /node:sqlite|better-sqlite3|sqlite3\b/i },
  { name: 'vscdb-touch', re: /state\.vscdb/i },
];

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

const PROD_DIRS = new Set(['core', 'adapters', 'hooks', 'bin']);

function walkFiles(dir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      walkFiles(path.join(dir, entry.name), out);
    } else if (entry.isFile()) {
      if (IGNORED_FILES.has(entry.name)) continue;
      out.push(path.join(dir, entry.name));
    }
  }
  return out;
}

function isTextFile(filePath) {
  const base = path.basename(filePath);
  if (base === 'LICENSE' || base === '.gitignore' || base === '.gitattributes') return true;
  const ext = path.extname(filePath).toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

export function scanRepository(rootDir = REPO_ROOT) {
  const files = walkFiles(rootDir).sort();
  const violations = [];
  let scannedCount = 0;

  for (const absPath of files) {
    if (!isTextFile(absPath)) continue;
    scannedCount += 1;
    const relPath = path.relative(rootDir, absPath).replace(/\\/g, '/');
    const buf = fs.readFileSync(absPath);

    // 1. UTF-8 BOM check
    if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
      violations.push({ file: relPath, rule: 'utf8-bom', detail: 'File starts with UTF-8 BOM' });
    }

    const text = buf.toString('utf8');

    // 2. CRLF check
    if (text.includes('\r\n')) {
      violations.push({ file: relPath, rule: 'crlf', detail: 'Contains CRLF line endings' });
    }

    // 3. CJK check (skip self scanner regex line? Regex uses \u escapes, so zero literal CJK!)
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      if (CJK_RE.test(lines[i])) {
        violations.push({
          file: relPath,
          line: i + 1,
          rule: 'zero-cjk',
          detail: `CJK character found on line ${i + 1}`,
        });
        break;
      }
    }

    // 4. Private path/identifier check (skip scripts/public-scan.mjs itself where patterns live)
    const isSelfScanner = relPath === 'scripts/public-scan.mjs';
    const isTestFile = relPath.startsWith('test/');
    if (!isSelfScanner) {
      for (const pat of PRIVATE_PATTERNS) {
        const activeRe = isTestFile && pat.testRe ? pat.testRe : pat.re;
        if (activeRe.test(text)) {
          violations.push({ file: relPath, rule: pat.name, detail: `Matched private pattern: ${pat.name}` });
        }
      }
    }

    // 5. Production code rules: zero deletion APIs and zero sqlite access
    const topDir = relPath.split('/')[0];
    if (PROD_DIRS.has(topDir) && !isSelfScanner) {
      for (const pat of DELETE_API_PATTERNS) {
        if (pat.re.test(text)) {
          violations.push({ file: relPath, rule: pat.name, detail: `Forbidden deletion API in production code: ${pat.name}` });
        }
      }
      for (const pat of SQLITE_PROD_PATTERNS) {
        if (pat.re.test(text)) {
          violations.push({ file: relPath, rule: pat.name, detail: `Forbidden SQLite touch in production code: ${pat.name}` });
        }
      }
    }

    // 6. plugin.json schema allowlist
    if (relPath === 'plugin.json') {
      try {
        const parsed = JSON.parse(text);
        for (const key of Object.keys(parsed)) {
          if (!PLUGIN_JSON_ALLOWLIST.has(key)) {
            violations.push({ file: relPath, rule: 'plugin-json-allowlist', detail: `Unknown top-level key: ${key}` });
          }
        }
        if (Array.isArray(parsed.suggestedPrompts) && parsed.suggestedPrompts.length > 3) {
          violations.push({ file: relPath, rule: 'plugin-json-prompts', detail: 'suggestedPrompts exceeds max 3 items' });
        }
      } catch (err) {
        violations.push({ file: relPath, rule: 'plugin-json-parse', detail: String(err.message || err) });
      }
    }
  }

  return {
    ok: violations.length === 0,
    filesScanned: scannedCount,
    violations,
  };
}

function normalizeEntryPath(p) {
  let resolved = path.resolve(p);
  try {
    resolved = typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native(resolved) : fs.realpathSync(resolved);
  } catch {
    // Keep resolved path when target cannot be realpathed
  }
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

if (process.argv[1] && normalizeEntryPath(process.argv[1]) === normalizeEntryPath(__filename)) {
  const report = scanRepository(REPO_ROOT);
  if (process.argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (report.ok) {
    process.stdout.write(`PUBLIC_SCAN_OK files=${report.filesScanned} violations=0\n`);
  } else {
    process.stderr.write(`PUBLIC_SCAN_FAILED files=${report.filesScanned} violations=${report.violations.length}\n`);
    for (const v of report.violations) {
      const loc = v.line ? `${v.file}:${v.line}` : v.file;
      process.stderr.write(`  [${v.rule}] ${loc} - ${v.detail}\n`);
    }
  }
  process.exit(report.ok ? 0 : 1);
}
