import { homedir } from 'node:os';
import { antigravityAdapter } from './antigravity.mjs';
import { claudeCodeAdapter } from './claude-code.mjs';
import { codexAdapter } from './codex.mjs';
import { cursorAdapter } from './cursor.mjs';
import { geminiCliAdapter } from './gemini-cli.mjs';

export const HOST_IDS = Object.freeze([
  'antigravity',
  'claude-code',
  'codex',
  'gemini-cli',
  'cursor',
]);

export const ADAPTERS = Object.freeze({
  antigravity: antigravityAdapter,
  'claude-code': claudeCodeAdapter,
  codex: codexAdapter,
  'gemini-cli': geminiCliAdapter,
  cursor: cursorAdapter,
});

const HOST_ALIASES = Object.freeze({
  antigravity: 'antigravity',
  ag: 'antigravity',
  agy: 'antigravity',
  'claude-code': 'claude-code',
  claudecode: 'claude-code',
  claude: 'claude-code',
  cc: 'claude-code',
  codex: 'codex',
  'codex-cli': 'codex',
  codexcli: 'codex',
  'gemini-cli': 'gemini-cli',
  geminicli: 'gemini-cli',
  gemini: 'gemini-cli',
  cursor: 'cursor',
  'cursor-ide': 'cursor',
});

/**
 * Look up a host adapter by canonical id or common alias.
 *
 * @param {string} hostId
 */
export function getAdapter(hostId) {
  if (typeof hostId !== 'string') return null;
  const key = hostId.trim().toLowerCase();
  if (!key) return null;
  const canonical = HOST_ALIASES[key];
  return canonical ? ADAPTERS[canonical] : null;
}

/**
 * Return all registered host adapters in canonical `HOST_IDS` order.
 */
export function listAdapters() {
  return HOST_IDS.map((id) => ADAPTERS[id]);
}

/**
 * Read-only detection of which supported AI coding hosts are installed on this machine.
 *
 * @param {Record<string, string | undefined>} [env]
 * @param {string} [homeDir]
 */
export function detectInstalledHosts(env = process.env, homeDir = homedir()) {
  return HOST_IDS.map((id) => {
    const adapter = ADAPTERS[id];
    const detection = adapter.detectHostInstalled(env, homeDir);
    return {
      id: adapter.id,
      displayName: adapter.displayName,
      installed: Boolean(detection?.installed),
      configPath: typeof detection?.configPath === 'string' ? detection.configPath : '',
      reason: typeof detection?.reason === 'string' ? detection.reason : '',
      shellFlavor: adapter.shellFlavor(process.platform),
      capabilities: { ...adapter.capabilities },
    };
  });
}

/**
 * Return the honest, strictly verified capability matrix across all five supported hosts.
 *
 * @param {string} [platform]
 */
export function getHonestCapabilityMatrix(platform = process.platform) {
  const matrix = {};
  for (const id of HOST_IDS) {
    const adapter = ADAPTERS[id];
    matrix[id] = {
      id: adapter.id,
      displayName: adapter.displayName,
      shellFlavor: adapter.shellFlavor(platform),
      ...adapter.capabilities,
    };
  }
  return matrix;
}

export {
  antigravityAdapter,
  claudeCodeAdapter,
  codexAdapter,
  geminiCliAdapter,
  cursorAdapter,
};
