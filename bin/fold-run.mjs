#!/usr/bin/env node
/**
 * Cross-host command folding wrapper for SoberLoop.
 *
 * Usage:
 *   node bin/fold-run.mjs --qid <id> --conv <cid> --cwd <dir> --category <cat> --data-dir <dir> -- <realCmd> [args...]
 *
 * Guarantees:
 * - Zero shell execution (`resolveDirectExecutable` + `runCommandDirect` with `shell: false, windowsHide: true`).
 * - Exact exit-code passthrough (`process.exit(result.exitCode)`).
 * - Full raw output archived to the 64-slot partitioned ring buffer (16 fail slots + 48 normal slots).
 * - Bounded `handledQids` ring dedupe prevents `PostToolUse` double-counting.
 * - Anti-fake-green verification stamp requires non-vacuous execution and zero anti-cheat violations.
 */

import { randomBytes } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateTokensAllowlist } from '../core/allowlist.mjs';
import { resolveDirectExecutable, runCommandDirect } from '../core/exec-runner.mjs';
import { archiveOutputToRingSlot, foldCommandOutput } from '../core/fold-engine.mjs';
import { canonicalFileKey, canonicalRealKey, resolveDefaultDataDir } from '../core/fs-utils.mjs';
import { evaluateErrorLoop } from '../core/rot-probes.mjs';
import {
  enqueueFeedback,
  getConversationRuntime,
  getSiblingSessionFileHashes,
  loadConfig,
  loadRepoBaselineSnapshots,
  recordErrorOccurrence,
  recordFoldMetric,
  recordVerificationResult,
} from '../core/state-store.mjs';
import {
  classifyVerificationOutcome,
  computeWorkspaceCodeFingerprint,
  loadProjectGateConfig,
  markHandledQid,
  recordPendingQidAlert,
  resolveProjectRootForFiles,
} from '../core/verify-gate.mjs';

const __filename = fileURLToPath(import.meta.url);

function safeStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function formatCommandForDisplay(tokens) {
  return tokens
    .map((tok) => (tok === '' || /[\s'"]/.test(tok) ? JSON.stringify(tok) : tok))
    .join(' ');
}

/**
 * Parse `fold-run.mjs` CLI arguments before `--` and preserve all tokens after `--` verbatim.
 *
 * @param {string[]} argv
 */
export function parseFoldRunArgs(argv = []) {
  const list = Array.isArray(argv) ? argv : [];
  const sepIdx = list.indexOf('--');
  if (sepIdx === -1) {
    return {
      ok: false,
      error: 'Missing "--" separator before wrapped command tokens.',
      meta: {},
      realTokens: [],
    };
  }

  const metaTokens = list.slice(0, sepIdx);
  const realTokens = list.slice(sepIdx + 1).map((t) => String(t));

  if (realTokens.length === 0 || !safeStr(realTokens[0])) {
    return {
      ok: false,
      error: 'Missing wrapped command after "--".',
      meta: {},
      realTokens: [],
    };
  }

  const meta = {
    qid: '',
    conv: '',
    cwd: '',
    category: '',
    tool: '',
    dataDir: '',
    shell: '',
  };

  const assignFlag = (flag, val) => {
    switch (flag) {
      case '--qid':
      case '--run-id':
      case '--sid':
        if (!meta.qid) meta.qid = val;
        break;
      case '--conv':
      case '--cid':
        if (!meta.conv) meta.conv = val;
        break;
      case '--cwd':
        meta.cwd = val;
        break;
      case '--category':
        meta.category = val;
        break;
      case '--tool':
        meta.tool = val;
        break;
      case '--data-dir':
        meta.dataDir = val;
        break;
      case '--shell':
        meta.shell = val;
        break;
      default:
        break;
    }
  };

  for (let i = 0; i < metaTokens.length; i += 1) {
    const tok = String(metaTokens[i] ?? '');
    if (!tok.startsWith('--')) continue;
    const eqIdx = tok.indexOf('=');
    if (eqIdx !== -1) {
      assignFlag(tok.slice(0, eqIdx), tok.slice(eqIdx + 1));
      continue;
    }
    if (i + 1 < metaTokens.length) {
      assignFlag(tok, String(metaTokens[i + 1] ?? ''));
      i += 1;
    }
  }

  return {
    ok: true,
    error: '',
    meta,
    realTokens,
  };
}

/**
 * Execute the wrapped command directly (no shell), archive raw logs into the 64-slot
 * partitioned ring, emit folded or passthrough output, update verification & error-loop
 * telemetry, and return the real exit code verbatim.
 *
 * @param {string[]} argv
 * @param {{ writeStdout?: (s: string) => void, writeStderr?: (s: string) => void }} [io]
 */
export function runFoldWrapper(argv, io = {}) {
  const writeOut = typeof io.writeStdout === 'function' ? io.writeStdout : (s) => process.stdout.write(s);
  const writeErr = typeof io.writeStderr === 'function' ? io.writeStderr : (s) => process.stderr.write(s);

  const parsed = parseFoldRunArgs(argv);
  if (!parsed.ok) {
    writeErr(`[SoberLoop fold-run] ${parsed.error}\n`);
    return { exitCode: 2, error: parsed.error };
  }

  const { meta, realTokens } = parsed;
  const qid = safeStr(meta.qid) || `q-${Date.now().toString(36)}-${randomBytes(4).toString('hex')}`;
  const convId = safeStr(meta.conv);
  const cwd = safeStr(meta.cwd) ? resolve(meta.cwd) : process.cwd();
  const dataDir = resolveDefaultDataDir(meta.dataDir);
  const displayCommand = formatCommandForDisplay(realTokens);

  const allowInfo = evaluateTokensAllowlist(realTokens);
  if (!allowInfo.allowed) {
    const reason = allowInfo.reason || 'Command rejected by SoberLoop execution allowlist';
    writeErr(`[SoberLoop fold-run] Refusing non-allowlisted command: ${reason}\n`);
    try {
      markHandledQid(dataDir, qid);
    } catch {
      // Best-effort QID tracking
    }
    return { exitCode: 126, error: reason, blocked: true };
  }

  const category = safeStr(meta.category) || allowInfo.category || 'generic';
  const tool = safeStr(meta.tool) || allowInfo.tool || realTokens[0];

  const resolvedExe = resolveDirectExecutable(realTokens[0], cwd);
  if (!resolvedExe.ok) {
    writeErr(`[SoberLoop fold-run] ${resolvedExe.reason}\n`);
    try {
      markHandledQid(dataDir, qid);
    } catch {
      // Best-effort QID tracking
    }
    return { exitCode: 127, error: resolvedExe.reason };
  }

  // Capture pre-execution workspace fingerprint & write sequence to close mid-flight edit TOCTOU
  // (e.g., an agent modifying source code while a >10s backgrounded fold-run verification is still running).
  let preSnapshot = null;
  if (convId) {
    try {
      const preConv = getConversationRuntime(dataDir, convId);
      const preBaselineDirtyByRepo = loadRepoBaselineSnapshots(dataDir, convId);
      const preSiblingFileHashes = getSiblingSessionFileHashes(dataDir, convId);
      const preProjectRoot = resolveProjectRootForFiles(preConv?.editedFiles || [], cwd);
      const preWsInfo = computeWorkspaceCodeFingerprint(
        preProjectRoot,
        preConv?.editedFiles || [],
        cwd,
        null,
        preBaselineDirtyByRepo,
        { siblingFileHashes: preSiblingFileHashes },
      );
      preSnapshot = {
        projectRoot: preProjectRoot || '',
        fingerprint: preWsInfo.fingerprint || '',
        writeSeq: Number(preConv?.lastWriteSeq || 0),
      };
    } catch {
      preSnapshot = null;
    }
  }

  const execArgs = [...resolvedExe.prefixArgs, ...realTokens.slice(1)];
  const execRes = runCommandDirect(resolvedExe.executable, execArgs, { cwd });

  // Mark qid in the 64-entry ring buffer immediately after execution to block PostToolUse double-counting
  try {
    markHandledQid(dataDir, qid);
  } catch {
    // Best-effort QID dedupe persistence
  }

  const config = (() => {
    try {
      return loadConfig(dataDir);
    } catch {
      return {
        enabled: true,
        foldEnabled: true,
        feedbackEnabled: true,
        loopGuardEnabled: true,
        antiCheatEnabled: true,
        feedbackMinTokens: 1500,
        maxLines: 60,
        maxBytes: 4096,
        repeatErrorThreshold: 3,
      };
    }
  })();

  let archived = null;
  try {
    archived = archiveOutputToRingSlot(dataDir, {
      command: displayCommand,
      category,
      tool,
      stdout: execRes.stdout,
      stderr: execRes.stderr,
      exitCode: execRes.exitCode,
      durationMs: execRes.durationMs,
      qid,
      cid: convId,
    });
  } catch {
    archived = null;
  }

  const foldingEnabled = config.enabled !== false && (config.foldingEnabled ?? config.foldEnabled ?? true) !== false;
  const folded = foldingEnabled
    ? foldCommandOutput({
        command: displayCommand,
        category,
        tool,
        stdout: execRes.stdout,
        stderr: execRes.stderr,
        exitCode: execRes.exitCode,
        durationMs: execRes.durationMs,
        logPath: archived?.logPath || '',
        maxLines: config.maxLines,
        maxBytes: config.maxBytes,
        redact: true,
      })
    : {
        folded: false,
        output: '',
        rawBytes: Buffer.byteLength(execRes.stdout + execRes.stderr, 'utf8'),
        rawLines: 0,
        rawTokens: 0,
        foldedBytes: 0,
        foldedLines: 0,
        foldedTokens: 0,
        savedTokens: 0,
        reductionPct: 0,
        errorBlocksCount: 0,
        redactedCount: 0,
        testSummary: null,
      };

  // Emit folded output or preserve untouched streams on passthrough
  if (folded.folded) {
    const outText = folded.output.endsWith('\n') ? folded.output : `${folded.output}\n`;
    writeOut(outText);
  } else {
    if (execRes.stdout) writeOut(execRes.stdout);
    if (execRes.stderr) writeErr(execRes.stderr);
  }

  // Persist fold telemetry (best-effort)
  try {
    recordFoldMetric(dataDir, {
      conversationId: convId,
      category,
      folded: folded.folded,
      rawLines: folded.rawLines,
      foldedLines: folded.foldedLines,
      rawTokens: folded.rawTokens,
      foldedTokens: folded.foldedTokens,
      savedTokens: folded.savedTokens,
      reductionPct: folded.reductionPct,
    });
  } catch {
    // Do not break command execution on telemetry failure
  }

  // Evaluate verification outcome & error-loop probe
  let outcome = null;
  try {
    const convState = convId ? getConversationRuntime(dataDir, convId) : null;
    const baselineDirtyByRepo = convId ? loadRepoBaselineSnapshots(dataDir, convId) : null;
    const projectRoot = resolveProjectRootForFiles(convState?.editedFiles || [], cwd);
    const projectConfig = loadProjectGateConfig(projectRoot);
    const qidAlerts = [];

    outcome = classifyVerificationOutcome({
      commandLine: displayCommand,
      category,
      tool,
      exitCode: execRes.exitCode,
      stdout: execRes.stdout,
      stderr: execRes.stderr,
      timedOut: execRes.timedOut,
      spawnError: execRes.spawnError,
      testSummary: folded.testSummary,
      projectRoot,
      cwd,
      editedFiles: convState?.editedFiles || [],
      baselineDirtyByRepo,
      siblingFileHashes: convId ? getSiblingSessionFileHashes(dataDir, convId) : null,
      projectConfig,
      runAntiCheat: config.antiCheatEnabled !== false,
      antiCheatOptions: {
        disabledRules: projectConfig.disabledRules,
        ignorePaths: projectConfig.ignorePaths,
      },
    });

    if (outcome.isVerification) {
      if (convId) {
        if (outcome.verified) {
          const postSiblingFileHashes = getSiblingSessionFileHashes(dataDir, convId);
          const wsInfo = computeWorkspaceCodeFingerprint(
            projectRoot,
            convState?.editedFiles || [],
            cwd,
            null,
            baselineDirtyByRepo,
            { siblingFileHashes: postSiblingFileHashes },
          );
          const postWriteSeq = Number(convState?.lastWriteSeq || 0);
          const preRootKey = preSnapshot?.projectRoot
            ? canonicalRealKey(preSnapshot.projectRoot) || canonicalFileKey(preSnapshot.projectRoot)
            : '';
          const postRootKey = projectRoot
            ? canonicalRealKey(projectRoot) || canonicalFileKey(projectRoot)
            : '';
          const sameRoot = !preRootKey || !postRootKey || preRootKey === postRootKey;
          const unchangedDuringRun =
            Boolean(preSnapshot) &&
            sameRoot &&
            postWriteSeq <= preSnapshot.writeSeq &&
            (wsInfo.fingerprint || '') === preSnapshot.fingerprint;

          if (unchangedDuringRun) {
            recordVerificationResult(dataDir, convId, {
              passed: true,
              genuine: true,
              fakeGreen: false,
              fingerprint: wsInfo.fingerprint,
              command: displayCommand,
              category: outcome.category || category,
              cwd: projectRoot || cwd,
            });
          }
        } else {
          recordVerificationResult(dataDir, convId, {
            passed: false,
            genuine: false,
            fakeGreen: Boolean(outcome.fakeGreen),
            command: displayCommand,
            category: outcome.category || category,
            cwd: projectRoot || cwd,
          });
        }
      }

      if (!outcome.verified && outcome.fakeGreen) {
        let fgMsg = '';
        if (outcome.reason === 'vacuous_zero_tests') {
          fgMsg =
            '[SoberLoop] Verification stamp withheld: command exited 0 with 0 executed tests (vacuous_zero_tests).';
        } else if (outcome.reason === 'unconfirmed_or_vacuous_test_output') {
          fgMsg =
            '[SoberLoop] Verification stamp withheld: test command produced empty or unconfirmed test execution output (unconfirmed_or_vacuous_test_output).';
        } else if (outcome.reason === 'anti_cheat_violation' && outcome.antiCheatFindings.length > 0) {
          const top = outcome.antiCheatFindings[0];
          fgMsg = `[SoberLoop] Verification stamp withheld: anti-cheat violation [${top.ruleId}] in ${top.file}:${top.line}.`;
        } else {
          fgMsg = `[SoberLoop] Verification stamp withheld (${outcome.reason || 'fake_green'}).`;
        }
        writeErr(`${fgMsg}\n`);
        qidAlerts.push(fgMsg);
      }
    }

    let errLoop = null;
    if (execRes.exitCode !== 0 && convId && config.loopGuardEnabled !== false) {
      const errSource =
        safeStr(execRes.stderr) ||
        safeStr(execRes.stdout) ||
        safeStr(execRes.spawnError) ||
        `Command exited with code ${execRes.exitCode}`;
      recordErrorOccurrence(dataDir, convId, {
        errorText: errSource,
        tool,
        sample: errSource,
      });
      errLoop = evaluateErrorLoop(dataDir, convId, errSource, displayCommand, {
        threshold: config.repeatErrorThreshold,
      });
      if (errLoop?.looped) {
        qidAlerts.push(
          `[SoberLoop Loop Alert] Repeated error signature ${errLoop.signature} (${errLoop.countInWindow}/${errLoop.windowSize}) on ${tool} (see ${archived?.slotId || 'fail-log'}). Stop repeating the same hypothesis and try a genuinely different root-cause approach.`,
        );
        if (config.feedbackEnabled !== false) {
          enqueueFeedback(dataDir, convId, {
            kind: 'error_loop',
            qid,
            slotId: archived?.slotId || '',
            markdown:
              `> **SoberLoop Loop Alert**: repeated error signature \`${errLoop.signature}\` ` +
              `(${errLoop.countInWindow}/${errLoop.windowSize}) on \`${tool}\` (see \`${archived?.slotId || 'fail-log'}\`).`,
          });
        }
      }
    }

    if (qidAlerts.length > 0) {
      recordPendingQidAlert(dataDir, qid, {
        kind: outcome?.fakeGreen ? 'fake_green' : 'error_loop',
        message: qidAlerts.join('\n'),
      });
    }

    // Queue 0-token inline feedback for Antigravity PostInvocation when significant noise was folded
    if (convId && config.feedbackEnabled !== false) {
      const minTok = Number.isFinite(Number(config.feedbackMinTokens))
        ? Number(config.feedbackMinTokens)
        : 1500;
      if (folded.folded && folded.savedTokens >= minTok) {
        const slotTag = archived?.slotId ? ` | slot \`${archived.slotId}\`` : '';
        enqueueFeedback(dataDir, convId, {
          kind: 'fold',
          category,
          qid,
          slotId: archived?.slotId || '',
          savedTokens: folded.savedTokens,
          reductionPct: folded.reductionPct,
          markdown:
            `> **SoberLoop** folded \`${tool}\`: ${folded.rawLines}L -> ${folded.foldedLines}L ` +
            `(saved ~${folded.savedTokens} tok, -${folded.reductionPct}%${slotTag})`,
        });
      }
      if (outcome?.fakeGreen) {
        const detail =
          outcome.reason === 'vacuous_zero_tests'
            ? 'vacuous 0-test pass (exit 0 with 0 executed tests)'
            : outcome.reason === 'unconfirmed_or_vacuous_test_output'
              ? 'empty or unconfirmed test execution output'
              : `${outcome.antiCheatFindings?.length || 1} anti-cheat finding(s)`;
        enqueueFeedback(dataDir, convId, {
          kind: 'fake_green',
          category,
          qid,
          markdown: `> **SoberLoop Fake-Green Guard**: withheld verification stamp for \`${tool}\` (${detail}).`,
        });
      }
    }
  } catch {
    // Best-effort verification & feedback bookkeeping; never mask command exit code
  }

  return {
    exitCode: execRes.exitCode,
    qid,
    archived,
    folded,
    outcome,
  };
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

if (process.argv[1] && normalizeEntryPath(process.argv[1]) === normalizeEntryPath(__filename)) {
  const res = runFoldWrapper(process.argv.slice(2));
  process.exit(typeof res.exitCode === 'number' ? res.exitCode : 1);
}
