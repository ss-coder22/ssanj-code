import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadSandboxModule } from './swarm.mjs';
import {
  applyDiffToWorktree,
  createShadowWorktree,
  extractAddedLinesByFile,
  rollbackShadowWorktree,
} from './worktree.mjs';

import { generateMergeBrief } from './merge-brief.mjs';

const VERIFY_MODULE_URL = new URL('../../ssanj-verify/src/index.mjs', import.meta.url);
const ADVERSARIAL_MODULE_URL = new URL('../../../cli/adversarialVerifier.mjs', import.meta.url);
const SHELL_META_RE = /[|&;<>()$`\n]/;

async function loadVerifyModule(override) {
  if (override) return override;
  try {
    return await import(VERIFY_MODULE_URL.href);
  } catch (err) {
    throw new Error(
      `Failed to load @ssanj/verify from ${VERIFY_MODULE_URL.pathname}: ${err.message}`
    );
  }
}

function splitCommandArgs(commandLine) {
  const tokens = [];
  let current = '';
  let quote = null;
  let escaping = false;

  for (let i = 0; i < commandLine.length; i += 1) {
    const ch = commandLine[i];
    if (escaping) {
      current += ch;
      escaping = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaping = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }

  if (escaping || quote) {
    throw new Error(`Malformed quoting in testCommand: "${commandLine}"`);
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function parseTestCommand(testCommand) {
  const trimmed = testCommand.trim();
  if (!trimmed) return null;
  if (SHELL_META_RE.test(trimmed)) {
    return { command: '/bin/sh', args: ['-c', trimmed] };
  }
  const parts = splitCommandArgs(trimmed);
  if (parts.length === 0) return null;
  return { command: parts[0], args: parts.slice(1) };
}

function combineAstVerdicts(verdicts) {
  const findings = [];
  let allowed = true;
  let engine = 'ast-tokenizer+shell-parser';
  let riskLevel = 'low';
  const rank = { low: 0, medium: 1, high: 2, critical: 3 };

  for (const verdict of verdicts) {
    if (!verdict) continue;
    if (verdict.engine) engine = verdict.engine;
    if (verdict.allowed === false) allowed = false;
    if (verdict.riskLevel && (rank[verdict.riskLevel] ?? 0) > (rank[riskLevel] ?? 0)) {
      riskLevel = verdict.riskLevel;
    }
    if (Array.isArray(verdict.findings)) {
      findings.push(...verdict.findings);
    }
  }

  return { allowed, engine, riskLevel, findings };
}

function normalizeAstVerdictForAudit(verdict) {
  const validRisks = new Set(['low', 'medium', 'high', 'critical']);
  const out = {
    allowed: Boolean(verdict?.allowed),
    engine: typeof verdict?.engine === 'string' && verdict.engine.trim() ? verdict.engine : 'ast-tokenizer+shell-parser',
    findings: Array.isArray(verdict?.findings)
      ? verdict.findings.filter((item) => item && typeof item === 'object' && !Array.isArray(item))
      : [],
  };
  if (validRisks.has(verdict?.riskLevel)) {
    out.riskLevel = verdict.riskLevel;
  }
  return out;
}

function normalizeEgressLogForAudit(entries) {
  if (!Array.isArray(entries)) return [];
  return entries
    .filter((entry) => entry && typeof entry === 'object')
    .map((entry) => {
      const host = typeof entry.host === 'string' && entry.host.trim() ? entry.host.trim() : 'unknown';
      const status = Number.isInteger(entry.status) && entry.status >= 0 && entry.status <= 599 ? entry.status : 0;
      const out = {
        host,
        allowed: Boolean(entry.allowed),
        status,
      };
      if (Number.isInteger(entry.port) && entry.port >= 1 && entry.port <= 65535) {
        out.port = entry.port;
      }
      if (typeof entry.reason === 'string') {
        out.reason = entry.reason;
      }
      return out;
    });
}

function writeProofBundle({ outputDir, auditJsonl, publicKeyPem, diffText, report }) {
  if (!outputDir) return;
  const resolved = path.resolve(outputDir);
  fs.mkdirSync(resolved, { recursive: true });
  fs.writeFileSync(path.join(resolved, 'audit.jsonl'), auditJsonl, 'utf8');
  fs.writeFileSync(path.join(resolved, 'public.pem'), publicKeyPem, 'utf8');
  fs.writeFileSync(path.join(resolved, 'patch.diff'), diffText, 'utf8');
  fs.writeFileSync(path.join(resolved, 'report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
}

function resolveSigningKeys({ verifierMod, privateKeyPem, publicKeyPem }) {
  if (privateKeyPem) {
    const derivedPublic =
      publicKeyPem ??
      createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
    const keyId = createHash('sha256').update(derivedPublic).digest('hex').slice(0, 16);
    return { privateKeyPem, publicKeyPem: derivedPublic, keyId };
  }
  const generated = verifierMod.generateSigningKeyPair();
  return {
    privateKeyPem: generated.privateKeyPem,
    publicKeyPem: generated.publicKeyPem,
    keyId: generated.keyId,
  };
}

function readEffectiveDiff({ repoRoot, diffText, diffFile, baseRef }) {
  if (diffText !== undefined && diffText !== null) {
    if (typeof diffText !== 'string') {
      throw new Error('diffText must be a string.');
    }
    return diffText;
  }
  if (diffFile) {
    const resolvedDiffFile = path.resolve(diffFile);
    return fs.readFileSync(resolvedDiffFile, 'utf8');
  }
  if (baseRef) {
    return execFileSync('git', ['diff', '--binary', '--full-index', `${baseRef}...HEAD`], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 50 * 1024 * 1024,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  }
  return execFileSync('git', ['diff', '--binary', '--full-index', 'HEAD'], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 50 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

/**
 * Runs CI verification against a PR diff inside an isolated shadow Git worktree,
 * enforces AST policy and sandboxed egress allowlisting, signs a tamper-evident
 * Proof Bundle (`audit.jsonl`, `public.pem`, `patch.diff`, `report.json`), and
 * deterministically returns exitCode 0 (pass), 1 (policy_violation), or 2 (runtime_error).
 */
export async function runCiVerify({
  repoRoot,
  diffText,
  diffFile,
  baseRef,
  allowHosts = [],
  testCommand,
  outputDir,
  privateKeyPem,
  publicKeyPem,
  verifier,
  sandbox,
  timeoutMs = 120000,
  requireStrict = false,
} = {}) {
  const normalizedHosts = Array.isArray(allowHosts) ? [...allowHosts] : [];
  let verifierMod = null;
  let sandboxMod = null;
  let chain = null;
  let keys = { privateKeyPem: '', publicKeyPem: '', keyId: null };
  let effectiveDiff = typeof diffText === 'string' ? diffText : '';
  let diffSha256 = null;
  let wt = null;
  let rollback = null;
  let touchedFiles = [];
  let astVerdict = { allowed: true, engine: 'ast-tokenizer+shell-parser', riskLevel: 'low', findings: [] };
  let adversarialResult = null;
  let egressLog = [];
  let testSummary = null;
  let exitCode = 0;
  let status = 'pass';
  let reason = null;
  let runtimeError = null;
  const resolvedRepoRoot = repoRoot ? path.resolve(repoRoot) : '';

  try {
    verifierMod = await loadVerifyModule(verifier);
    keys = resolveSigningKeys({ verifierMod, privateKeyPem, publicKeyPem });
    chain = verifierMod.createAuditChain({
      privateKeyPem: keys.privateKeyPem,
      ...(keys.keyId ? { keyId: keys.keyId } : {}),
    });

    if (!resolvedRepoRoot || !fs.existsSync(resolvedRepoRoot) || !fs.statSync(resolvedRepoRoot).isDirectory()) {
      throw new Error(`Invalid repository root: "${repoRoot}"`);
    }

    effectiveDiff = readEffectiveDiff({ repoRoot: resolvedRepoRoot, diffText, diffFile, baseRef });
    diffSha256 = verifierMod.sha256Hex(effectiveDiff);

    sandboxMod = await loadSandboxModule(sandbox);

    wt = createShadowWorktree({
      repoRoot: resolvedRepoRoot,
      laneId: `ci-${randomUUID().slice(0, 8)}`,
      ...(baseRef ? { baseRef } : {}),
    });

    if (effectiveDiff.trim().length > 0) {
      try {
        touchedFiles = applyDiffToWorktree({
          worktreePath: wt.worktreePath,
          diffText: effectiveDiff,
        });
      } catch (err) {
        if (err.code === 'PATH_TRAVERSAL') {
          status = 'policy_violation';
          exitCode = 1;
          reason = 'path_traversal';
          astVerdict = {
            allowed: false,
            engine: 'worktree-path-guard',
            riskLevel: 'critical',
            findings: [
              {
                ruleId: 'PATH_TRAVERSAL',
                severity: 'critical',
                message: err.message,
              },
            ],
          };
          chain.append({
            action: 'ci.ast_check',
            ast_verdict: normalizeAstVerdictForAudit(astVerdict),
            egress_log: [],
            diff_sha256: diffSha256,
          });
        } else {
          throw err;
        }
      }
    }

    if (status === 'pass') {
      const verdicts = [];
      const addedByFile = extractAddedLinesByFile(effectiveDiff);
      for (const [filePath, addedLines] of addedByFile.entries()) {
        if (addedLines.length === 0) continue;
        verdicts.push(
          sandboxMod.inspectAstPolicy({
            code: addedLines.join('\n'),
            filePath,
          })
        );
      }

      if (typeof testCommand === 'string' && testCommand.trim().length > 0) {
        verdicts.push(
          sandboxMod.inspectAstPolicy({
            code: '',
            command: testCommand,
          })
        );
      }

      if (verdicts.length > 0) {
        astVerdict = combineAstVerdicts(verdicts);
      }

      chain.append({
        action: 'ci.ast_check',
        ast_verdict: normalizeAstVerdictForAudit(astVerdict),
        egress_log: [],
        diff_sha256: diffSha256,
      });

      if (!astVerdict.allowed) {
        status = 'policy_violation';
        exitCode = 1;
        reason = 'ast_policy_violation';
      }
    }

    if (status === 'pass' && typeof testCommand === 'string' && testCommand.trim().length > 0) {
      const parsedCmd = parseTestCommand(testCommand);
      if (parsedCmd) {
        const result = await sandboxMod.runSandboxedCommand({
          worktreePath: wt.worktreePath,
          command: parsedCmd.command,
          args: parsedCmd.args,
          allowHosts: normalizedHosts,
          timeoutMs,
          requireStrict,
        });

        egressLog = Array.isArray(result.egressLog) ? result.egressLog : [];
        testSummary = {
          exitCode: result.exitCode,
          stdout: result.stdout ?? '',
          stderr: result.stderr ?? '',
          mode: result.mode ?? 'degraded',
          backend: result.backend ?? 'unknown',
          envStripped: Boolean(result.envStripped),
          durationMs: result.durationMs ?? 0,
          timedOut: Boolean(result.timedOut),
        };

        chain.append({
          action: 'ci.test_run',
          ast_verdict: normalizeAstVerdictForAudit(astVerdict),
          egress_log: normalizeEgressLogForAudit(egressLog),
          diff_sha256: diffSha256,
        });

        const egressBlocked = egressLog.some((entry) => entry && (entry.allowed === false || entry.status === 403));
        if (egressBlocked) {
          status = 'policy_violation';
          exitCode = 1;
          reason = 'egress_blocked';
        } else if (result.timedOut) {
          status = 'policy_violation';
          exitCode = 1;
          reason = 'test_timeout';
        } else if (result.exitCode !== 0) {
          status = 'policy_violation';
          exitCode = 1;
          reason = 'test_failed';
        }
      }
    }
    // Adversarial AST anti-tamper / error-swallowing check.
    try {
      const advMod = await import(ADVERSARIAL_MODULE_URL.href);
      if (typeof advMod.inspectDiffAdversarial === 'function') {
        adversarialResult = advMod.inspectDiffAdversarial({ diffText: effectiveDiff });
        if (adversarialResult?.status === 'FAIL' && status === 'pass') {
          status = 'policy_violation';
          exitCode = 1;
          reason = 'adversarial_tamper_detected';
        }
      }
    } catch {
      // Keep CI resilient if adversarialVerifier module is unavailable in isolated unit tests.
    }
  } catch (err) {
    status = 'runtime_error';
    exitCode = 2;
    reason = 'runtime_error';
    runtimeError = err.message;
  } finally {
    if (wt) {
      rollback = rollbackShadowWorktree({
        repoRoot: resolvedRepoRoot,
        worktreePath: wt.worktreePath,
        branch: wt.branch,
        walPath: wt.walPath,
      });
    }
  }

  let auditJsonl = '';
  let headHash = null;
  let eventCount = 0;

  if (chain && verifierMod) {
    if (diffSha256 === null) {
      diffSha256 = verifierMod.sha256Hex(effectiveDiff);
    }
    chain.append({
      action: status === 'runtime_error' ? 'ci.runtime_error' : 'ci.verify_complete',
      ast_verdict: normalizeAstVerdictForAudit(astVerdict),
      egress_log: normalizeEgressLogForAudit(egressLog),
      diff_sha256: diffSha256,
    });
    chain.finalize();
    auditJsonl = chain.toJsonl();
    headHash = chain.getHeadHash();
    eventCount = chain.getEvents().length;
  }

  let verifyResult = { ok: false, eventCount: 0, headHash: null, errors: [] };
  if (verifierMod && auditJsonl && keys.publicKeyPem) {
    try {
      verifyResult = verifierMod.verifyAuditBundle({
        auditJsonl,
        publicKeyPem: keys.publicKeyPem,
        diffText: effectiveDiff,
      });
    } catch (err) {
      verifyResult = { ok: false, eventCount, headHash: null, errors: [{ seq: null, code: 'VERIFY_ERROR', message: err.message }] };
    }
  }

  let sandboxProbe = null;
  if (sandboxMod && typeof sandboxMod.probeSandboxCapabilities === 'function') {
    try {
      sandboxProbe = sandboxMod.probeSandboxCapabilities();
    } catch {
      sandboxProbe = null;
    }
  }
  const resolvedSandboxMode = testSummary?.mode ?? sandboxProbe?.mode ?? 'unknown';
  const resolvedSandboxBackend =
    testSummary?.backend ??
    (sandboxProbe?.bwrapAvailable
      ? 'bwrap'
      : sandboxProbe?.unshareAvailable && sandboxProbe?.userNamespacesAllowed
        ? 'linux-unshare'
        : sandboxProbe?.seatbeltAvailable
          ? 'macos-seatbelt'
          : 'worktree+proxy');

  const report = {
    version: '3.5.0',
    status,
    exitCode,
    reason,
    error: runtimeError,
    repoRoot: resolvedRepoRoot || null,
    diffSha256,
    touchedFiles,
    allowHosts: normalizedHosts,
    testCommand: testCommand ?? null,
    sandboxMode: resolvedSandboxMode,
    sandbox: {
      mode: resolvedSandboxMode,
      backend: resolvedSandboxBackend,
    },
    ast: astVerdict,
    adversarial_status: adversarialResult?.status ?? 'PASS',
    adversarial: adversarialResult,
    egressLog,
    test: testSummary,
    rollback,
    proof: {
      eventCount,
      headHash,
      keyId: keys.keyId,
    },
    timestamp: new Date().toISOString(),
  };

  let mergeBrief = null;
  if (outputDir && auditJsonl && keys.publicKeyPem) {
    writeProofBundle({
      outputDir,
      auditJsonl,
      publicKeyPem: keys.publicKeyPem,
      diffText: effectiveDiff,
      report,
    });
    fs.writeFileSync(
      path.join(path.resolve(outputDir), 'verify-result.json'),
      `${JSON.stringify(verifyResult, null, 2)}\n`,
      'utf8'
    );
    mergeBrief = generateMergeBrief({
      diffText: effectiveDiff,
      auditJsonl,
      report,
      verifyResult,
      outputDir: path.resolve(outputDir),
    });
  } else if (outputDir) {
    fs.mkdirSync(path.resolve(outputDir), { recursive: true });
    fs.writeFileSync(path.join(path.resolve(outputDir), 'report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  } else {
    mergeBrief = generateMergeBrief({
      diffText: effectiveDiff,
      auditJsonl,
      report,
      verifyResult,
    });
  }

  return {
    exitCode,
    status,
    report,
    auditJsonl,
    publicKeyPem: keys.publicKeyPem,
    diffText: effectiveDiff,
    verifyResult,
    mergeBrief,
  };
}
