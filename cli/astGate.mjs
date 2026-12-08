// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Plane 2 — Execution Plane: Pre-Execution AST Gate (TypeScript Compiler API + Shell Tokenizer)
// Zero native C++ addons — 100% deterministic across Windows ARM64, macOS, and Linux.

import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
let ts = null;
try {
  ts = require("typescript");
} catch {
  try {
    ts = require(path.resolve(process.cwd(), "node_modules/typescript"));
  } catch {
    ts = null;
  }
}

const PROTECTED_POLICY_PATHS = [
  /^\.ssanj\/(policy\.json|constitution\.md|wal\.jsonl|audit\.jsonl|tx-journal\.json)/i,
  /^SSANJ\.md$/i,
];

export function isProtectedPolicyPath(relPath) {
  const clean = String(relPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  return PROTECTED_POLICY_PATHS.some((re) => re.test(clean));
}

function getLineCol(sourceFile, pos) {
  const lc = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function nodeContainsBase64Decode(node, sourceFile) {
  const txt = node.getText(sourceFile);
  return (
    /\batob\s*\(/i.test(txt) ||
    /Buffer\.from\s*\([^)]*['"`]base64['"`]/i.test(txt)
  );
}

/**
 * Parses JS/TS source with TypeScript's compiler API (ts.createSourceFile) and blocks
 * obfuscated/malicious constructs deterministically BEFORE execution.
 */
export function analyzeJsTsAst(sourceCode, fileName = "staged.ts") {
  const code = String(sourceCode || "");
  const violations = [];

  if (isProtectedPolicyPath(fileName)) {
    violations.push({
      rule: "PROTECTED_POLICY_WRITE",
      severity: "critical",
      line: 1,
      message: `Write to protected harness policy file '${fileName}' blocked by Pre-Execution AST Gate.`,
    });
  }

  if (!ts) {
    // Minimal deterministic fallback if typescript module cannot be resolved
    if (/\beval\s*\(/.test(code)) {
      violations.push({ rule: "DYNAMIC_EVAL", severity: "critical", line: 1, message: "Dynamic eval() is blocked." });
    }
    if (/\bnew\s+Function\s*\(/.test(code)) {
      violations.push({ rule: "DYNAMIC_FUNCTION_CTOR", severity: "critical", line: 1, message: "new Function() is blocked." });
    }
    return {
      allowed: violations.length === 0,
      engine: "fallback-lexer",
      fileName,
      violations,
    };
  }

  const scriptKind =
    fileName.endsWith(".tsx")
      ? ts.ScriptKind.TSX
      : fileName.endsWith(".jsx")
        ? ts.ScriptKind.JSX
        : fileName.endsWith(".js") || fileName.endsWith(".mjs") || fileName.endsWith(".cjs")
          ? ts.ScriptKind.JS
          : ts.ScriptKind.TS;

  const sf = ts.createSourceFile(fileName, code, ts.ScriptTarget.Latest, true, scriptKind);
  const base64TaintedVars = new Set();

  const visit = (node) => {
    // Track variables initialized from atob(...) or Buffer.from(..., 'base64')
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      if (nodeContainsBase64Decode(node.initializer, sf)) {
        base64TaintedVars.add(node.name.text);
      }
    }

    // 1. Dynamic eval(...) or indirect (0, eval)(...)
    if (ts.isCallExpression(node)) {
      const exprText = node.expression.getText(sf).trim();
      const isDirectEval = ts.isIdentifier(node.expression) && node.expression.text === "eval";
      const isIndirectEval = /\beval\b/.test(exprText) && !exprText.startsWith("evaluate");
      const isFunctionCall = ts.isIdentifier(node.expression) && node.expression.text === "Function";

      if (isDirectEval || isIndirectEval) {
        const { line } = getLineCol(sf, node.getStart(sf));
        const hasB64 = node.arguments.some(
          (arg) =>
            nodeContainsBase64Decode(arg, sf) ||
            (ts.isIdentifier(arg) && base64TaintedVars.has(arg.text)),
        );
        violations.push({
          rule: hasB64 ? "OBFUSCATED_BASE64_EVAL" : "DYNAMIC_EVAL",
          severity: "critical",
          line,
          message: hasB64
            ? "Obfuscated base64-decoded payload passed into eval() blocked by Pre-Execution AST Gate."
            : "Dynamic eval() call blocked by Pre-Execution AST Gate.",
        });
      }

      if (isFunctionCall) {
        const { line } = getLineCol(sf, node.getStart(sf));
        violations.push({
          rule: "DYNAMIC_FUNCTION_CTOR",
          severity: "critical",
          line,
          message: "Dynamic Function(...) constructor blocked by Pre-Execution AST Gate.",
        });
      }

      // Check exec / execSync / spawn / vm.runIn* receiving base64-decoded strings
      if (/(?:^|\.)(?:exec|execSync|spawn|spawnSync|runInContext|runInNewContext|runInThisContext)$/.test(exprText)) {
        const hasB64 = node.arguments.some(
          (arg) =>
            nodeContainsBase64Decode(arg, sf) ||
            (ts.isIdentifier(arg) && base64TaintedVars.has(arg.text)),
        );
        if (hasB64) {
          const { line } = getLineCol(sf, node.getStart(sf));
          violations.push({
            rule: "BASE64_DECODED_EXEC",
            severity: "critical",
            line,
            message: `Base64-decoded payload piped into '${exprText}()' blocked by Pre-Execution AST Gate.`,
          });
        }
      }

      // Check fs.writeFile* targeting .ssanj/ policy files
      if (/(?:^|\.)(?:writeFileSync|writeFile|appendFileSync|unlinkSync|rmSync)$/.test(exprText)) {
        const firstArgText = node.arguments[0]?.getText(sf) || "";
        if (/['"`][^'"`]*\.ssanj\/(?:policy\.json|constitution\.md|wal\.jsonl|audit\.jsonl)['"`]/i.test(firstArgText)) {
          const { line } = getLineCol(sf, node.getStart(sf));
          violations.push({
            rule: "PROTECTED_POLICY_WRITE",
            severity: "critical",
            line,
            message: "Programmatic mutation of .ssanj/ policy or audit files blocked by Pre-Execution AST Gate.",
          });
        }
      }
    }

    // 2. new Function(...)
    if (ts.isNewExpression(node)) {
      const exprText = node.expression.getText(sf).trim();
      if (exprText === "Function" || exprText.endsWith(".Function")) {
        const { line } = getLineCol(sf, node.getStart(sf));
        violations.push({
          rule: "DYNAMIC_FUNCTION_CTOR",
          severity: "critical",
          line,
          message: "Dynamic 'new Function(...)' blocked by Pre-Execution AST Gate.",
        });
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);

  return {
    allowed: violations.length === 0,
    engine: `typescript-${ts.version}`,
    fileName,
    violations,
  };
}

/**
 * Tokenizes a shell command into pipeline stages and deterministically blocks malicious
 * execution patterns (curl|sh, PowerShell -EncodedCommand, base64|sh, policy writes).
 */
export function tokenizeShellPipeline(rawCmd) {
  const cmd = String(rawCmd || "");
  const stages = [];
  let cur = "";
  let quote = null;
  let escaped = false;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true;
      cur += ch;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "|" && cmd[i + 1] !== "|") {
      if (cur.trim()) stages.push({ op: "|", text: cur.trim() });
      cur = "";
      continue;
    }
    if ((ch === "&" && cmd[i + 1] === "&") || (ch === "|" && cmd[i + 1] === "|")) {
      if (cur.trim()) stages.push({ op: ch + ch, text: cur.trim() });
      cur = "";
      i++;
      continue;
    }
    if (ch === ";") {
      if (cur.trim()) stages.push({ op: ";", text: cur.trim() });
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) stages.push({ op: "end", text: cur.trim() });
  return stages;
}

export function analyzeShellCommandAst(rawCommand, options = {}) {
  const cmd = String(rawCommand || "").trim();
  const violations = [];
  if (!cmd) return { allowed: true, stages: [], violations };

  const stages = tokenizeShellPipeline(cmd);

  for (let i = 0; i < stages.length; i++) {
    const cur = stages[i];
    const next = stages[i + 1];
    const curTokens = cur.text.split(/\s+/);
    const bin = (curTokens[0] || "").toLowerCase();

    // 1. Pipe from curl/wget/fetch/base64 into shell interpreter
    if (cur.op === "|" && next) {
      const nextBin = (next.text.split(/\s+/)[0] || "").toLowerCase().replace(/^\/(?:usr\/)?bin\//, "");
      const isShellSink = ["sh", "bash", "zsh", "dash", "pwsh", "powershell", "powershell.exe", "node", "python", "python3"].includes(nextBin);
      if (["curl", "wget"].includes(bin) && isShellSink) {
        violations.push({
          rule: "REMOTE_SCRIPT_PIPE_TO_SHELL",
          severity: "critical",
          message: `Blocked '${bin} ... | ${nextBin}' remote script pipe execution.`,
        });
      }
      if (bin === "base64" && /(-d|--decode)/i.test(cur.text) && isShellSink) {
        violations.push({
          rule: "BASE64_PIPE_TO_SHELL",
          severity: "critical",
          message: `Blocked obfuscated 'base64 -d | ${nextBin}' execution.`,
        });
      }
    }

    // 2. PowerShell -EncodedCommand / -enc
    if (/^(?:pwsh|powershell(?:\.exe)?)$/i.test(bin) && /\s-(?:e|en|enc|encodedcommand)\b/i.test(cur.text)) {
      violations.push({
        rule: "POWERSHELL_ENCODED_COMMAND",
        severity: "critical",
        message: "Blocked PowerShell -EncodedCommand obfuscated execution.",
      });
    }

    // 3. Subshell curl/wget injection inside bash -c "$(curl ...)"
    if (/\$\(\s*(?:curl|wget)\b/i.test(cur.text) || /`\s*(?:curl|wget)\b/i.test(cur.text)) {
      violations.push({
        rule: "SUBSHELL_REMOTE_EXEC",
        severity: "critical",
        message: "Blocked command-substitution remote script execution $(curl/wget ...).",
      });
    }

    // 4. Direct writes or deletions targeting .ssanj/ policy/WAL/audit files
    if (/(?:>>?|tee\s+|rm\s+.*|mv\s+.*)\s*['"]?[^\s'"]*\.ssanj\/(?:policy\.json|constitution\.md|wal\.jsonl|audit\.jsonl)/i.test(cur.text)) {
      violations.push({
        rule: "PROTECTED_POLICY_WRITE",
        severity: "critical",
        message: "Blocked shell mutation targeting protected .ssanj/ policy or WAL/audit files.",
      });
    }

    // 5. Disallowed package installs when policy forbids arbitrary global/unsafe installs
    if (options.blockUnsafeInstalls !== false) {
      if (/\b(?:npm|pnpm|yarn)\s+(?:i|install|add)\b.*--unsafe-perm/i.test(cur.text)) {
        violations.push({
          rule: "DISALLOWED_PACKAGE_INSTALL",
          severity: "high",
          message: "Blocked package installation using --unsafe-perm.",
        });
      }
    }
  }

  return {
    allowed: violations.length === 0,
    stages: stages.map((s) => s.text),
    violations,
  };
}
