// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Rich Inline Diff & Per-Hunk Accept/Reject Engine for SSANJ Code VS Code Extension v3.0
// Zero external dependencies. Supports unified diff parsing, per-hunk surgical apply/reject,
// VS Code TextDocumentContentProvider (ssanj-base:// & ssanj-shadow://), CodeLens & Decorations.

"use strict";

const path = require("node:path");

/**
 * Parses a git unified diff into structured per-file hunk objects.
 * @param {string} diffText
 * @returns {Array<{filePath: string, hunks: Array<object>}>}
 */
function parseUnifiedDiff(diffText) {
  const lines = String(diffText || "").replace(/\r\n/g, "\n").split("\n");
  const files = [];
  let currentFile = null;
  let currentHunk = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("diff --git ")) {
      const m = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      currentFile = { filePath: m ? m[2] : "unknown", hunks: [] };
      files.push(currentFile);
      currentHunk = null;
      continue;
    }
    if (line.startsWith("+++ b/") && currentFile) {
      currentFile.filePath = line.slice(6).trim();
      continue;
    }
    if (line.startsWith("@@ ") && currentFile) {
      const hm = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/);
      if (hm) {
        currentHunk = {
          index: currentFile.hunks.length,
          header: line,
          oldStart: Number(hm[1]),
          oldCount: hm[2] !== undefined ? Number(hm[2]) : 1,
          newStart: Number(hm[3]),
          newCount: hm[4] !== undefined ? Number(hm[4]) : 1,
          contextLabel: (hm[5] || "").trim(),
          lines: [],
          addedLineNums: [],
          removedLines: [],
        };
        currentFile.hunks.push(currentHunk);
      }
      continue;
    }
    if (currentHunk && (line.startsWith("+") || line.startsWith("-") || line.startsWith(" "))) {
      currentHunk.lines.push(line);
    }
  }

  // Compute exact 1-based line ranges in the shadow (new) file for CodeLens & decorations
  for (const f of files) {
    for (const h of f.hunks) {
      let newLine = Math.max(1, h.newStart);
      for (const l of h.lines) {
        if (l.startsWith("+")) {
          h.addedLineNums.push(newLine);
          newLine++;
        } else if (l.startsWith("-")) {
          h.removedLines.push(l.slice(1));
        } else {
          newLine++;
        }
      }
    }
  }

  return files;
}

/**
 * Applies ONE hunk from a unified diff onto baseText (used for per-hunk Accept directly to working tree).
 */
function applySingleHunk(baseText, hunk) {
  const norm = String(baseText || "").replace(/\r\n/g, "\n");
  const baseLines = norm === "" ? [] : norm.split("\n");
  const startIdx = Math.max(0, (hunk.oldStart || 1) - 1);

  const oldChunk = [];
  const newChunk = [];
  for (const l of hunk.lines) {
    if (l.startsWith(" ")) {
      oldChunk.push(l.slice(1));
      newChunk.push(l.slice(1));
    } else if (l.startsWith("-")) {
      oldChunk.push(l.slice(1));
    } else if (l.startsWith("+")) {
      newChunk.push(l.slice(1));
    }
  }

  // Verify anchor around startIdx (with +/-3 line tolerance for earlier accepted hunks)
  let anchor = startIdx;
  const matchesAt = (pos) => {
    if (pos < 0 || pos + oldChunk.length > baseLines.length) return false;
    for (let k = 0; k < oldChunk.length; k++) {
      if (baseLines[pos + k] !== oldChunk[k]) return false;
    }
    return true;
  };

  if (oldChunk.length > 0 && !matchesAt(anchor)) {
    let found = -1;
    for (let delta = 1; delta <= 25; delta++) {
      if (matchesAt(anchor + delta)) { found = anchor + delta; break; }
      if (matchesAt(anchor - delta)) { found = anchor - delta; break; }
    }
    if (found === -1) {
      return { ok: false, error: "Hunk context shifted; refresh diff before applying." };
    }
    anchor = found;
  }

  const nextLines = [
    ...baseLines.slice(0, anchor),
    ...newChunk,
    ...baseLines.slice(anchor + oldChunk.length),
  ];
  return { ok: true, content: nextLines.join("\n") };
}

/**
 * Reverts ONE hunk from shadowText back to its original lines (used for per-hunk Reject inside shadow worktree).
 */
function rejectSingleHunk(shadowText, hunk) {
  const norm = String(shadowText || "").replace(/\r\n/g, "\n");
  const shadowLines = norm === "" ? [] : norm.split("\n");
  const startIdx = Math.max(0, (hunk.newStart || 1) - 1);

  const oldChunk = [];
  const newChunk = [];
  for (const l of hunk.lines) {
    if (l.startsWith(" ")) {
      oldChunk.push(l.slice(1));
      newChunk.push(l.slice(1));
    } else if (l.startsWith("-")) {
      oldChunk.push(l.slice(1));
    } else if (l.startsWith("+")) {
      newChunk.push(l.slice(1));
    }
  }

  let anchor = startIdx;
  const matchesAt = (pos) => {
    if (pos < 0 || pos + newChunk.length > shadowLines.length) return false;
    for (let k = 0; k < newChunk.length; k++) {
      if (shadowLines[pos + k] !== newChunk[k]) return false;
    }
    return true;
  };

  if (newChunk.length > 0 && !matchesAt(anchor)) {
    let found = -1;
    for (let delta = 1; delta <= 25; delta++) {
      if (matchesAt(anchor + delta)) { found = anchor + delta; break; }
      if (matchesAt(anchor - delta)) { found = anchor - delta; break; }
    }
    if (found === -1) {
      return { ok: false, error: "Shadow hunk context shifted; refresh diff before rejecting." };
    }
    anchor = found;
  }

  const nextLines = [
    ...shadowLines.slice(0, anchor),
    ...oldChunk,
    ...shadowLines.slice(anchor + newChunk.length),
  ];
  return { ok: true, content: nextLines.join("\n") };
}

/**
 * VS Code Inline Hunk Diff Manager (ContentProvider + CodeLens + Green/Red Decorations).
 */
class InlineHunkDiffManager {
  constructor(vscode, ensureConnectedFn, onStateChanged) {
    this.vscode = vscode;
    this.ensureConnected = ensureConnectedFn;
    this.onStateChanged = typeof onStateChanged === "function" ? onStateChanged : () => {};

    this.baseContents = new Map();
    this.shadowContents = new Map();
    this.activeReviews = new Map(); // key = `${txId}::${relPath}` -> { txId, relPath, hunks }

    this._onDidChangeContent = new vscode.EventEmitter();
    this.onDidChange = this._onDidChangeContent.event;

    this._onDidChangeCodeLenses = new vscode.EventEmitter();
    this.onDidChangeCodeLenses = this._onDidChangeCodeLenses.event;

    this.addedDecoration = vscode.window.createTextEditorDecorationType({
      isWholeLine: true,
      backgroundColor: "rgba(163, 201, 82, 0.16)",
      borderWidth: "0 0 0 3px",
      borderStyle: "solid",
      borderColor: "#A3C952",
      overviewRulerColor: "#A3C952",
      overviewRulerLane: vscode.OverviewRulerLane.Right,
    });
  }

  makeUri(scheme, txId, relPath) {
    return this.vscode.Uri.parse(`${scheme}://${encodeURIComponent(txId)}/${relPath}`);
  }

  parseUri(uri) {
    return {
      txId: decodeURIComponent(uri.authority || ""),
      relPath: String(uri.path || "").replace(/^\/+/, ""),
    };
  }

  provideTextDocumentContent(uri) {
    const key = `${this.parseUri(uri).txId}::${this.parseUri(uri).relPath}`;
    if (uri.scheme === "ssanj-base") {
      return this.baseContents.get(key) ?? "";
    }
    return this.shadowContents.get(key) ?? "";
  }

  provideCodeLenses(document) {
    if (document.uri.scheme !== "ssanj-shadow") return [];
    const { txId, relPath } = this.parseUri(document.uri);
    const review = this.activeReviews.get(`${txId}::${relPath}`);
    if (!review || !review.hunks.length) return [];

    const lenses = [];
    const topRange = new this.vscode.Range(0, 0, 0, 0);
    lenses.push(
      new this.vscode.CodeLens(topRange, {
        title: `$(check-all) Accept All Hunks (${review.hunks.length})`,
        command: "ssanj.acceptAllHunks",
        arguments: [txId, relPath],
      }),
      new this.vscode.CodeLens(topRange, {
        title: "$(discard) Reject All Hunks",
        command: "ssanj.rejectAllHunks",
        arguments: [txId, relPath],
      }),
    );

    for (const h of review.hunks) {
      const lineIdx = Math.max(0, Math.min(document.lineCount - 1, (h.newStart || 1) - 1));
      const range = new this.vscode.Range(lineIdx, 0, lineIdx, 0);
      lenses.push(
        new this.vscode.CodeLens(range, {
          title: `$(check) Accept Hunk #${h.index + 1} (+${h.addedLineNums.length}/-${h.removedLines.length})`,
          command: "ssanj.acceptHunk",
          arguments: [txId, relPath, h.index],
        }),
        new this.vscode.CodeLens(range, {
          title: `$(x) Reject Hunk #${h.index + 1}`,
          command: "ssanj.rejectHunk",
          arguments: [txId, relPath, h.index],
        }),
      );
    }
    return lenses;
  }

  applyDecorationsToEditor(editor) {
    if (!editor || editor.document.uri.scheme !== "ssanj-shadow") return;
    const { txId, relPath } = this.parseUri(editor.document.uri);
    const review = this.activeReviews.get(`${txId}::${relPath}`);
    if (!review) {
      editor.setDecorations(this.addedDecoration, []);
      return;
    }
    const ranges = [];
    for (const h of review.hunks) {
      for (const ln of h.addedLineNums) {
        const idx = Math.max(0, Math.min(editor.document.lineCount - 1, ln - 1));
        ranges.push(new this.vscode.Range(idx, 0, idx, 0));
      }
    }
    editor.setDecorations(this.addedDecoration, ranges);
  }

  async openInlineDiff(txId, relPath) {
    const client = await this.ensureConnected();
    const [fileData, diffData] = await Promise.all([
      client.callAcp("acp/tx.fileContent", { txId, path: relPath }),
      client.callAcp("acp/tx.diff", { txId }),
    ]);

    const parsedFiles = parseUnifiedDiff(diffData.diff || "");
    const fileEntry = parsedFiles.find((f) => f.filePath === relPath) || { filePath: relPath, hunks: [] };
    const key = `${txId}::${relPath}`;
    this.baseContents.set(key, String(fileData.baseContent || ""));
    this.shadowContents.set(key, String(fileData.shadowContent || ""));
    this.activeReviews.set(key, { txId, relPath, hunks: fileEntry.hunks });

    const baseUri = this.makeUri("ssanj-base", txId, relPath);
    const shadowUri = this.makeUri("ssanj-shadow", txId, relPath);
    this._onDidChangeContent.fire(baseUri);
    this._onDidChangeContent.fire(shadowUri);
    this._onDidChangeCodeLenses.fire();

    const title = `SSANJ Inline Hunk Review: ${path.basename(relPath)} (${fileEntry.hunks.length} hunk${fileEntry.hunks.length === 1 ? "" : "s"})`;
    await this.vscode.commands.executeCommand("vscode.diff", baseUri, shadowUri, title, { preview: false });

    // Apply inline olive highlight decorations on the active shadow editor
    setTimeout(() => {
      for (const ed of this.vscode.window.visibleTextEditors) {
        this.applyDecorationsToEditor(ed);
      }
    }, 150);
  }

  async acceptHunk(txId, relPath, hunkIndex) {
    const key = `${txId}::${relPath}`;
    const review = this.activeReviews.get(key);
    if (!review || !review.hunks[hunkIndex]) return;
    const baseText = this.baseContents.get(key) ?? "";
    const applied = applySingleHunk(baseText, review.hunks[hunkIndex]);
    if (!applied.ok) {
      this.vscode.window.showWarningMessage(`SSANJ Accept Hunk: ${applied.error}`);
      return;
    }

    // Write accepted hunk directly into the workspace file (with strict path containment check)
    const wsFolder = this.vscode.workspace.workspaceFolders?.[0];
    if (!wsFolder) {
      this.vscode.window.showErrorMessage("No workspace folder open to apply hunk.");
      return;
    }
    const resolvedTarget = path.resolve(wsFolder.uri.fsPath, relPath);
    if (resolvedTarget !== wsFolder.uri.fsPath && !resolvedTarget.startsWith(wsFolder.uri.fsPath + path.sep)) {
      this.vscode.window.showErrorMessage(`Blocked path escape attempt: ${relPath}`);
      return;
    }
    const targetUri = this.vscode.Uri.file(resolvedTarget);
    await this.vscode.workspace.fs.writeFile(targetUri, Buffer.from(applied.content, "utf8"));
    await this.openInlineDiff(txId, relPath);
    this.onStateChanged();
    this.vscode.window.showInformationMessage(`SSANJ: Accepted Hunk #${hunkIndex + 1} in ${relPath}`);
  }

  async rejectHunk(txId, relPath, hunkIndex) {
    const key = `${txId}::${relPath}`;
    const review = this.activeReviews.get(key);
    if (!review || !review.hunks[hunkIndex]) return;
    const shadowText = this.shadowContents.get(key) ?? "";
    const reverted = rejectSingleHunk(shadowText, review.hunks[hunkIndex]);
    if (!reverted.ok) {
      this.vscode.window.showWarningMessage(`SSANJ Reject Hunk: ${reverted.error}`);
      return;
    }
    const client = await this.ensureConnected();
    await client.callAcp("acp/tx.writeFile", { txId, path: relPath, content: reverted.content });
    await this.openInlineDiff(txId, relPath);
    this.onStateChanged();
    this.vscode.window.showInformationMessage(`SSANJ: Rejected Hunk #${hunkIndex + 1} in ${relPath}`);
  }

  async acceptAllHunks(txId, relPath) {
    const key = `${txId}::${relPath}`;
    const shadowText = this.shadowContents.get(key);
    const wsFolder = this.vscode.workspace.workspaceFolders?.[0];
    if (shadowText == null || !wsFolder) return;
    const resolvedTarget = path.resolve(wsFolder.uri.fsPath, relPath);
    if (resolvedTarget !== wsFolder.uri.fsPath && !resolvedTarget.startsWith(wsFolder.uri.fsPath + path.sep)) {
      this.vscode.window.showErrorMessage(`Blocked path escape attempt: ${relPath}`);
      return;
    }
    const targetUri = this.vscode.Uri.file(resolvedTarget);
    await this.vscode.workspace.fs.writeFile(targetUri, Buffer.from(shadowText, "utf8"));
    await this.openInlineDiff(txId, relPath);
    this.onStateChanged();
    this.vscode.window.showInformationMessage(`SSANJ: Accepted all hunks in ${relPath}`);
  }

  async rejectAllHunks(txId, relPath) {
    const key = `${txId}::${relPath}`;
    const baseText = this.baseContents.get(key);
    if (baseText == null) return;
    const client = await this.ensureConnected();
    await client.callAcp("acp/tx.writeFile", { txId, path: relPath, content: baseText });
    await this.openInlineDiff(txId, relPath);
    this.onStateChanged();
    this.vscode.window.showInformationMessage(`SSANJ: Rejected all hunks in ${relPath}`);
  }

  dispose() {
    this.addedDecoration.dispose();
    this._onDidChangeContent.dispose();
    this._onDidChangeCodeLenses.dispose();
  }
}

module.exports = {
  parseUnifiedDiff,
  applySingleHunk,
  rejectSingleHunk,
  InlineHunkDiffManager,
};
