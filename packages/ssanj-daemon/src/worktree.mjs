import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const GIT_MAX_BUFFER = 50 * 1024 * 1024;

function runGit(cwd, args, options = {}) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    maxBuffer: GIT_MAX_BUFFER,
    stdio: ['pipe', 'pipe', 'pipe'],
    ...options,
  });
}

function tryGit(cwd, args, options = {}) {
  try {
    return {
      ok: true,
      stdout: runGit(cwd, args, options),
    };
  } catch (err) {
    return {
      ok: false,
      stdout: err.stdout ? String(err.stdout) : '',
      stderr: err.stderr ? String(err.stderr) : err.message,
      error: err,
    };
  }
}

export class PathTraversalError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PathTraversalError';
    this.code = 'PATH_TRAVERSAL';
  }
}

function sanitizeLaneId(raw) {
  const cleaned = String(raw ?? '')
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '-')
    .replace(/^[-./]+|[-./]+$/g, '');
  if (!cleaned) {
    return `lane-${randomUUID().slice(0, 8)}`;
  }
  return cleaned.slice(0, 64);
}

function validateBranchName(branch) {
  if (typeof branch !== 'string' || branch.length === 0) {
    throw new Error('Branch name must be a non-empty string.');
  }
  if (
    branch.startsWith('-') ||
    branch.startsWith('/') ||
    branch.endsWith('/') ||
    branch.endsWith('.lock') ||
    branch.includes('..') ||
    branch.includes('@{') ||
    branch.includes('\\') ||
    /[\s~^:?*[\]\x00-\x1f\x7f]/.test(branch)
  ) {
    throw new Error(`Invalid Git branch name: "${branch}"`);
  }
  return branch;
}

function validateBaseRef(baseRef) {
  if (typeof baseRef !== 'string' || baseRef.length === 0 || baseRef.startsWith('-') || /[\x00-\x1f\x7f]/.test(baseRef)) {
    throw new Error(`Invalid Git base ref: "${baseRef}"`);
  }
  return baseRef;
}

function unquoteGitPath(rawPath) {
  const trimmed = rawPath.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

function normalizePosixRelativePath(inputPath) {
  if (typeof inputPath !== 'string' || inputPath.length === 0) {
    throw new PathTraversalError('Empty file path is not allowed.');
  }
  if (inputPath.includes('\0')) {
    throw new PathTraversalError(`NUL byte detected in path: "${inputPath}"`);
  }
  const unified = inputPath.replace(/\\/g, '/');
  if (unified.startsWith('/') || /^[A-Za-z]:/.test(unified)) {
    throw new PathTraversalError(`Absolute path is not allowed in worktree: "${inputPath}"`);
  }
  const rawSegments = unified.split('/');
  if (rawSegments.some((seg) => seg === '..')) {
    throw new PathTraversalError(`Path traversal segment ("..") is not allowed: "${inputPath}"`);
  }
  const normalized = path.posix.normalize(unified);
  if (normalized === '.' || normalized === '' || normalized.startsWith('../') || normalized === '..' || normalized.startsWith('/')) {
    throw new PathTraversalError(`Normalized path escapes worktree: "${inputPath}"`);
  }
  if (normalized === '.git' || normalized.startsWith('.git/')) {
    throw new PathTraversalError(`Modifying .git internals is not allowed: "${inputPath}"`);
  }
  return normalized;
}

function assertPathWithinWorktree(worktreePath, relPath) {
  const normalizedRel = normalizePosixRelativePath(relPath);
  const resolvedRoot = fs.existsSync(worktreePath) ? fs.realpathSync(worktreePath) : path.resolve(worktreePath);
  const target = path.resolve(resolvedRoot, normalizedRel);
  if (!target.startsWith(`${resolvedRoot}${path.sep}`)) {
    throw new PathTraversalError(`Target path escapes worktree root: "${relPath}"`);
  }

  // Guard against existing symlink directories or files pointing outside the worktree.
  let probe = target;
  while (probe !== resolvedRoot && probe.startsWith(`${resolvedRoot}${path.sep}`)) {
    if (fs.existsSync(probe) || isSymlink(probe)) {
      const realProbe = fs.existsSync(probe) ? fs.realpathSync(probe) : path.resolve(path.dirname(probe), fs.readlinkSync(probe));
      if (realProbe !== resolvedRoot && !realProbe.startsWith(`${resolvedRoot}${path.sep}`)) {
        throw new PathTraversalError(`Symlink target escapes worktree root: "${relPath}"`);
      }
      break;
    }
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }

  return { normalizedRel, target };
}

function isSymlink(filePath) {
  try {
    return fs.lstatSync(filePath).isSymbolicLink();
  } catch {
    return false;
  }
}

function stripDiffPrefix(raw) {
  let candidate = unquoteGitPath(raw).split('\t')[0].trim();
  if (candidate === '/dev/null') return null;
  if (candidate.startsWith('a/') || candidate.startsWith('b/')) {
    candidate = candidate.slice(2);
  }
  return candidate;
}

function extractDiffHeaderPaths(diffText) {
  const touched = new Set();
  const lines = diffText.split(/\r?\n/);

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      const rest = line.slice('diff --git '.length);
      const match = rest.match(/^(".*?"|\S+)\s+(".*?"|\S+)$/);
      if (match) {
        const left = stripDiffPrefix(match[1]);
        const right = stripDiffPrefix(match[2]);
        if (left) touched.add(normalizePosixRelativePath(left));
        if (right) touched.add(normalizePosixRelativePath(right));
      }
    } else if (line.startsWith('--- ')) {
      const candidate = stripDiffPrefix(line.slice(4));
      if (candidate) touched.add(normalizePosixRelativePath(candidate));
    } else if (line.startsWith('+++ ')) {
      const candidate = stripDiffPrefix(line.slice(4));
      if (candidate) touched.add(normalizePosixRelativePath(candidate));
    } else if (line.startsWith('rename from ')) {
      const candidate = unquoteGitPath(line.slice('rename from '.length));
      if (candidate && candidate !== '/dev/null') touched.add(normalizePosixRelativePath(candidate));
    } else if (line.startsWith('rename to ')) {
      const candidate = unquoteGitPath(line.slice('rename to '.length));
      if (candidate && candidate !== '/dev/null') touched.add(normalizePosixRelativePath(candidate));
    } else if (line.startsWith('copy from ')) {
      const candidate = unquoteGitPath(line.slice('copy from '.length));
      if (candidate && candidate !== '/dev/null') touched.add(normalizePosixRelativePath(candidate));
    } else if (line.startsWith('copy to ')) {
      const candidate = unquoteGitPath(line.slice('copy to '.length));
      if (candidate && candidate !== '/dev/null') touched.add(normalizePosixRelativePath(candidate));
    }
  }

  return [...touched].sort();
}

function writeWalJson(walPath, entry) {
  fs.mkdirSync(path.dirname(walPath), { recursive: true });
  fs.writeFileSync(walPath, `${JSON.stringify(entry, null, 2)}\n`, 'utf8');
}

function assertGitRepo(repoRoot) {
  if (!repoRoot || typeof repoRoot !== 'string') {
    throw new Error('repoRoot must be a non-empty path string.');
  }
  const resolved = path.resolve(repoRoot);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    throw new Error(`Repository directory does not exist: "${resolved}"`);
  }
  const check = tryGit(resolved, ['rev-parse', '--show-toplevel']);
  if (!check.ok) {
    throw new Error(`Not a valid Git repository: "${resolved}" (${check.stderr.trim()})`);
  }
  return fs.realpathSync(check.stdout.trim());
}

/**
 * Creates an isolated shadow Git worktree and records a WAL entry under `<git-common-dir>/ssanj/wal/`.
 *
 * Accepts both the canonical `{ repoRoot, laneId, baseRef }` shape and the benchmark
 * adapter `{ repoRoot, branchName, worktreePath }` shape.
 */
export function createShadowWorktree({
  repoRoot,
  laneId,
  branch,
  branchName,
  baseRef = 'HEAD',
  worktreePath,
} = {}) {
  const canonicalRepoRoot = assertGitRepo(repoRoot);
  const safeBaseRef = validateBaseRef(baseRef);
  const commitCheck = tryGit(canonicalRepoRoot, ['rev-parse', '--verify', `${safeBaseRef}^{commit}`]);
  if (!commitCheck.ok) {
    throw new Error(`Cannot resolve base commit for ref "${safeBaseRef}": ${commitCheck.stderr.trim()}`);
  }
  const baseCommit = commitCheck.stdout.trim();

  const rawLaneId = laneId ?? branch ?? branchName ?? `lane-${randomUUID().slice(0, 8)}`;
  const effectiveLaneId = sanitizeLaneId(rawLaneId);
  const effectiveBranch = validateBranchName(branch ?? branchName ?? `ssanj/lane/${effectiveLaneId}`);

  const effectiveWorktreePath = worktreePath
    ? path.resolve(worktreePath)
    : path.join(os.tmpdir(), `ssanj-wt-${effectiveLaneId}-${randomUUID().slice(0, 8)}`);

  fs.mkdirSync(path.dirname(effectiveWorktreePath), { recursive: true });

  runGit(canonicalRepoRoot, ['worktree', 'add', '-b', effectiveBranch, effectiveWorktreePath, safeBaseRef]);

  const createdAt = new Date().toISOString();
  const walId = `${effectiveLaneId}-${Date.now()}-${randomUUID().slice(0, 8)}`;
  const gitCommonDir = runGit(canonicalRepoRoot, ['rev-parse', '--git-common-dir']).trim();
  const resolvedGitCommonDir = path.resolve(canonicalRepoRoot, gitCommonDir);
  const walPath = path.join(resolvedGitCommonDir, 'ssanj', 'wal', `${walId}.json`);
  const walEntry = {
    id: walId,
    laneId: effectiveLaneId,
    branch: effectiveBranch,
    worktreePath: effectiveWorktreePath,
    repoRoot: canonicalRepoRoot,
    baseRef: safeBaseRef,
    baseCommit,
    status: 'active',
    createdAt,
    updatedAt: createdAt,
  };
  writeWalJson(walPath, walEntry);

  return {
    laneId: effectiveLaneId,
    branch: effectiveBranch,
    worktreePath: effectiveWorktreePath,
    baseCommit,
    walPath,
    createdAt,
  };
}

/**
 * Applies a unified Git diff to the given worktree after validating every touched path
 * stays strictly inside `worktreePath`. Returns the sorted list of touched relative paths.
 */
export function applyDiffToWorktree({ worktreePath, diffText } = {}) {
  if (!worktreePath || typeof worktreePath !== 'string') {
    throw new Error('worktreePath must be a non-empty string.');
  }
  const resolvedWorktree = path.resolve(worktreePath);
  if (!fs.existsSync(resolvedWorktree) || !fs.statSync(resolvedWorktree).isDirectory()) {
    throw new Error(`Worktree directory does not exist: "${resolvedWorktree}"`);
  }
  if (typeof diffText !== 'string' || diffText.trim().length === 0) {
    return [];
  }

  const touchedFiles = extractDiffHeaderPaths(diffText);
  if (touchedFiles.length === 0) {
    throw new Error('Diff does not contain any recognizable file headers.');
  }
  for (const relPath of touchedFiles) {
    assertPathWithinWorktree(resolvedWorktree, relPath);
  }

  const payload = diffText.endsWith('\n') ? diffText : `${diffText}\n`;
  runGit(resolvedWorktree, ['apply', '--whitespace=nowarn', '-'], { input: payload });
  return touchedFiles;
}

/**
 * Applies structured file edits inside a shadow worktree while rejecting path traversal.
 */
export function applyEditsToWorktree({ worktreePath, edits } = {}) {
  if (!worktreePath || typeof worktreePath !== 'string') {
    throw new Error('worktreePath must be a non-empty string.');
  }
  if (!Array.isArray(edits) || edits.length === 0) {
    return [];
  }
  const resolvedWorktree = path.resolve(worktreePath);
  const touched = new Set();

  for (const edit of edits) {
    if (!edit || typeof edit !== 'object' || typeof edit.path !== 'string') {
      throw new Error('Each edit must be an object with a string "path" field.');
    }
    const { normalizedRel, target } = assertPathWithinWorktree(resolvedWorktree, edit.path);
    const action = edit.action ?? 'write';
    if (action === 'delete') {
      if (fs.existsSync(target) || isSymlink(target)) {
        fs.rmSync(target, { force: true });
      }
    } else if (action === 'write') {
      if (typeof edit.content !== 'string') {
        throw new Error(`Edit for "${normalizedRel}" must include string "content".`);
      }
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, edit.content, 'utf8');
    } else {
      throw new Error(`Unsupported edit action "${action}" for "${normalizedRel}".`);
    }
    touched.add(normalizedRel);
  }

  return [...touched].sort();
}

/**
 * Returns the full unified Git diff of a worktree against HEAD, including untracked files
 * via `git add -N` so new files appear cleanly as patch additions.
 */
export function getWorktreeDiff(worktreePath) {
  if (!worktreePath || typeof worktreePath !== 'string') {
    throw new Error('worktreePath must be a non-empty string.');
  }
  const resolvedWorktree = path.resolve(worktreePath);
  const untracked = runGit(resolvedWorktree, ['ls-files', '--others', '--exclude-standard', '-z']);
  const untrackedFiles = untracked.split('\0').filter(Boolean);
  if (untrackedFiles.length > 0) {
    runGit(resolvedWorktree, ['add', '-N', '--', ...untrackedFiles]);
  }
  return runGit(resolvedWorktree, ['diff', 'HEAD']);
}

/**
 * Detects file-level overlaps across parallel swarm lanes.
 */
export function detectLaneConflicts(lanes = []) {
  if (!Array.isArray(lanes)) {
    throw new Error('lanes must be an array.');
  }
  const fileToLanes = new Map();
  for (const lane of lanes) {
    if (!lane || typeof lane.laneId !== 'string') continue;
    const files = Array.isArray(lane.files) ? lane.files : [];
    for (const rawFile of files) {
      if (typeof rawFile !== 'string' || rawFile.length === 0) continue;
      const normalized = rawFile.replace(/\\/g, '/').replace(/^\.\//, '');
      let set = fileToLanes.get(normalized);
      if (!set) {
        set = new Set();
        fileToLanes.set(normalized, set);
      }
      set.add(lane.laneId);
    }
  }

  const conflicts = [];
  for (const [file, laneSet] of fileToLanes.entries()) {
    if (laneSet.size > 1) {
      conflicts.push({
        file,
        lanes: [...laneSet].sort(),
      });
    }
  }
  conflicts.sort((a, b) => a.file.localeCompare(b.file));

  return {
    hasConflicts: conflicts.length > 0,
    conflicts,
  };
}

/**
 * Removes a shadow Git worktree, deletes its temporary branch, prunes stale worktrees,
 * and marks the corresponding WAL entry as rolled back.
 */
export function rollbackShadowWorktree({ repoRoot, worktreePath, branch, branchName, walPath } = {}) {
  const startMs = Date.now();
  const effectiveBranch = branch ?? branchName ?? null;
  const resolvedRepo = repoRoot ? path.resolve(repoRoot) : null;
  const resolvedWorktree = worktreePath ? path.resolve(worktreePath) : null;

  if (resolvedRepo && fs.existsSync(resolvedRepo) && resolvedWorktree) {
    tryGit(resolvedRepo, ['worktree', 'remove', '--force', resolvedWorktree]);
  }

  if (resolvedWorktree && fs.existsSync(resolvedWorktree)) {
    fs.rmSync(resolvedWorktree, { recursive: true, force: true });
  }

  if (resolvedRepo && fs.existsSync(resolvedRepo)) {
    tryGit(resolvedRepo, ['worktree', 'prune']);
    if (effectiveBranch) {
      try {
        validateBranchName(effectiveBranch);
        tryGit(resolvedRepo, ['branch', '-D', effectiveBranch]);
      } catch {
        // Ignore invalid/missing branch cleanup errors during rollback.
      }
    }
  }

  if (walPath && fs.existsSync(walPath)) {
    try {
      const existing = JSON.parse(fs.readFileSync(walPath, 'utf8'));
      const now = new Date().toISOString();
      writeWalJson(walPath, {
        ...existing,
        status: 'rolled_back',
        rolledBackAt: now,
        updatedAt: now,
      });
    } catch {
      // Leave unreadable WAL files untouched rather than failing cleanup.
    }
  }

  return {
    rolledBack: true,
    durationMs: Date.now() - startMs,
  };
}

export const removeShadowWorktree = rollbackShadowWorktree;

/**
 * Extracts added lines grouped by relative file path from a unified diff for AST policy checks.
 */
export function extractAddedLinesByFile(diffText) {
  const byFile = new Map();
  if (typeof diffText !== 'string' || diffText.length === 0) {
    return byFile;
  }
  let currentFile = null;
  const lines = diffText.split(/\r?\n/);

  for (const line of lines) {
    if (line.startsWith('+++ ')) {
      const candidate = stripDiffPrefix(line.slice(4));
      currentFile = candidate ? candidate.replace(/\\/g, '/') : null;
      if (currentFile && !byFile.has(currentFile)) {
        byFile.set(currentFile, []);
      }
    } else if (line.startsWith('+') && !line.startsWith('+++ ')) {
      const targetFile = currentFile ?? 'patch.diff';
      let list = byFile.get(targetFile);
      if (!list) {
        list = [];
        byFile.set(targetFile, list);
      }
      list.push(line.slice(1));
    }
  }

  return byFile;
}
