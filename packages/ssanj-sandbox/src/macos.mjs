import path from 'node:path';

/**
 * Escapes a string literal for safe embedding in an Apple Seatbelt SBPL (.sb) profile.
 * @param {string} value
 * @returns {string}
 */
function escapeSbplString(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n\x00]/g, '');
}

/**
 * Strips characters that could break single-line SBPL comments.
 * @param {string} value
 * @returns {string}
 */
function sanitizeComment(value) {
  return String(value).replace(/[\r\n()]/g, ' ').trim();
}

/**
 * Generates a strict Apple Seatbelt (`.sb`) profile for macOS `sandbox-exec`.
 * - Denies all operations by default.
 * - Restricts file reads to the worktree, temp dir, and standard OS/toolchain paths.
 * - Explicitly denies credential directories (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, etc.).
 * - Restricts file writes strictly to the worktree, temp dir, and safe device nodes.
 * - Denies direct outbound network except the local loopback egress proxy port.
 */
export function generateSeatbeltProfile({
  worktreePath,
  allowHosts = [],
  proxyHost = '127.0.0.1',
  proxyPort = null,
  tempDir = '/private/tmp/ssanj-sandbox',
} = {}) {
  const resolvedWorktree = path.resolve(worktreePath || process.cwd());
  const escapedWorktree = escapeSbplString(resolvedWorktree);
  const escapedTemp = escapeSbplString(path.resolve(tempDir));
  const safeHost = proxyHost === '127.0.0.1' || proxyHost === 'localhost' ? proxyHost : '127.0.0.1';
  const proxyTarget =
    Number.isInteger(proxyPort) && proxyPort > 0 && proxyPort <= 65535
      ? `${safeHost}:${proxyPort}`
      : `${safeHost}:*`;

  const hostSummary = allowHosts.length > 0 ? allowHosts.map(sanitizeComment).join(', ') : '(none)';

  return [
    '(version 1)',
    ';; SSANJ Code v3.5.0 strict macOS Seatbelt profile',
    `;; Worktree (RW): ${sanitizeComment(resolvedWorktree)}`,
    `;; Egress proxy-enforced allowHosts: ${hostSummary}`,
    '(deny default)',
    '',
    ';; Minimal process execution and runtime inspection',
    '(allow process-exec)',
    '(allow process-fork)',
    '(allow signal (target self))',
    '(allow sysctl-read)',
    '(allow mach-lookup)',
    '',
    ';; Explicit deny on sensitive credential stores (defense in depth)',
    '(deny file-read*',
    '  (literal "/etc/shadow")',
    '  (literal "/private/etc/master.passwd")',
    '  (regex #"^/Users/[^/]+/(\\.ssh|\\.aws|\\.gnupg|\\.kube|\\.azure|\\.netrc|\\.npmrc|\\.pypirc|\\.git-credentials)(/|$)")',
    '  (regex #"^/private/var/root/(\\.ssh|\\.aws|\\.gnupg)(/|$)"))',
    '',
    ';; Read-only filesystem allowlist (worktree, sandbox temp, and OS/toolchain runtime)',
    '(allow file-read*',
    `  (subpath "${escapedWorktree}")`,
    `  (subpath "${escapedTemp}")`,
    '  (subpath "/usr/bin")',
    '  (subpath "/usr/lib")',
    '  (subpath "/usr/share")',
    '  (subpath "/bin")',
    '  (subpath "/sbin")',
    '  (subpath "/System/Library")',
    '  (subpath "/Library/Developer")',
    '  (subpath "/opt/homebrew")',
    '  (subpath "/usr/local")',
    '  (subpath "/private/var/db/dyld")',
    '  (subpath "/private/etc/ssl")',
    '  (literal "/private/etc/localtime")',
    '  (literal "/private/etc/protocols")',
    '  (literal "/private/etc/services")',
    '  (literal "/dev/null")',
    '  (literal "/dev/zero")',
    '  (literal "/dev/urandom")',
    '  (literal "/dev/random")',
    '  (subpath "/dev/fd"))',
    '',
    ';; Write allowlist restricted strictly to worktree and sandbox temp directory',
    '(allow file-write*',
    `  (subpath "${escapedWorktree}")`,
    `  (subpath "${escapedTemp}")`,
    '  (literal "/dev/null")',
    '  (literal "/dev/zero")',
    '  (literal "/dev/tty"))',
    '',
    ';; Deny all direct outbound network; route exclusively through local egress proxy',
    '(deny network*)',
    `(allow network-outbound (remote ip "${escapeSbplString(proxyTarget)}"))`,
    '',
  ].join('\n');
}

/**
 * Builds argv for macOS `sandbox-exec`.
 */
export function buildSeatbeltArgs({ profilePath, command, args = [] }) {
  return ['-f', profilePath, command, ...args];
}
