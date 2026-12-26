import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_SAFE_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
export const DEFAULT_ULIMITS = Object.freeze({
  coreBlocks: 0,
  noFile: 512,
  fileSizeBlocks: 65536, // 32 MiB (512-byte blocks)
});

/**
 * Discovers minimal read-only system toolchain directories for mounting inside a Linux sandbox.
 * Carefully mounts only the Node runtime prefix (e.g. `/opt/nvm`), never `/opt` wholesale,
 * so host directories like `/opt/antigravity/tokens` are never exposed.
 */
export function getToolchainDirs() {
  const dirs = [];
  for (const candidate of ['/usr', '/lib', '/lib64', '/bin', '/sbin']) {
    try {
      const stat = fs.lstatSync(candidate);
      if (stat.isDirectory() && !stat.isSymbolicLink()) {
        dirs.push(candidate);
      }
    } catch {
      // Directory absent on this distro.
    }
  }

  // If Node runs outside /usr (e.g. /opt/nvm/current/bin/node), expose only its version manager/prefix root.
  const execPath = process.execPath;
  if (execPath && !execPath.startsWith('/usr/') && !execPath.startsWith('/bin/')) {
    const parts = path.resolve(execPath).split(path.sep).filter(Boolean);
    if (parts.length >= 2) {
      const prefix = parts[0] === 'opt' ? `/${parts[0]}/${parts[1]}` : `/${parts[0]}`;
      if (prefix !== '/opt/antigravity' && fs.existsSync(prefix)) {
        dirs.push(prefix);
      }
    }
  }
  return dirs;
}

/**
 * Returns the external Node prefix directory if Node lives outside `/usr` and `/bin`.
 */
export function getExternalNodePrefix() {
  const execPath = process.execPath;
  if (!execPath || execPath.startsWith('/usr/') || execPath.startsWith('/bin/')) {
    return '';
  }
  const parts = path.resolve(execPath).split(path.sep).filter(Boolean);
  if (parts.length >= 2) {
    const prefix = parts[0] === 'opt' ? `/${parts[0]}/${parts[1]}` : `/${parts[0]}`;
    if (prefix !== '/opt/antigravity' && fs.existsSync(prefix)) {
      return prefix;
    }
  }
  return '';
}

/**
 * Builds a minimal, secret-stripped environment object. Never inherits `process.env`.
 */
export function buildSafeEnv({
  homeDir,
  tmpDir,
  proxyUrl = '',
  envAllow = {},
  extraPathDirs = [],
} = {}) {
  const isWin = process.platform === 'win32';
  const sysRoot = isWin ? (process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows') : '';
  const defaultPathParts = isWin
    ? [path.dirname(process.execPath), path.join(sysRoot, 'System32'), sysRoot]
    : DEFAULT_SAFE_PATH.split(':');
  const pathParts = [];
  const seen = new Set();
  for (const p of [...extraPathDirs, ...defaultPathParts]) {
    if (p && !seen.has(p)) {
      seen.add(p);
      pathParts.push(p);
    }
  }

  const env = {
    PATH: pathParts.join(path.delimiter),
    LANG: 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
    HOME: homeDir || (isWin ? tmpDir || process.cwd() : '/tmp'),
    TMPDIR: tmpDir || '/tmp',
    TEMP: tmpDir || '/tmp',
    TMP: tmpDir || '/tmp',
  };
  if (isWin) {
    env.SystemRoot = sysRoot;
    env.WINDIR = sysRoot;
    env.COMSPEC = process.env.COMSPEC || path.join(sysRoot, 'System32', 'cmd.exe');
    env.PATHEXT = process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD';
    env.USERPROFILE = env.HOME;
  }

  if (proxyUrl) {
    env.HTTP_PROXY = proxyUrl;
    env.HTTPS_PROXY = proxyUrl;
    env.http_proxy = proxyUrl;
    env.https_proxy = proxyUrl;
    env.ALL_PROXY = proxyUrl;
    env.all_proxy = proxyUrl;
    env.NO_PROXY = '';
    env.no_proxy = '';
  }

  if (envAllow && typeof envAllow === 'object') {
    for (const [k, v] of Object.entries(envAllow)) {
      if (v === undefined || v === null) continue;
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) continue;
      env[k] = String(v);
    }
  }

  return env;
}

/**
 * Formats a safe environment object as `env -i KEY=VALUE ...` argv prefix.
 */
export function buildEnvPrefixArgs(safeEnv) {
  const args = ['-i'];
  for (const [k, v] of Object.entries(safeEnv || {})) {
    if (v === undefined || v === null) continue;
    args.push(`${k}=${String(v)}`);
  }
  return args;
}

/**
 * Builds the `ulimit` shell preamble snippet enforcing basic resource caps.
 */
function buildUlimitPreamble(ulimits = DEFAULT_ULIMITS) {
  const c = Number.isInteger(ulimits?.coreBlocks) ? ulimits.coreBlocks : DEFAULT_ULIMITS.coreBlocks;
  const n = Number.isInteger(ulimits?.noFile) ? ulimits.noFile : DEFAULT_ULIMITS.noFile;
  const f = Number.isInteger(ulimits?.fileSizeBlocks) ? ulimits.fileSizeBlocks : DEFAULT_ULIMITS.fileSizeBlocks;
  return `ulimit -c ${c} -n ${n} -f ${f} 2>/dev/null || true`;
}

/**
 * Builds Bubblewrap (`bwrap`) argv isolating user/pid/ipc/uts/net namespaces,
 * read-only rootfs toolchain mounts, masked HOME/tmpfs, RW worktree bind, and `env -i`.
 */
export function buildBwrapArgs({
  worktreePath,
  homeDir,
  tmpDir,
  proxySocketDir = '',
  command,
  args = [],
  safeEnv = {},
  ulimits = DEFAULT_ULIMITS,
  isolateNet = true,
}) {
  const bwrapArgs = [
    '--unshare-user',
    '--unshare-ipc',
    '--unshare-pid',
    '--unshare-uts',
    '--unshare-cgroup-try',
    '--die-with-parent',
    '--new-session',
  ];
  if (isolateNet) {
    bwrapArgs.push('--unshare-net');
  }

  for (const dir of ['/usr', '/lib', '/lib64', '/bin', '/sbin']) {
    try {
      const stat = fs.lstatSync(dir);
      if (stat.isSymbolicLink()) {
        bwrapArgs.push('--symlink', fs.readlinkSync(dir), dir);
      } else if (stat.isDirectory()) {
        bwrapArgs.push('--ro-bind', dir, dir);
      }
    } catch {
      // Absent on this host.
    }
  }

  const nodePrefix = getExternalNodePrefix();
  if (nodePrefix) {
    bwrapArgs.push('--ro-bind', nodePrefix, nodePrefix);
  }

  for (const etcFile of ['/etc/ld.so.cache', '/etc/ld.so.conf', '/etc/nsswitch.conf', '/etc/localtime']) {
    if (fs.existsSync(etcFile)) {
      bwrapArgs.push('--ro-bind', etcFile, etcFile);
    }
  }
  for (const etcDir of ['/etc/ssl/certs', '/etc/alternatives']) {
    if (fs.existsSync(etcDir)) {
      bwrapArgs.push('--ro-bind', etcDir, etcDir);
    }
  }

  bwrapArgs.push('--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--tmpfs', '/var/tmp');

  if (homeDir) {
    bwrapArgs.push('--bind', homeDir, homeDir);
  }
  if (tmpDir) {
    bwrapArgs.push('--bind', tmpDir, tmpDir);
  }
  if (proxySocketDir) {
    bwrapArgs.push('--bind', proxySocketDir, proxySocketDir);
  }

  bwrapArgs.push('--bind', worktreePath, worktreePath);
  bwrapArgs.push('--chdir', worktreePath);
  bwrapArgs.push('--clearenv');

  for (const [k, v] of Object.entries(safeEnv || {})) {
    if (v === undefined || v === null) continue;
    bwrapArgs.push('--setenv', k, String(v));
  }

  const preamble = buildUlimitPreamble(ulimits);
  bwrapArgs.push('/bin/sh', '-c', `${preamble}; exec "$@"`, '--', command, ...args);
  return bwrapArgs;
}

// Parameterized POSIX sh bootstrap for unshare chroot minimal rootfs isolation.
// Zero user-controlled strings are interpolated into this script; all paths arrive via positional args.
const UNSHARE_BOOTSTRAP_SCRIPT = [
  'set -eu',
  'ROOT="$1"; WT="$2"; HOME_D="$3"; TMP_D="$4"; SOCK_D="$5"; NODE_PREFIX="$6"; ULIM_C="$7"; ULIM_N="$8"; ULIM_F="$9"',
  'shift 9',
  'mount --make-rprivate / 2>/dev/null || true',
  'mount -t tmpfs tmpfs "$ROOT"',
  'for d in usr lib lib64 bin sbin etc proc dev tmp var var/tmp; do mkdir -p "$ROOT/$d"; done',
  'mount -t tmpfs tmpfs "$ROOT/tmp"',
  'mount -t tmpfs tmpfs "$ROOT/var/tmp"',
  'mkdir -p "$ROOT$WT" "$ROOT$HOME_D" "$ROOT$TMP_D"',
  'for d in /usr /lib /lib64 /bin /sbin; do',
  '  if [ -L "$d" ]; then',
  '    rmdir "$ROOT$d" 2>/dev/null || true',
  '    ln -s "$(readlink "$d")" "$ROOT$d"',
  '  elif [ -d "$d" ]; then',
  '    mount --rbind "$d" "$ROOT$d"',
  '    mount -o remount,rbind,ro "$ROOT$d" 2>/dev/null || mount -o remount,ro,bind "$ROOT$d" 2>/dev/null || true',
  '  fi',
  'done',
  'if [ -n "$NODE_PREFIX" ] && [ -d "$NODE_PREFIX" ]; then',
  '  mkdir -p "$ROOT$NODE_PREFIX"',
  '  mount --rbind "$NODE_PREFIX" "$ROOT$NODE_PREFIX"',
  '  mount -o remount,rbind,ro "$ROOT$NODE_PREFIX" 2>/dev/null || mount -o remount,ro,bind "$ROOT$NODE_PREFIX" 2>/dev/null || true',
  'fi',
  'for f in ld.so.cache ld.so.conf nsswitch.conf localtime; do',
  '  if [ -f "/etc/$f" ]; then',
  '    touch "$ROOT/etc/$f"',
  '    mount --rbind "/etc/$f" "$ROOT/etc/$f"',
  '    mount -o remount,rbind,ro "$ROOT/etc/$f" 2>/dev/null || mount -o remount,ro,bind "$ROOT/etc/$f" 2>/dev/null || true',
  '  fi',
  'done',
  'for d in /etc/ssl/certs /etc/alternatives; do',
  '  if [ -d "$d" ]; then',
  '    mkdir -p "$ROOT$d"',
  '    mount --rbind "$d" "$ROOT$d"',
  '    mount -o remount,rbind,ro "$ROOT$d" 2>/dev/null || mount -o remount,ro,bind "$ROOT$d" 2>/dev/null || true',
  '  fi',
  'done',
  'mount -t proc proc "$ROOT/proc" 2>/dev/null || mount --rbind /proc "$ROOT/proc"',
  'for dev in null zero urandom random; do',
  '  if [ -e "/dev/$dev" ]; then',
  '    touch "$ROOT/dev/$dev"',
  '    mount --rbind "/dev/$dev" "$ROOT/dev/$dev"',
  '  fi',
  'done',
  'ln -s /proc/self/fd "$ROOT/dev/fd"',
  'ln -s /proc/self/fd/0 "$ROOT/dev/stdin"',
  'ln -s /proc/self/fd/1 "$ROOT/dev/stdout"',
  'ln -s /proc/self/fd/2 "$ROOT/dev/stderr"',
  'mount --rbind "$WT" "$ROOT$WT"',
  'mount --rbind "$HOME_D" "$ROOT$HOME_D"',
  'mount --rbind "$TMP_D" "$ROOT$TMP_D"',
  'if [ -n "$SOCK_D" ] && [ -d "$SOCK_D" ]; then',
  '  mkdir -p "$ROOT$SOCK_D"',
  '  mount --rbind "$SOCK_D" "$ROOT$SOCK_D"',
  'fi',
  'if [ -x /usr/sbin/ip ]; then /usr/sbin/ip link set lo up 2>/dev/null || true; fi',
  'ulimit -c "$ULIM_C" -n "$ULIM_N" -f "$ULIM_F" 2>/dev/null || true',
  'exec chroot "$ROOT" /bin/sh -c \'cd "$1" && shift && exec "$@"\' -- "$WT" "$@"',
].join('\n');

/**
 * Builds `unshare` argv wrapping minimal read-only rootfs (excluding `/etc/shadow`, `/etc/resolv.conf`,
 * host `$HOME`, and host `/opt/antigravity/tokens`), RW bind ONLY on `worktreePath`, `homeDir`, `tmpDir`,
 * optional AF_UNIX proxy socket dir, user/mount/pid/net namespaces, and ulimits.
 */
export function buildUnshareArgs({
  worktreePath,
  sandboxRoot,
  homeDir,
  tmpDir,
  proxySocketDir = '',
  command,
  args = [],
  isolateNet = true,
  ulimits = DEFAULT_ULIMITS,
}) {
  const flags = ['-U', '-r', '-m', '-p', '-f'];
  if (isolateNet) flags.push('-n');
  flags.push('--mount-proc');

  const nodePrefix = getExternalNodePrefix();
  const c = String(Number.isInteger(ulimits?.coreBlocks) ? ulimits.coreBlocks : DEFAULT_ULIMITS.coreBlocks);
  const n = String(Number.isInteger(ulimits?.noFile) ? ulimits.noFile : DEFAULT_ULIMITS.noFile);
  const f = String(Number.isInteger(ulimits?.fileSizeBlocks) ? ulimits.fileSizeBlocks : DEFAULT_ULIMITS.fileSizeBlocks);

  return [
    ...flags,
    '/bin/sh',
    '-c',
    UNSHARE_BOOTSTRAP_SCRIPT,
    '--',
    sandboxRoot,
    worktreePath,
    homeDir,
    tmpDir,
    proxySocketDir || '',
    nodePrefix,
    c,
    n,
    f,
    command,
    ...args,
  ];
}
