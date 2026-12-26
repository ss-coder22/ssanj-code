import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const PROBE_TIMEOUT_MS = 2500;

/**
 * Checks whether an executable exists on PATH or at standard system locations.
 * @param {string} binaryName
 * @returns {string | null}
 */
export function findExecutable(binaryName) {
  const pathDirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const fallbackDirs =
    process.platform === 'win32'
      ? []
      : ['/usr/bin', '/bin', '/usr/sbin', '/sbin', '/usr/local/bin', '/opt/homebrew/bin'];
  const seen = new Set();

  for (const dir of [...pathDirs, ...fallbackDirs]) {
    if (seen.has(dir)) continue;
    seen.add(dir);
    const candidate = path.join(dir, binaryName);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      const stat = fs.statSync(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // Keep scanning.
    }
  }
  return null;
}

/**
 * Runs a safe short-lived probe command and returns structured result.
 * @param {string} cmd
 * @param {string[]} args
 */
function runProbe(cmd, args) {
  try {
    const res = spawnSync(cmd, args, {
      encoding: 'utf8',
      timeout: PROBE_TIMEOUT_MS,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH || '/usr/bin:/bin:/usr/sbin:/sbin' },
    });
    return {
      ok: !res.error && res.status === 0,
      status: res.status,
      stderr: (res.stderr || '').trim(),
      error: res.error ? String(res.error.message || res.error) : '',
    };
  } catch (err) {
    return {
      ok: false,
      status: null,
      stderr: '',
      error: String(err && err.message ? err.message : err),
    };
  }
}

/**
 * Probes detailed Linux namespace capabilities (internal helper used by runner/probe).
 * Never throws and never claims isolation that failed to execute.
 */
export function probeLinuxDetails() {
  const unsharePath = findExecutable('unshare');
  const bwrapPath = findExecutable('bwrap');
  const unshareAvailable = Boolean(unsharePath);
  const bwrapAvailable = Boolean(bwrapPath);
  let userNamespacesAllowed = false;
  let fullNamespacesAllowed = false;
  let bwrapUsable = false;
  const notes = [];

  if (unshareAvailable) {
    const userProbe = runProbe(unsharePath, ['-U', '-r', 'true']);
    if (userProbe.ok) {
      userNamespacesAllowed = true;
      const fullProbe = runProbe(unsharePath, ['-U', '-r', '-m', '-p', '-f', '-n', '--mount-proc', 'true']);
      if (fullProbe.ok) {
        // Also verify unprivileged tmpfs + rbind mount succeeds (catches WSL2/AppArmor mount exit 32).
        let mountProbeDir = '';
        let mountProbe = { ok: false, status: null, stderr: '', error: '' };
        try {
          mountProbeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-probe-'));
          mountProbe = runProbe(unsharePath, [
            '-U', '-r', '-m', '-p', '-f', '-n', '--mount-proc',
            '/bin/sh', '-c',
            'set -eu; R="$1"; mount --make-rprivate / 2>/dev/null || true; mount -t tmpfs tmpfs "$R"; mkdir -p "$R/usr"; mount --rbind /usr "$R/usr"',
            '--', mountProbeDir,
          ]);
        } catch (err) {
          mountProbe = { ok: false, status: null, stderr: '', error: String(err && err.message ? err.message : err) };
        } finally {
          if (mountProbeDir) {
            try { fs.rmSync(mountProbeDir, { recursive: true, force: true }); } catch {}
          }
        }
        if (mountProbe.ok) {
          fullNamespacesAllowed = true;
          notes.push('Linux unprivileged user, mount, pid, and net namespaces (plus tmpfs/rbind) succeeded via unshare.');
        } else {
          notes.push(
            `User/mount/pid/net namespaces succeeded, but tmpfs/rbind mount probe failed (${mountProbe.stderr || mountProbe.error || `exit ${mountProbe.status}`}).`
          );
        }
      } else {
        notes.push(
          `User namespaces succeeded, but full mount/pid/net namespace probe failed (${fullProbe.stderr || fullProbe.error || `exit ${fullProbe.status}`}).`
        );
      }
    } else {
      notes.push(
        `Unprivileged user namespaces blocked by host kernel/container (${userProbe.stderr || userProbe.error || `exit ${userProbe.status}`}).`
      );
    }
  } else {
    notes.push('`unshare` binary not found in PATH or standard system directories.');
  }

  if (bwrapAvailable) {
    const bwrapProbe = runProbe(bwrapPath, ['--ro-bind', '/', '/', '--unshare-all', '--proc', '/proc', '--dev', '/dev', 'true']);
    if (bwrapProbe.ok) {
      bwrapUsable = true;
      userNamespacesAllowed = true;
      notes.push('Bubblewrap (bwrap) full namespace probe succeeded.');
    } else {
      notes.push(
        `Bubblewrap (bwrap) is installed but probe failed (${bwrapProbe.stderr || bwrapProbe.error || `exit ${bwrapProbe.status}`}).`
      );
    }
  } else {
    notes.push('Bubblewrap (`bwrap`) not installed; will use `unshare` if namespaces are permitted.');
  }

  return {
    unsharePath,
    bwrapPath,
    unshareAvailable,
    bwrapAvailable,
    bwrapUsable,
    userNamespacesAllowed,
    fullNamespacesAllowed,
    notes,
  };
}

/**
 * Probes OS-level sandboxing capabilities honestly on the current host.
 * Returns `{ platform, mode: 'strict' | 'degraded', unshareAvailable, userNamespacesAllowed, bwrapAvailable, seatbeltAvailable, notes }`.
 */
export function probeSandboxCapabilities() {
  const platform = process.platform;
  const notes = [];
  let mode = 'degraded';
  let unshareAvailable = false;
  let userNamespacesAllowed = false;
  let bwrapAvailable = false;
  let seatbeltAvailable = false;
  let isWsl2 = false;

  if (platform === 'linux') {
    if (Boolean(process.env.WSL_DISTRO_NAME) || Boolean(process.env.WSL_INTEROP)) {
      isWsl2 = true;
    } else {
      try {
        const procVersion = fs.readFileSync('/proc/version', 'utf8');
        if (/microsoft|wsl/i.test(procVersion)) isWsl2 = true;
      } catch {
        // /proc/version unavailable
      }
    }
    const details = probeLinuxDetails();
    unshareAvailable = details.unshareAvailable;
    userNamespacesAllowed = details.userNamespacesAllowed;
    bwrapAvailable = details.bwrapAvailable;
    if (isWsl2) {
      const distro = process.env.WSL_DISTRO_NAME ? ` (${process.env.WSL_DISTRO_NAME})` : '';
      notes.push(`Running inside WSL2 Linux environment${distro}; kernel namespaces follow the WSL2 kernel configuration.`);
    }
    notes.push(...details.notes);

    if (details.bwrapUsable || (details.unshareAvailable && details.userNamespacesAllowed && details.fullNamespacesAllowed)) {
      mode = 'strict';
    } else {
      mode = 'degraded';
      notes.push(
        'Operating in degraded mode: host environment does not permit full kernel namespace isolation. Env stripping, restricted cwd/HOME, AST gate, and HTTP/CONNECT egress proxy remain active; pass requireStrict: true to fail closed.'
      );
    }
  } else if (platform === 'darwin') {
    const seatbeltPath = findExecutable('sandbox-exec');
    seatbeltAvailable = Boolean(seatbeltPath);
    if (seatbeltAvailable) {
      // Verify sandbox-exec actually accepts a minimal SBPL profile under current macOS policies.
      const sbProbe = runProbe(seatbeltPath, ['-p', '(version 1)(allow default)', 'true']);
      if (sbProbe.ok) {
        mode = 'strict';
        notes.push('macOS Seatbelt (`sandbox-exec`) is available and passed profile probe.');
      } else {
        mode = 'degraded';
        seatbeltAvailable = false;
        notes.push(
          `macOS \`sandbox-exec\` exists but probe failed (${sbProbe.stderr || sbProbe.error || `exit ${sbProbe.status}`}). Operating in degraded mode.`
        );
      }
    } else {
      mode = 'degraded';
      notes.push('macOS `sandbox-exec` not found. Operating in degraded mode.');
    }
  } else if (platform === 'win32') {
    mode = 'degraded';
    notes.push(
      'Native Windows kernel namespace isolation is not directly probed; use generateWindowsPolicy() to launch via WSL2, AppContainer, and Job Objects. Operating in degraded mode.'
    );
  } else {
    mode = 'degraded';
    notes.push(`Unsupported platform "${platform}" for kernel sandbox probes. Operating in degraded mode.`);
  }

  return {
    platform,
    mode,
    isWsl2,
    unshareAvailable,
    userNamespacesAllowed,
    bwrapAvailable,
    seatbeltAvailable,
    notes,
  };
}
