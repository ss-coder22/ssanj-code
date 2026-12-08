// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Plane 2 — Execution Plane: Pluggable SandboxProvider Interface
// Active Default: LocalWorktreeDockerProvider | Cloud Adapter Stub: FirecrackerCloudProvider

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";

/**
 * Pluggable SandboxProvider contract:
 *   create(opts)
 *   exec(sandboxId, cmd, opts)
 *   snapshot(sandboxId, stepNumber, label)
 *   restore(sandboxId, toStep)
 *   applyPatch(sandboxId, relPath, content, opts)
 *   exportPatch(sandboxId)
 *   startPreview(sandboxId, opts)
 *   attachPty(sandboxId, opts)
 *   destroy(sandboxId, reason)
 */
export class LocalWorktreeDockerProvider {
  constructor({ txEngine, egressProxy = null, dockerSandbox = false, dockerImage = "node:22-alpine", sanitizeEnvFn = null }) {
    this.kind = "local_worktree_docker";
    this.txEngine = txEngine;
    this.egressProxy = egressProxy;
    this.dockerSandbox = Boolean(dockerSandbox);
    this.dockerImage = dockerImage || "node:22-alpine";
    this.sanitizeEnvFn = sanitizeEnvFn;
    this.ptySessions = new Map();
  }

  async create({ taskSlug = "task", baseBranch = null, role = "dev", mode = "guided", ownedPaths = [] } = {}) {
    const started = this.txEngine.txBegin({ taskSlug, baseBranch, role, mode, ownedPaths });
    return {
      sandboxId: started.txId,
      provider: this.kind,
      worktreePath: started.worktreePath,
      baseBranch: started.baseBranch,
      baseTreeHash: started.baseTreeHash,
      status: started.status,
    };
  }

  async exec(sandboxId, command, { timeoutMs = 30000, envOverrides = {} } = {}) {
    const tx = this.txEngine.getTx(sandboxId);
    const cwd = tx.worktreePath;
    const baseEnv = this.sanitizeEnvFn ? this.sanitizeEnvFn(process.env) : { PATH: process.env.PATH || "" };
    const proxyEnv = this.egressProxy ? this.egressProxy.getEnvOverrides() : {};
    const finalEnv = { ...baseEnv, ...proxyEnv, ...envOverrides };

    if (this.dockerSandbox) {
      const res = spawnSync(
        "docker",
        [
          "run",
          "--rm",
          "--network=none",
          "--cap-drop=ALL",
          "--read-only",
          "--tmpfs",
          "/tmp",
          "-v",
          `${cwd}:/workspace`,
          "-w",
          "/workspace",
          this.dockerImage,
          "sh",
          "-c",
          command,
        ],
        { cwd, env: finalEnv, encoding: "utf8", timeout: timeoutMs },
      );
      return {
        code: res.status ?? 1,
        stdout: String(res.stdout || ""),
        stderr: String(res.stderr || ""),
        timedOut: Boolean(res.error && res.error.code === "ETIMEDOUT"),
      };
    }

    const isWin = process.platform === "win32";
    const res = spawnSync(isWin ? "cmd.exe" : "/bin/sh", [isWin ? "/c" : "-c", command], {
      cwd,
      env: finalEnv,
      encoding: "utf8",
      timeout: timeoutMs,
    });
    return {
      code: res.status ?? 1,
      stdout: String(res.stdout || ""),
      stderr: String(res.stderr || ""),
      timedOut: Boolean(res.error && res.error.code === "ETIMEDOUT"),
    };
  }

  async snapshot(sandboxId, stepNumber, label = "snapshot") {
    return this.txEngine.txCheckpoint({ txId: sandboxId, stepNumber, label });
  }

  async restore(sandboxId, toStep) {
    return this.txEngine.txRewind({ txId: sandboxId, toStep });
  }

  async applyPatch(sandboxId, relPath, content, opts = {}) {
    return this.txEngine.txWriteShadowFile(sandboxId, relPath, content, opts);
  }

  async exportPatch(sandboxId) {
    return this.txEngine.txDiff({ txId: sandboxId });
  }

  async startPreview(sandboxId, opts = {}) {
    return this.txEngine.startEphemeralPreview(sandboxId, opts);
  }

  /**
   * Pure-Node interactive shell attach (zero native C++ node-pty addons so builds stay
   * clean on Windows ARM64, macOS, and Linux). Supports write(), resize(), detach().
   */
  attachPty(sandboxId, { cwdOverride = null, onData = () => {}, onExit = () => {} } = {}) {
    const cwd = cwdOverride && fs.existsSync(cwdOverride)
      ? cwdOverride
      : sandboxId
        ? this.txEngine.getTx(sandboxId).worktreePath
        : this.txEngine.workspaceRoot;

    const ptyId = `pty-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
    const isWin = process.platform === "win32";
    const shellBin = isWin ? "powershell.exe" : fs.existsSync("/bin/bash") ? "/bin/bash" : "/bin/sh";
    const shellArgs = isWin ? ["-NoLogo"] : ["-i"];

    const proxyEnv = this.egressProxy ? this.egressProxy.getEnvOverrides() : {};
    const child = spawn(shellBin, shellArgs, {
      cwd,
      env: {
        PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
        HOME: process.env.HOME || process.env.USERPROFILE || cwd,
        TERM: "xterm-256color",
        PS1: "ssanj-sandbox$ ",
        ...proxyEnv,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

    child.stdout?.on("data", (chunk) => onData(chunk.toString("utf8")));
    child.stderr?.on("data", (chunk) => onData(chunk.toString("utf8")));
    child.on("close", (code) => {
      this.ptySessions.delete(ptyId);
      onExit(code ?? 0);
    });

    const handle = {
      ptyId,
      sandboxId,
      cwd,
      cols: 100,
      rows: 28,
      write: (data) => {
        if (child.stdin && !child.stdin.destroyed) {
          child.stdin.write(String(data));
        }
      },
      resize: (cols, rows) => {
        handle.cols = Math.max(20, Number(cols) || 100);
        handle.rows = Math.max(8, Number(rows) || 28);
      },
      detach: () => {
        try {
          child.kill();
        } catch {}
        this.ptySessions.delete(ptyId);
      },
    };
    this.ptySessions.set(ptyId, handle);
    return handle;
  }

  getPty(ptyId) {
    return this.ptySessions.get(ptyId) || null;
  }

  async destroy(sandboxId, reason = "sandbox_destroyed") {
    for (const [id, pty] of this.ptySessions.entries()) {
      if (pty.sandboxId === sandboxId) {
        pty.detach();
        this.ptySessions.delete(id);
      }
    }
    return this.txEngine.txRollback({ txId: sandboxId, reason });
  }
}

/**
 * Cleanly typed Cloud Firecracker MicroVM Adapter Stub (E2B / Fly Machines / Self-Hosted KVM).
 * Activates when SANDBOX_BACKEND=firecracker_cloud and FIRECRACKER_API_URL is configured.
 */
export class FirecrackerCloudProvider {
  constructor(options = {}) {
    this.kind = "firecracker_cloud";
    this.apiUrl = String(options.apiUrl || process.env.FIRECRACKER_API_URL || "").replace(/\/+$/, "");
    this.apiToken = String(options.apiToken || process.env.FIRECRACKER_API_TOKEN || "");
  }

  _requireConfigured() {
    if (!this.apiUrl) {
      throw new Error(
        "FirecrackerCloudProvider requires FIRECRACKER_API_URL (e.g. E2B, Fly Machines, or self-hosted KVM gateway).",
      );
    }
  }

  async _rpc(endpoint, payload = {}) {
    this._requireConfigured();
    const res = await fetch(`${this.apiUrl}${endpoint}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.apiToken ? { Authorization: `Bearer ${this.apiToken}` } : {}),
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`Firecracker API ${endpoint} failed with HTTP ${res.status}`);
    return res.json();
  }

  async create(opts = {}) {
    return this._rpc("/v1/sandboxes", opts);
  }
  async exec(sandboxId, command, opts = {}) {
    return this._rpc(`/v1/sandboxes/${encodeURIComponent(sandboxId)}/exec`, { command, ...opts });
  }
  async snapshot(sandboxId, stepNumber, label) {
    return this._rpc(`/v1/sandboxes/${encodeURIComponent(sandboxId)}/snapshot`, { stepNumber, label });
  }
  async restore(sandboxId, toStep) {
    return this._rpc(`/v1/sandboxes/${encodeURIComponent(sandboxId)}/restore`, { toStep });
  }
  async applyPatch(sandboxId, relPath, content, opts = {}) {
    return this._rpc(`/v1/sandboxes/${encodeURIComponent(sandboxId)}/patch`, { relPath, content, ...opts });
  }
  async exportPatch(sandboxId) {
    return this._rpc(`/v1/sandboxes/${encodeURIComponent(sandboxId)}/diff`, {});
  }
  async startPreview(sandboxId, opts = {}) {
    return this._rpc(`/v1/sandboxes/${encodeURIComponent(sandboxId)}/preview`, opts);
  }
  attachPty(sandboxId) {
    this._requireConfigured();
    return {
      ptyId: `fc-pty-${sandboxId}`,
      sandboxId,
      wsUrl: `${this.apiUrl.replace(/^http/, "ws")}/v1/sandboxes/${encodeURIComponent(sandboxId)}/pty`,
      write: () => {},
      resize: () => {},
      detach: () => {},
    };
  }
  async destroy(sandboxId, reason) {
    return this._rpc(`/v1/sandboxes/${encodeURIComponent(sandboxId)}/destroy`, { reason });
  }
}

export function createSandboxProvider(options = {}) {
  const backend = String(options.backend || process.env.SANDBOX_BACKEND || "local_worktree_docker")
    .trim()
    .toLowerCase();
  if (backend === "firecracker_cloud") {
    return new FirecrackerCloudProvider(options);
  }
  return new LocalWorktreeDockerProvider(options);
}
