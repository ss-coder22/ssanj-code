// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Local Engine — Managed llama-server lifecycle, compute acceleration & OpenAI /v1 proxy.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";

const executable =
  process.platform === "win32" ? "llama-server.exe" : "llama-server";

export function binary(root) {
  const ssanjHome = path.resolve(
    process.env.SSANJ_HOME || path.join(os.homedir(), ".ssanj-local"),
  );
  const options = [
    process.env.SSANJ_LLAMA_SERVER,
    root ? path.join(root, "runtime", executable) : null,
    path.join(ssanjHome, "runtime", executable),
    path.join(os.homedir(), ".bitnet", "bin", executable),
    path.join(os.homedir(), "bitnet-engine", "llama-relu2", "build", "bin", executable),
    ...(process.platform === "win32"
      ? [
          process.env.LOCALAPPDATA
            ? path.join(process.env.LOCALAPPDATA, "Programs", "llama.cpp", executable)
            : null,
          path.join(os.homedir(), "scoop", "shims", executable),
          path.join("C:\\Program Files", "llama.cpp", executable),
        ]
      : []),
    ...(process.platform === "darwin"
      ? ["/opt/homebrew/bin/llama-server", "/usr/local/bin/llama-server"]
      : []),
    ...(process.platform === "linux"
      ? ["/usr/local/bin/llama-server", "/usr/bin/llama-server"]
      : []),
    ...(process.env.PATH || "")
      .split(path.delimiter)
      .filter((p) => path.isAbsolute(p))
      .map((p) => path.join(p, executable)),
  ];
  return options.find((p) => {
    if (!p || !path.isAbsolute(p)) return false;
    try {
      return fs.statSync(p).isFile();
    } catch {
      return false;
    }
  });
}

async function freePort() {
  const server = net.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const p = server.address().port;
  await new Promise((r) => server.close(r));
  return p;
}

export function normalizeAcceleration(value) {
  return value === "cpu" || value === "gpu" ? value : "auto";
}

const capabilitiesCache = new Map();

export function probeCapabilities(exe, helpOverride) {
  if (typeof helpOverride !== "string" && capabilitiesCache.has(exe)) {
    return capabilitiesCache.get(exe);
  }
  let help = typeof helpOverride === "string" ? helpOverride : "";
  if (typeof helpOverride !== "string") {
    try {
      const res = spawnSync(exe, ["--help"], {
        encoding: "utf8",
        timeout: 2500,
        windowsHide: true,
      });
      help = `${res.stdout || ""}\n${res.stderr || ""}`.trim();
    } catch {
      help = "";
    }
  }
  if (!help) {
    const fallback = {
      flashAttnMode: "arg",
      cacheTypeK: true,
      cacheTypeV: true,
      cacheReuse: true,
      batchSize: true,
      ubatchSize: true,
      threads: true,
      threadsBatch: true,
      gpuAutoDefault: true,
      hasGpuDevice: false,
    };
    if (typeof helpOverride !== "string") capabilitiesCache.set(exe, fallback);
    return fallback;
  }
  const gpuAutoDefault = /--n-gpu-layers[\s\S]{0,160}default:\s*auto/i.test(help);
  let hasGpuDevice = process.platform === "darwin" && process.arch === "arm64";
  if (!hasGpuDevice && !gpuAutoDefault && typeof helpOverride !== "string" && /--list-devices\b/i.test(help)) {
    try {
      const devRes = spawnSync(exe, ["--list-devices"], {
        encoding: "utf8",
        timeout: 2500,
        windowsHide: true,
      });
      const devOut = `${devRes.stdout || ""}\n${devRes.stderr || ""}`;
      hasGpuDevice = /CUDA|Metal|Vulkan|ROCm|SYCL|HIP|OpenCL|MTL|GPU/i.test(devOut);
    } catch {
      hasGpuDevice = false;
    }
  }
  const caps = {
    flashAttnMode: /--flash-attn\s+\[on\|off\|auto\]/i.test(help)
      ? "arg"
      : /--flash-attn\b/i.test(help)
        ? "flag"
        : "none",
    cacheTypeK: /--cache-type-k\b/i.test(help),
    cacheTypeV: /--cache-type-v\b/i.test(help),
    cacheReuse: /--cache-reuse\b/i.test(help),
    batchSize: /--batch-size\b/i.test(help),
    ubatchSize: /--ubatch-size\b/i.test(help),
    threads: /--threads\b/i.test(help),
    threadsBatch: /--threads-batch\b/i.test(help),
    gpuAutoDefault,
    hasGpuDevice,
  };
  if (typeof helpOverride !== "string") capabilitiesCache.set(exe, caps);
  return caps;
}

export class Engine {
  constructor(dir) {
    this.dir = dir;
    this.job = null;
    this.busy = false;
    this.error = "";
  }

  info() {
    return {
      installed: !!binary(this.dir),
      id: this.job?.id || null,
      modelName: this.job?.modelName || null,
      phase: this.job?.phase || "Idle",
      requested: this.job?.requested || "auto",
      offload: this.job?.offload || "",
      perf: this.job?.perf || "",
      error: this.error,
      busy: this.busy,
    };
  }

  openaiModels() {
    const j = this.job;
    if (!j || j.phase !== "Ready") {
      return { object: "list", data: [] };
    }
    return {
      object: "list",
      data: [
        {
          id: "ssanj-local",
          object: "model",
          owned_by: "ssanj-local",
          name: j.modelName || "SSANJ Local GGUF",
          created: j.startedAt || Math.floor(Date.now() / 1000),
        },
      ],
    };
  }

  async stop() {
    const j = this.job;
    this.error = "";
    if (!j) return;
    j.phase = "Stopping";
    j.abort.abort();
    const c = j.child;
    if (c && c.exitCode === null && c.signalCode === null && c.pid) {
      const closed = once(c, "close").catch(() => {});
      c.kill();
      const timer = setTimeout(() => {
        try {
          c.kill("SIGKILL");
        } catch {
          // Process already exited
        }
      }, 2500);
      await closed;
      clearTimeout(timer);
    }
    if (this.job === j) this.job = null;
  }

  async start(model, context = 4096, acceleration = "auto") {
    const exe = binary(this.dir);
    if (!exe) {
      throw Error("Install llama-server in the runtime folder first.");
    }
    if (this.job || this.busy) {
      throw Error("Unload the active model first.");
    }
    const accel = normalizeAcceleration(acceleration);
    const j = (this.job = {
      id: model.uid,
      modelName: model.name || model.repo || "Local GGUF",
      phase: "Loading",
      requested: accel,
      offload: "",
      perf: "",
      startedAt: Math.floor(Date.now() / 1000),
      abort: new AbortController(),
      key: randomBytes(32).toString("hex"),
    });
    this.error = "";
    try {
      const p = await freePort();
      j.abort.signal.throwIfAborted();
      const env = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (
          /^(PATH|SystemRoot|TEMP|TMP|WINDIR|HOME|USERPROFILE|LD_LIBRARY_PATH|LOCALAPPDATA|APPDATA|LANG|ProgramFiles|OMP_NUM_THREADS|CUDA_VISIBLE_DEVICES)$/i.test(
            k,
          )
        ) {
          env[k] = v;
        }
      }
      env.LLAMA_API_KEY = j.key;
      j.url = "http://127.0.0.1:" + p;
      const args = [
        "--model",
        model.file,
        "--alias",
        "ssanj-local",
        "--host",
        "127.0.0.1",
        "--port",
        String(p),
        "--ctx-size",
        String(context),
        "--parallel",
        "1",
        "--no-webui",
      ];
      const caps = probeCapabilities(exe);
      const cores = Math.max(1, os.cpus().length || 4);
      const genThreads =
        cores >= 8
          ? Math.max(4, Math.min(cores - 2, Math.ceil(cores * 0.75)))
          : Math.max(1, cores - 1);
      const batchThreads = cores;
      const perfTags = [];
      if (caps.threads) {
        args.push("--threads", String(genThreads));
      }
      if (caps.threadsBatch) {
        args.push("--threads-batch", String(batchThreads));
      }
      if (caps.threads || caps.threadsBatch) {
        perfTags.push(`Threads ${genThreads}/${batchThreads}`);
      }
      if (caps.flashAttnMode === "arg") {
        args.push("--flash-attn", "on");
        perfTags.push("Flash Attn");
      } else if (caps.flashAttnMode === "flag") {
        args.push("--flash-attn");
        perfTags.push("Flash Attn");
      }
      if (caps.cacheTypeK) {
        args.push("--cache-type-k", "q8_0");
      }
      if (caps.cacheTypeV) {
        args.push("--cache-type-v", "q8_0");
      }
      if (caps.cacheTypeK || caps.cacheTypeV) {
        perfTags.push("KV q8_0");
      }
      if (caps.cacheReuse) {
        args.push("--cache-reuse", "256");
        perfTags.push("Prompt Cache");
      }
      if (caps.batchSize) {
        args.push("--batch-size", "1024");
      }
      if (caps.ubatchSize) {
        args.push("--ubatch-size", "512");
      }
      j.perf = perfTags.join(" · ");
      if (accel === "cpu") {
        args.push("--n-gpu-layers", "0");
        j.offload = "CPU only (--n-gpu-layers 0)";
      } else if (accel === "gpu") {
        args.push("--n-gpu-layers", "999");
        j.offload = "GPU requested (--n-gpu-layers 999)";
      } else if (!caps.gpuAutoDefault && caps.hasGpuDevice) {
        args.push("--n-gpu-layers", "999");
        j.offload = "GPU auto-offload (--n-gpu-layers 999)";
      } else if (caps.gpuAutoDefault) {
        j.offload = "Runtime default (auto GPU/CPU)";
      } else {
        j.offload = "Runtime default (auto)";
      }

      const c = (j.child = spawn(exe, args, {
        env,
        stdio: "ignore",
        windowsHide: true,
      }));
      const fail = () => {
        if (this.job === j && j.phase !== "Stopping") {
          this.job = null;
          this.error =
            "llama-server exited. Check your GGUF file, free memory and runtime version.";
          j.abort.abort();
        }
      };
      c.on("error", fail);
      c.on("close", fail);
      this.poll(j);
    } catch (e) {
      if (this.job === j) this.job = null;
      throw e;
    }
  }

  async poll(j) {
    for (let i = 0; i < 360 && this.job === j && !j.abort.signal.aborted; i++) {
      await sleep(500);
      if (j.abort.signal.aborted) return;
      try {
        const r = await fetch(j.url + "/v1/models", {
          headers: {
            Authorization: "Bearer " + j.key,
          },
          signal: AbortSignal.timeout(1300),
          redirect: "error",
        });
        if (
          r.ok &&
          (await r.json()).data?.some((x) => x.id === "ssanj-local")
        ) {
          if (this.job === j && !j.abort.signal.aborted) j.phase = "Ready";
          return;
        }
      } catch {
        // Server still starting
      }
    }
    if (this.job === j && !j.abort.signal.aborted) {
      await this.stop();
      this.error = "The model did not load in time. Try a smaller file.";
    }
  }

  async waitForReady(expectedId, res, timeoutMs = 30000) {
    let closed = false;
    const onClose = () => {
      closed = true;
    };
    res?.once?.("close", onClose);
    const deadline = Date.now() + timeoutMs;
    try {
      while (Date.now() < deadline) {
        if (closed || res?.destroyed || res?.writableEnded) {
          return { aborted: true, job: null };
        }
        const j = this.job;
        if (!j) return { aborted: false, job: null };
        if (expectedId && j.id !== expectedId) {
          return { aborted: false, job: j };
        }
        if (j.phase === "Ready") return { aborted: false, job: j };
        if (j.phase !== "Loading" && j.phase !== "Stopping") {
          return { aborted: false, job: j };
        }
        await sleep(200);
      }
      return { aborted: false, job: this.job };
    } finally {
      res?.removeListener?.("close", onClose);
    }
  }

  async chat({ id, messages, temperature }, res) {
    let j = this.job;
    if (j && j.id === id && j.phase === "Loading") {
      const waited = await this.waitForReady(id, res);
      if (waited.aborted) return;
      j = waited.job;
    }
    if (!j || j.phase !== "Ready" || id !== j.id) {
      throw Error(this.error || "Load this model before sending a message.");
    }
    if (this.busy) {
      throw Error("Generation already running.");
    }
    if (
      !Array.isArray(messages) ||
      !messages.length ||
      messages.length > 100 ||
      messages.some(
        (m) =>
          !["assistant", "user", "system"].includes(m.role) ||
          typeof m.content !== "string",
      )
    ) {
      throw Error("Invalid messages.");
    }
    this.busy = true;
    const cancel = new AbortController();
    res.once("close", () => cancel.abort());
    try {
      const r = await fetch(j.url + "/v1/chat/completions", {
        method: "POST",
        headers: {
          Authorization: "Bearer " + j.key,
          "Content-Type": "application/json",
        },
        redirect: "error",
        body: JSON.stringify({
          model: "ssanj-local",
          cache_prompt: true,
          repeat_penalty: 1.1,
          messages,
          stream: true,
          max_tokens: 2048,
          temperature: Math.min(1.5, Math.max(0, Number(temperature) || 0)),
        }),
        signal: AbortSignal.any([
          cancel.signal,
          j.abort.signal,
          AbortSignal.timeout(600000),
        ]),
      });
      if (!r.ok) {
        throw Error(
          "Runtime returned " +
            r.status +
            ". Try a shorter conversation or check model compatibility.",
        );
      }
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-store",
      });
      for await (const data of r.body) {
        if (res.destroyed) break;
        res.write(data);
      }
      res.end();
    } finally {
      this.busy = false;
    }
  }

  async openaiChatCompletions(body, res) {
    let j = this.job;
    if (j && j.phase === "Loading") {
      const waited = await this.waitForReady(j.id, res);
      if (waited.aborted) return;
      j = waited.job;
    }
    if (!j || j.phase !== "Ready") {
      throw Error(
        this.error || "No local model is loaded. Load a GGUF in SSANJ Local first.",
      );
    }
    if (this.busy) {
      throw Error("Generation already running.");
    }
    const messages = body?.messages;
    if (
      !Array.isArray(messages) ||
      !messages.length ||
      messages.length > 200 ||
      messages.some(
        (m) =>
          !["system", "user", "assistant", "tool"].includes(m?.role) ||
          (typeof m?.content !== "string" &&
            !Array.isArray(m?.content) &&
            m?.content !== null),
      )
    ) {
      throw Error("Invalid messages payload.");
    }
    const stream = body?.stream !== false;
    const requestedMaxTokens =
      body?.max_tokens != null ? Number(body.max_tokens) : 2048;
    const maxTokens = Number.isFinite(requestedMaxTokens)
      ? Math.min(8192, Math.max(64, Math.floor(requestedMaxTokens)))
      : 2048;
    const payload = {
      ...body,
      cache_prompt: body?.cache_prompt !== false,
      repeat_penalty: body?.repeat_penalty ?? 1.1,
      model: "ssanj-local",
      stream,
      max_tokens: maxTokens,
      temperature: Math.min(
        1.5,
        Math.max(0, Number(body?.temperature ?? 0.6) || 0),
      ),
    };
    this.busy = true;
    const cancel = new AbortController();
    res.once("close", () => cancel.abort());
    try {
      const r = await fetch(j.url + "/v1/chat/completions", {
        method: "POST",
        headers: {
          Authorization: "Bearer " + j.key,
          "Content-Type": "application/json",
        },
        redirect: "error",
        body: JSON.stringify(payload),
        signal: AbortSignal.any([
          cancel.signal,
          j.abort.signal,
          AbortSignal.timeout(600000),
        ]),
      });
      if (!r.ok) {
        const detail = await r.text().catch(() => "");
        throw Error(
          `Runtime returned ${r.status}${detail ? `: ${detail.slice(0, 200)}` : ""}`,
        );
      }
      if (stream) {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-store",
        });
        for await (const chunk of r.body) {
          if (res.destroyed) break;
          res.write(chunk);
        }
        res.end();
      } else {
        const json = await r.text();
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        res.end(json);
      }
    } finally {
      this.busy = false;
    }
  }
}
