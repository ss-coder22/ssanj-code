// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Local Server — Unified HTTP + OpenAI-compatible /v1 bridge for SSANJ Code Web & CLI.

import http from "node:http";
import path from "node:path";
import os from "node:os";
import fs from "node:fs";
import { randomBytes, createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  Transfers,
  metadata,
  search,
  bytesFree,
} from "./localHub.mjs";
import { Engine, normalizeAcceleration } from "./localEngine.mjs";

export const DEFAULT_LOCAL_PORT = 48771;

export function isAllowedCorsOrigin(origin, selfOrigin) {
  if (!origin) return false;
  if (origin === selfOrigin) return true;
  if (/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/.test(origin)) {
    return true;
  }
  if (
    origin === "https://ssanjai.com" ||
    origin === "https://www.ssanjai.com" ||
    /^https:\/\/[a-z0-9-]+\.ssanjai\.com$/.test(origin) ||
    origin === "https://orbzz-app.pages.dev" ||
    origin === "https://orbzz.tech" ||
    origin === "https://www.orbzz.tech" ||
    /^https:\/\/[a-z0-9-]+\.orbzz-app\.pages\.dev$/.test(origin) ||
    /^https:\/\/[a-z0-9-]+\.orbzz\.pages\.dev$/.test(origin)
  ) {
    return true;
  }
  return false;
}

function sendJson(res, data, status = 200) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify(data));
}

export function createLocalServer(options = {}) {
  const rootDir = path.resolve(
    options.rootDir || path.dirname(fileURLToPath(import.meta.url)),
  );
  const homeDir = path.resolve(
    options.homeDir ||
      process.env.SSANJ_HOME ||
      path.join(os.homedir(), ".ssanj-local"),
  );
  const modelsDir = path.join(homeDir, "models");
  const importsDir = path.join(homeDir, "imports");
  for (const d of [modelsDir, importsDir]) {
    fs.mkdirSync(d, { mode: 0o700, recursive: true });
  }

  const port = Number(
    options.port ?? process.env.SSANJ_PORT ?? DEFAULT_LOCAL_PORT,
  );
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw Error("Invalid SSANJ_PORT");
  }

  const token = options.token || randomBytes(32).toString("hex");
  const transfers = new Transfers(modelsDir, options.transport);
  const engine = options.engine || new Engine(rootDir);
  const cache = new Map();
  let codeEnabled = options.codeEnabled !== false;

  const configFile = path.join(homeDir, "preferences.json");
  let prefs = {
    context: 4096,
    temperature: 0.6,
    acceleration: "auto",
  };
  try {
    const parsed = JSON.parse(fs.readFileSync(configFile, "utf8"));
    prefs = {
      context: [2048, 4096, 8192, 16384].includes(parsed.context)
        ? parsed.context
        : 4096,
      temperature:
        typeof parsed.temperature === "number" &&
        parsed.temperature >= 0 &&
        parsed.temperature <= 1.5
          ? parsed.temperature
          : 0.6,
      acceleration: normalizeAcceleration(parsed.acceleration),
    };
  } catch {
    // Use defaults
  }

  function library() {
    const list = transfers.jobs
      .filter((j) => j.status === "Complete" && fs.existsSync(transfers.file(j)))
      .map((j) => ({
        ...j,
        file: transfers.file(j),
      }));
    for (const e of fs.readdirSync(importsDir, { withFileTypes: true })) {
      if ((!e.isFile() && !e.isSymbolicLink()) || !e.name.toLowerCase().endsWith(".gguf")) continue;
      try {
        const file = path.join(importsDir, e.name);
        const stat = fs.statSync(file);
        if (!stat.isFile()) continue;
        const size = stat.size;
        const b = Buffer.alloc(4);
        const fd = fs.openSync(file, "r");
        try {
          fs.readSync(fd, b, 0, 4, 0);
        } finally {
          fs.closeSync(fd);
        }
        if (b.toString() === "GGUF") {
          const isBitnet2b = /bitnet.*2b.*4t/i.test(e.name);
          list.push({
            uid: "file-" + createHash("sha256").update(e.name).digest("hex"),
            file,
            size,
            name: isBitnet2b ? "Microsoft BitNet b1.58 2B-4T (TQ2_0)" : e.name,
            repo: isBitnet2b ? "microsoft/bitnet-b1.58-2B-4T-gguf" : "Local file",
            imported: true,
          });
        }
      } catch {
        continue;
      }
    }
    return list;
  }

  const getState = () => ({
    version: "0.2.0",
    codeEnabled,
    prefs,
    system: {
      platform: os.platform(),
      isWsl: process.platform === "linux" && /microsoft|wsl/i.test(os.release()),
      cpu: os.cpus()[0]?.model.trim() || os.arch(),
      arch: os.arch(),
      cores: os.cpus().length,
      ram: os.totalmem(),
      free: os.freemem(),
      disk: bytesFree(modelsDir),
      imports: importsDir,
    },
    engine: engine.info(),
    jobs: transfers.jobs.filter((j) => j.status !== "Complete"),
    models: library().map(({ file, ...rest }) => rest),
  });

  const server = http.createServer(async (req, res) => {
    const addr = server.address();
    const activePort = typeof addr === "object" && addr ? addr.port : port;
    const host = "127.0.0.1:" + activePort;
    const selfOrigin = "http://" + host;
    const reqOrigin = req.headers.origin;
    const corsOk = isAllowedCorsOrigin(reqOrigin, selfOrigin);

    if (
      req.headers.host &&
      req.headers.host !== host &&
      req.headers.host !== "localhost:" + activePort
    ) {
      res.writeHead(403);
      return res.end();
    }

    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");

    if (corsOk && reqOrigin) {
      res.setHeader("Access-Control-Allow-Origin", reqOrigin);
      res.setHeader("Access-Control-Allow-Private-Network", "true");
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, X-SSANJ",
      );
    }

    if (req.method === "OPTIONS") {
      if (reqOrigin && !corsOk) {
        res.writeHead(403);
        return res.end();
      }
      res.writeHead(204);
      return res.end();
    }

    const urlPath = (req.url || "/").split("?")[0];

    try {
      if (req.method === "GET" && urlPath === "/health") {
        return sendJson(res, {
          ok: true,
          service: "ssanj-local",
          version: "0.2.0",
          codeEnabled,
          engine: engine.info(),
          modelsCount: library().length,
        });
      }

      if (req.method === "GET" && urlPath === "/v1/models") {
        if (!codeEnabled) {
          return sendJson(
            res,
            { error: "SSANJ Code bridge is disabled." },
            403,
          );
        }
        return sendJson(res, engine.openaiModels());
      }

      if (req.method === "GET" && urlPath === "/") {
        return sendJson(res, {
          service: "ssanj-local",
          version: "0.2.0",
          status: "running",
          tokenHint: "Use X-SSANJ or an allowed local/SSANJ Code origin.",
          endpoints: [
            "GET /health",
            "GET /v1/models",
            "POST /v1/chat/completions",
            "POST /state",
            "POST /search",
            "POST /files",
            "POST /download",
            "POST /transfer",
            "POST /settings",
            "POST /bridge",
            "POST /start",
            "POST /stop",
            "POST /chat",
          ],
        });
      }

      if (req.method !== "POST") {
        res.writeHead(404);
        return res.end();
      }

      const hasToken = req.headers["x-ssanj"] === token;
      const authorized = hasToken || corsOk;
      if (!authorized) {
        res.writeHead(403);
        return res.end();
      }

      let rawBody = "";
      req.setEncoding("utf8");
      for await (const chunk of req) {
        rawBody += chunk;
        if (rawBody.length > 512000) {
          throw Error("Request is too large. Start a new chat.");
        }
      }
      const b = rawBody ? JSON.parse(rawBody) : {};

      if (urlPath === "/v1/chat/completions") {
        if (!codeEnabled) {
          return sendJson(
            res,
            { error: "SSANJ Code bridge is disabled." },
            403,
          );
        }
        return await engine.openaiChatCompletions(b, res);
      }

      switch (urlPath) {
        case "/state":
          break;
        case "/search":
          return sendJson(res, await search(b.q, b.cursor));
        case "/files": {
          const m = await metadata(b.id);
          if (cache.size > 50) cache.clear();
          cache.set(m.rev + "|" + m.id, m);
          return sendJson(res, m);
        }
        case "/download": {
          const m = cache.get(b.rev + "|" + b.id);
          if (!m) throw Error("Refresh the file list before downloading.");
          transfers.add(m, b.name);
          break;
        }
        case "/transfer":
          if (engine.job?.id === b.id && b.op === "remove") {
            throw Error("Unload the model before removing it.");
          }
          transfers.control(b.id, b.op);
          break;
        case "/settings":
          if (
            ![2048, 4096, 8192, 16384].includes(b.context) ||
            typeof b.temperature !== "number" ||
            b.temperature < 0 ||
            b.temperature > 1.5
          ) {
            throw Error("Invalid preferences.");
          }
          prefs = {
            context: b.context,
            temperature: b.temperature,
            acceleration: normalizeAcceleration(
              b.acceleration ?? prefs.acceleration,
            ),
          };
          fs.writeFileSync(configFile, JSON.stringify(prefs), { mode: 0o600 });
          break;
        case "/bridge":
          codeEnabled = Boolean(b.enable);
          break;
        case "/start": {
          const m = library().find((x) => x.uid === b.id);
          if (!m) throw Error("Model missing. Refresh the library.");
          const nextAccel = normalizeAcceleration(
            b.acceleration ?? prefs.acceleration,
          );
          if (engine.job) {
            if (
              engine.job.id === m.uid &&
              engine.job.requested === nextAccel &&
              (engine.job.phase === "Ready" || engine.job.phase === "Loading")
            ) {
              break;
            }
            await engine.stop();
          }
          await engine.start(m, prefs.context, nextAccel);
          break;
        }
        case "/stop":
          await engine.stop();
          break;
        case "/chat":
          return await engine.chat(b, res);
        default:
          res.writeHead(404);
          return res.end();
      }
      return sendJson(res, getState());
    } catch (e) {
      if (res.headersSent) return res.destroy();
      return sendJson(
        res,
        {
          error:
            e?.code === "ENOENT"
              ? "File unavailable. Refresh and retry."
              : e?.message || "Internal error.",
        },
        400,
      );
    }
  });

  return { server, engine, transfers, token, port, getState, homeDir };
}

const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectEntry) {
  const args = process.argv.slice(2);
  let customPort;
  const portFlagIdx = args.indexOf("--port");
  if (portFlagIdx !== -1 && args[portFlagIdx + 1]) {
    customPort = Number(args[portFlagIdx + 1]);
  }
  const app = createLocalServer(
    customPort !== undefined ? { port: customPort } : {},
  );
  app.server.on("error", (e) => {
    console.error(
      e.code === "EADDRINUSE"
        ? "Port already in use. Close the other instance or set SSANJ_PORT."
        : e.message,
    );
    process.exitCode = 1;
  });
  app.server.listen(app.port, "127.0.0.1", () => {
    const addr = app.server.address();
    const listenPort = typeof addr === "object" && addr ? addr.port : app.port;
    const origin = `http://127.0.0.1:${listenPort}`;
    console.log(
      `SSANJ Local v0.2.0 listening on ${origin}\nOpenAI-compatible endpoint: ${origin}/v1\nKeep this window open. Press Ctrl+C to stop.`,
    );
    if (args.includes("--autoload") || process.env.SSANJ_AUTOLOAD === "1") {
      const state = app.getState();
      const target =
        state.models.find((m) => /bitnet/i.test(`${m.name || ""} ${m.repo || ""}`)) ||
        state.models[0];
      if (target) {
        void (async () => {
          try {
            const res = await fetch(`${origin}/start`, {
              method: "POST",
              headers: { "Content-Type": "application/json", "X-SSANJ": app.token },
              body: JSON.stringify({ id: target.uid }),
            });
            if (res.ok) {
              console.log(`Auto-loading ${target.name}...`);
            } else {
              console.error(`Auto-load failed: HTTP ${res.status}`);
            }
          } catch (err) {
            console.error(`Auto-load error: ${err?.message || err}`);
          }
        })();
      }
    }
    if (args.includes("--open")) {
      const target = "https://orbzz-app.pages.dev/ai";
      const openCmd =
        process.platform === "win32"
          ? ["rundll32.exe", "url.dll,FileProtocolHandler", target]
          : [process.platform === "darwin" ? "open" : "xdg-open", target];
      spawn(openCmd[0], openCmd.slice(1), {
        stdio: "ignore",
        detached: true,
      }).unref();
    }
  });

  const quit = async () => {
    app.transfers.controller?.abort();
    await app.engine.stop();
    app.server.close();
    app.server.closeAllConnections?.();
    process.exit(0);
  };
  process.on("SIGINT", quit);
  process.on("SIGTERM", quit);
  process.on("exit", () => {
    try {
      app.engine.job?.child?.kill();
    } catch {
      // Ignore cleanup errors
    }
  });
}
