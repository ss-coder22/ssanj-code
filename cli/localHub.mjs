// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Local Hub — Direct public Hugging Face GGUF search, metadata & SHA-256 verified transfers.

import fs from "node:fs";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { finished } from "node:stream/promises";

export const validRepo = (s) =>
  typeof s === "string" && /^[\w-][\w.-]{0,95}\/[\w-][\w.-]{0,95}$/.test(s);

export const validFile = (s) =>
  typeof s === "string" &&
  s.length < 350 &&
  s.split("/").every((p) => /^[\w-][\w. +()-]*$/.test(p)) &&
  /\.gguf$/i.test(s) &&
  !/(?:-\d{5}-of-\d{5}|mmproj|imatrix)/i.test(s);

const assert = (v, m) => {
  if (!v) throw Error(m);
};

const allowedHost = (h) =>
  ["huggingface.co", "hf.co"].some((d) => h === d || h.endsWith("." + d));

export async function request(url, signal, headers = {}) {
  for (let i = 0; i < 8; i++) {
    const u = new URL(url);
    assert(
      u.protocol === "https:" &&
        !u.port &&
        !u.username &&
        !u.password &&
        allowedHost(u.hostname),
      "Unexpected download host.",
    );
    let r;
    try {
      r = await fetch(u, {
        redirect: "manual",
        signal,
        headers,
      });
    } catch {
      throw Error(
        signal?.aborted
          ? "Transfer interrupted."
          : "Cannot reach Hugging Face. Check your connection.",
      );
    }
    if ([301, 302, 303, 307, 308].includes(r.status)) {
      await r.body?.cancel();
      const next = r.headers.get("location");
      assert(next, "No redirect target.");
      url = new URL(next, u).toString();
      continue;
    }
    if (!r.ok) {
      await r.body?.cancel();
      throw Error(
        {
          401: "Public models only. Check the repository ID and access.",
          403: "Access denied. Choose a public, unrestricted model.",
          404: "Repository or file not found.",
          429: "Hugging Face is rate limiting requests. Try later.",
        }[r.status] || "Hugging Face returned HTTP " + r.status,
      );
    }
    return r;
  }
  throw Error("Too many redirects.");
}

async function getJSON(route) {
  const r = await request(
    "https://huggingface.co/api/models" + route,
    AbortSignal.timeout(25000),
  );
  const nextLink = r.headers.get("link") || "";
  const cursorMatch = nextLink.match(/[?&]cursor=([^&>]+)/);
  const next = cursorMatch ? decodeURIComponent(cursorMatch[1]) : null;
  const data = await r.json();
  return { data, next };
}

export async function search(q = "", cursor = "") {
  const query = String(q || "").trim();
  assert(query.length < 170, "Enter a shorter model name or repository ID.");
  const params = new URLSearchParams({
    filter: "gguf",
    limit: "30",
    sort: "downloads",
    direction: "-1",
  });
  if (query) params.set("search", query);
  if (cursor) params.set("cursor", String(cursor));
  const { data, next } = await getJSON("?" + params.toString());
  const models = (Array.isArray(data) ? data : [])
    .filter((r) => validRepo(r?.id) && !r.private && !r.gated)
    .map((r) => ({
      id: r.id,
      downloads: Number(r.downloads) || 0,
    }));
  return { models, next };
}

export function parseMetadata(id, data) {
  assert(
    validRepo(id) && !data?.gated && !data?.private,
    "Choose a public, unrestricted repository.",
  );
  assert(
    /^[0-9a-f]{40}$/.test(data.sha),
    "Missing revision. Try another repository.",
  );
  const files = (data.siblings || [])
    .filter((f) => validFile(f.rfilename))
    .map((f) => ({
      name: f.rfilename,
      size: f.size ?? f.lfs?.size,
      hash: f.lfs?.sha256 || f.lfs?.oid,
    }))
    .filter(
      (f) =>
        Number.isSafeInteger(f.size) &&
        f.size >= 4 &&
        /^[a-f0-9]{64}$/.test(f.hash),
    );
  const priority = (n) => (/q4_k_m/i.test(n) ? 0 : /q4/i.test(n) ? 1 : 2);
  files.sort((a, b) => priority(a.name) - priority(b.name) || a.size - b.size);
  assert(
    files.length,
    "No supported single-file GGUF with a published SHA-256. Open the repository to check its files.",
  );
  return {
    id,
    rev: data.sha,
    license:
      typeof data.cardData?.license === "string"
        ? data.cardData.license
        : "Check model card",
    files,
  };
}

export async function metadata(id) {
  assert(validRepo(id), "Use owner/repository.");
  const { data } = await getJSON("/" + id + "?blobs=true");
  return parseMetadata(id, data);
}

export async function verify(file, sha) {
  let magic = Buffer.alloc(0);
  const hash = createHash("sha256");
  for await (const chunk of fs.createReadStream(file)) {
    if (magic.length < 4) {
      magic = Buffer.concat([magic, chunk.subarray(0, 4)]).subarray(0, 4);
    }
    hash.update(chunk);
  }
  return magic.toString() === "GGUF" && hash.digest("hex") === sha;
}

export const bytesFree = (d) => {
  const s = fs.statfsSync(d);
  return s.bavail * s.bsize;
};

export class Transfers {
  constructor(dir, transport = request) {
    this.dir = dir;
    this.transport = transport;
    this.jobs = [];
    this.active = null;
    this.controller = null;
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (const f of fs
      .readdirSync(dir)
      .filter((name) => /^[a-f0-9]{64}\.job$/.test(name))) {
      try {
        const j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
        if (
          j.hash + ".job" !== f ||
          !validRepo(j.repo) ||
          !validFile(j.name) ||
          !/^[a-f0-9]{40}$/.test(j.rev) ||
          !Number.isSafeInteger(j.size)
        ) {
          continue;
        }
        const status = fs.existsSync(this.file(j)) ? "Complete" : "Paused";
        this.jobs.push({
          ...j,
          status,
          done: status === "Complete" ? j.size : this.progress(j),
          error: "",
        });
      } catch {
        // Ignore unreadable job metadata
      }
    }
  }

  file(j, ext = ".gguf") {
    return path.join(this.dir, j.hash + ext);
  }

  progress(j) {
    return (
      fs.statSync(this.file(j, ".part"), { throwIfNoEntry: false })?.size || 0
    );
  }

  find(id) {
    const j = this.jobs.find((item) => item.uid === id);
    assert(j, "Unknown transfer.");
    return j;
  }

  add(m, name) {
    const f = m.files.find((item) => item.name === name);
    assert(f, "Select a published file.");
    assert(
      !this.jobs.some((j) => j.hash === f.hash),
      "Already in your library or transfers.",
    );
    const j = {
      ...f,
      repo: m.id,
      rev: m.rev,
      uid: randomUUID(),
      done: 0,
      status: "Queued",
      error: "",
    };
    fs.writeFileSync(this.file(j, ".job"), JSON.stringify(j), {
      flag: "wx",
      mode: 0o600,
    });
    this.jobs.unshift(j);
    this.pump();
    return j;
  }

  control(uid, op) {
    const j = this.find(uid);
    if (op === "pause" && ["Queued", "Downloading"].includes(j.status)) {
      j.status = "Paused";
      if (this.active === j) this.controller?.abort();
    } else if (op === "resume" && ["Paused", "Failed"].includes(j.status)) {
      j.status = "Queued";
      j.error = "";
    } else if (op === "remove" && this.active !== j) {
      for (const ext of [".gguf", ".part", ".job"]) {
        fs.rmSync(this.file(j, ext), { force: true });
      }
      this.jobs = this.jobs.filter((k) => k !== j);
    } else {
      throw Error("Wait for the current operation to finish.");
    }
    this.pump();
  }

  pump() {
    if (this.active) return;
    const j = [...this.jobs].reverse().find((item) => item.status === "Queued");
    if (!j) return;
    this.active = j;
    this.controller = new AbortController();
    const signal = this.controller.signal;
    this.transfer(j, signal)
      .catch((e) => {
        if (!signal.aborted) {
          j.status = "Failed";
          j.error = e.message;
        }
        j.done = this.progress(j);
      })
      .finally(() => {
        this.active = null;
        this.pump();
      });
  }

  async transfer(j, signal) {
    const part = this.file(j, ".part");
    j.status = "Downloading";
    j.done = this.progress(j);
    if (j.done > j.size) {
      fs.unlinkSync(part);
      j.done = 0;
    }
    assert(
      bytesFree(this.dir) > j.size - j.done + 256e6,
      "Free more disk space before resuming.",
    );
    if (j.done < j.size) {
      const url =
        "https://huggingface.co/" +
        j.repo +
        "/resolve/" +
        j.rev +
        "/" +
        j.name.split("/").map(encodeURIComponent).join("/");
      const r = await this.transport(
        url,
        signal,
        j.done ? { Range: "bytes=" + j.done + "-" } : {},
      );
      signal.throwIfAborted();
      if (r.status === 200) {
        j.done = 0;
      } else {
        assert(
          r.status === 206 &&
            r.headers.get("content-range")?.startsWith("bytes " + j.done + "-"),
          "Server could not resume at the requested offset.",
        );
      }
      const stream = fs.createWriteStream(part, {
        flags: j.done ? "a" : "w",
        mode: 0o600,
      });
      const ended = finished(stream);
      ended.catch(() => {});
      stream.on("error", () => {
        if (this.active === j) r.body?.cancel?.().catch(() => {});
      });
      try {
        for await (const chunk of r.body) {
          signal.throwIfAborted();
          assert(j.done + chunk.length <= j.size, "File larger than advertised.");
          if (stream.errored) throw stream.errored;
          if (!stream.write(chunk)) await once(stream, "drain");
          j.done += chunk.length;
        }
      } finally {
        stream.end();
        await ended;
      }
    }
    signal.throwIfAborted();
    assert(j.done === j.size, "Transfer interrupted. Resume to finish.");
    j.status = "Verifying";
    if (!(await verify(part, j.hash))) {
      fs.rmSync(part, { force: true });
      throw Error(
        "File verification failed. Partial file removed. Retry to download again.",
      );
    }
    fs.renameSync(part, this.file(j));
    j.status = "Complete";
  }
}
