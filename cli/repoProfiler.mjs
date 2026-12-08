// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Zero-Config Repo Auto-Profiler & Invisible Harness Policy Synthesizer

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const WALK_IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  ".next",
  "build",
  ".turbo",
  ".cache",
  "coverage",
  ".wrangler",
  "out",
  ".venv",
  "venv",
  "__pycache__",
  "target",
  ".dart_tool",
  "deploy-unified",
  ".ssanj",
]);

export const DEFAULT_SENSITIVE_ZONE_GLOBS = [
  "**/auth/**",
  "**/billing/**",
  "**/payments/**",
  "**/webhooks/**",
  "**/migrations/**",
  "wrangler.*",
  "Dockerfile*",
  "terraform/**",
];

export const DEFAULT_TEST_GLOBS = [
  "**/*.test.*",
  "**/*.spec.*",
  "tests/**",
  "test/**",
  "e2e/**",
  "**/__tests__/**",
];

function safeReadText(filePath, maxBytes = 64 * 1024) {
  try {
    if (!fs.existsSync(filePath)) return "";
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) return "";
    const fd = fs.openSync(filePath, "r");
    try {
      const len = Math.min(stat.size, maxBytes);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, 0);
      return buf.toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return "";
  }
}

function safeReadJson(filePath) {
  const txt = safeReadText(filePath, 256 * 1024);
  if (!txt) return null;
  try {
    return JSON.parse(txt);
  } catch {
    return null;
  }
}

function runGitShort(workspaceRoot, args) {
  try {
    const res = spawnSync("git", args, {
      cwd: workspaceRoot,
      encoding: "utf8",
      timeout: 2000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    if (res.status === 0) return String(res.stdout || "").trim();
  } catch {}
  return "";
}

function globToRegex(glob) {
  const normalized = String(glob || "").replace(/\\/g, "/");
  let out = "^";
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        if (normalized[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 2;
        } else {
          out += ".*";
          i += 1;
        }
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if ("+.^$|()[]{}".includes(ch)) {
      out += "\\" + ch;
    } else {
      out += ch;
    }
  }
  out += "$";
  return new RegExp(out, "i");
}

function walkBounded(rootDir, maxFiles = 1800, maxDepth = 6) {
  const files = [];
  const extCounts = new Map();
  const stack = [{ dir: rootDir, rel: "", depth: 0 }];
  let truncated = false;

  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur.depth > maxDepth) continue;
    let entries;
    try {
      entries = fs.readdirSync(cur.dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const name = ent.name;
      if (ent.isDirectory()) {
        if (WALK_IGNORED_DIRS.has(name)) continue;
        const nextRel = cur.rel ? `${cur.rel}/${name}` : name;
        stack.push({ dir: path.join(cur.dir, name), rel: nextRel, depth: cur.depth + 1 });
      } else if (ent.isFile()) {
        const relPath = cur.rel ? `${cur.rel}/${name}` : name;
        files.push(relPath);
        const ext = path.extname(name).toLowerCase();
        if (ext) extCounts.set(ext, (extCounts.get(ext) || 0) + 1);
        if (files.length >= maxFiles) {
          truncated = true;
          return { files, extCounts, truncated };
        }
      }
    }
  }
  return { files, extCounts, truncated };
}

function detectPackageManagers(rootDir) {
  const managers = [];
  const check = (file, name) => {
    if (fs.existsSync(path.join(rootDir, file))) managers.push(name);
  };
  check("pnpm-lock.yaml", "pnpm");
  check("package-lock.json", "npm");
  check("yarn.lock", "yarn");
  check("bun.lockb", "bun");
  check("bun.lock", "bun");
  check("uv.lock", "uv");
  check("poetry.lock", "poetry");
  check("requirements.txt", "pip");
  check("pyproject.toml", "pip");
  check("Cargo.toml", "cargo");
  check("pubspec.yaml", "pub");
  check("go.mod", "go");
  check("pom.xml", "maven");
  check("build.gradle", "gradle");
  check("build.gradle.kts", "gradle");

  if (managers.length === 0 && fs.existsSync(path.join(rootDir, "package.json"))) {
    const pkg = safeReadJson(path.join(rootDir, "package.json"));
    const pm = String(pkg?.packageManager || "");
    if (pm.startsWith("pnpm")) managers.push("pnpm");
    else if (pm.startsWith("yarn")) managers.push("yarn");
    else if (pm.startsWith("bun")) managers.push("bun");
    else managers.push("npm");
  }
  return Array.from(new Set(managers));
}

function extractInstalledVersions(rootDir, pkgJson) {
  const versions = {};
  const allDeps = {
    ...(pkgJson?.dependencies || {}),
    ...(pkgJson?.devDependencies || {}),
  };
  const priorityKeys = [
    "react",
    "next",
    "vite",
    "typescript",
    "tailwindcss",
    "vitest",
    "jest",
    "playwright",
    "@playwright/test",
    "wrangler",
    "drizzle-orm",
    "prisma",
    "@prisma/client",
    "stripe",
    "express",
    "fastify",
    "hono",
    "zod",
    "turbo",
  ];
  for (const key of priorityKeys) {
    if (allDeps[key]) versions[key] = String(allDeps[key]);
  }
  // Try reading exact resolved versions from node_modules/<pkg>/package.json when present
  for (const key of Object.keys(versions)) {
    const nmPkg = safeReadJson(path.join(rootDir, "node_modules", ...key.split("/"), "package.json"));
    if (nmPkg?.version) versions[key] = nmPkg.version;
  }

  // Also check lockfiles for exact versions of key ecosystems
  const pnpmLock = safeReadText(path.join(rootDir, "pnpm-lock.yaml"), 64 * 1024);
  if (pnpmLock) {
    for (const key of ["typescript", "react", "vite", "next", "wrangler"]) {
      if (!versions[key]) {
        const m = pnpmLock.match(new RegExp(`['"]?${key.replace("/", "\\/")}['"]?:\\s*\\n\\s+specifier:[^\\n]*\\n\\s+version:\\s*([^\\s(]+)`));
        if (m) versions[key] = m[1];
      }
    }
  }

  // Python versions from requirements.txt / pyproject.toml
  const reqTxt = safeReadText(path.join(rootDir, "requirements.txt"), 16 * 1024);
  if (reqTxt) {
    for (const line of reqTxt.split(/\r?\n/)) {
      const m = line.trim().match(/^([A-Za-z0-9_.-]+)==([^\s#]+)/);
      if (m && ["fastapi", "torch", "pytorch", "pydantic", "sqlalchemy", "alembic", "pytest", "uvicorn"].includes(m[1].toLowerCase())) {
        versions[m[1].toLowerCase()] = m[2];
      }
    }
  }

  // Rust Cargo.toml
  const cargoToml = safeReadText(path.join(rootDir, "Cargo.toml"), 16 * 1024);
  if (cargoToml) {
    const ed = cargoToml.match(/edition\s*=\s*"([^"]+)"/);
    if (ed) versions["rust-edition"] = ed[1];
  }

  // Go go.mod
  const goMod = safeReadText(path.join(rootDir, "go.mod"), 16 * 1024);
  if (goMod) {
    const gm = goMod.match(/^go\s+([0-9.]+)/m);
    if (gm) versions["go"] = gm[1];
  }

  // Flutter pubspec.yaml
  const pubspec = safeReadText(path.join(rootDir, "pubspec.yaml"), 16 * 1024);
  if (pubspec) {
    const sdk = pubspec.match(/sdk:\s*["']?([^"'\n]+)/);
    if (sdk) versions["dart-sdk"] = sdk[1].trim();
  }

  return versions;
}

function detectLanguagesAndFrameworks(rootDir, files, extCounts, pkgJson) {
  const languages = new Set();
  const frameworks = new Set();
  const deps = { ...(pkgJson?.dependencies || {}), ...(pkgJson?.devDependencies || {}) };
  const fileSet = new Set(files);

  if ((extCounts.get(".ts") || 0) + (extCounts.get(".tsx") || 0) > 0 || fs.existsSync(path.join(rootDir, "tsconfig.json")) || fs.existsSync(path.join(rootDir, "tsconfig.base.json"))) {
    languages.add("TypeScript");
  }
  if ((extCounts.get(".js") || 0) + (extCounts.get(".mjs") || 0) + (extCounts.get(".cjs") || 0) + (extCounts.get(".jsx") || 0) > 0 || pkgJson) {
    languages.add("JavaScript");
  }
  if ((extCounts.get(".py") || 0) > 0 || fileSet.has("pyproject.toml") || fileSet.has("requirements.txt")) {
    languages.add("Python");
  }
  if ((extCounts.get(".go") || 0) > 0 || fileSet.has("go.mod")) {
    languages.add("Go");
  }
  if ((extCounts.get(".rs") || 0) > 0 || fileSet.has("Cargo.toml")) {
    languages.add("Rust");
  }
  if ((extCounts.get(".dart") || 0) > 0 || fileSet.has("pubspec.yaml")) {
    languages.add("Dart");
  }
  if ((extCounts.get(".java") || 0) > 0) languages.add("Java");
  if ((extCounts.get(".kt") || 0) > 0 || (extCounts.get(".kts") || 0) > 0) languages.add("Kotlin");

  // Frameworks (also inspect monorepo sub-packages like apps/*/package.json)
  const subPkgDeps = { ...deps };
  for (const rel of files) {
    if (rel.endsWith("/package.json") && rel.split("/").length <= 3) {
      const sp = safeReadJson(path.join(rootDir, rel));
      if (sp) Object.assign(subPkgDeps, sp.dependencies || {}, sp.devDependencies || {});
    }
  }

  if (subPkgDeps.react || (extCounts.get(".tsx") || 0) > 0) frameworks.add("React");
  if (subPkgDeps.next || files.some((f) => /next\.config\./i.test(f))) frameworks.add("Next.js");
  if (subPkgDeps.vite || files.some((f) => /vite\.config\./i.test(f))) frameworks.add("Vite");
  if (subPkgDeps.wrangler || files.some((f) => /(^|\/)wrangler\.(toml|jsonc|json)$/i.test(f))) {
    frameworks.add("Cloudflare Workers/Pages");
  }
  if (subPkgDeps.fastify) frameworks.add("Fastify");
  if (subPkgDeps.express) frameworks.add("Express");
  if (subPkgDeps.hono) frameworks.add("Hono");
  if (files.some((f) => f === "pubspec.yaml" || f.endsWith("/pubspec.yaml"))) {
    const pub = safeReadText(path.join(rootDir, "pubspec.yaml"), 8192);
    if (/flutter:/i.test(pub) || files.some((f) => f.includes("flutter"))) frameworks.add("Flutter");
  }

  const pyText =
    safeReadText(path.join(rootDir, "pyproject.toml"), 16384) +
    "\n" +
    safeReadText(path.join(rootDir, "requirements.txt"), 16384);
  if (/fastapi/i.test(pyText)) frameworks.add("FastAPI");
  if (/\btorch\b|pytorch/i.test(pyText)) frameworks.add("PyTorch");
  if (/django/i.test(pyText)) frameworks.add("Django");

  if (files.some((f) => f.endsWith("Cargo.toml"))) {
    const cargo = safeReadText(path.join(rootDir, "Cargo.toml"), 16384);
    if (/axum|actix-web|rocket/i.test(cargo)) frameworks.add("Rust Web");
  }

  return {
    languages: Array.from(languages),
    frameworks: Array.from(frameworks),
  };
}

function detectCommands(rootDir, pkgJson, packageManagers, languages) {
  const pm = packageManagers[0] || "npm";
  const runPrefix = pm === "pnpm" ? "pnpm" : pm === "yarn" ? "yarn" : pm === "bun" ? "bun run" : "npm run";
  const scripts = pkgJson?.scripts && typeof pkgJson.scripts === "object" ? pkgJson.scripts : {};

  const pickScript = (candidates) => {
    for (const c of candidates) {
      if (typeof scripts[c] === "string" && scripts[c].trim()) {
        return `${runPrefix} ${c}`;
      }
    }
    return null;
  };

  const commands = {
    typecheck: pickScript(["typecheck", "type-check", "check-types", "tsc"]),
    lint: pickScript(["lint", "eslint", "check"]),
    format: pickScript(["format", "format:check", "fmt", "prettier"]),
    test: pickScript(["test", "test:unit", "test:ci", "vitest", "jest"]),
    dev: pickScript(["dev", "start", "serve"]),
    build: pickScript(["build", "compile"]),
  };

  // Fallbacks for non-JS ecosystems
  if (!commands.test) {
    if (languages.includes("Python")) commands.test = "pytest";
    else if (languages.includes("Go")) commands.test = "go test ./...";
    else if (languages.includes("Rust")) commands.test = "cargo test";
    else if (languages.includes("Dart")) commands.test = "flutter test";
  }
  if (!commands.typecheck) {
    if (languages.includes("TypeScript")) commands.typecheck = "npx tsc --noEmit";
    else if (languages.includes("Rust")) commands.typecheck = "cargo check";
    else if (languages.includes("Go")) commands.typecheck = "go vet ./...";
    else if (languages.includes("Dart")) commands.typecheck = "dart analyze";
  }
  if (!commands.lint) {
    if (languages.includes("Python")) commands.lint = "ruff check .";
    else if (languages.includes("Rust")) commands.lint = "cargo clippy";
  }

  return { commands, scripts };
}

function detectDatabasesAndCi(rootDir, files) {
  const sqlMigrations = [];
  const prismaSchemas = [];
  const drizzleConfigs = [];
  const alembicConfigs = [];
  const d1Bindings = [];
  const ciWorkflows = [];

  for (const rel of files) {
    if (/migrations\/.*\.sql$/i.test(rel) || rel.endsWith(".sql")) {
      if (sqlMigrations.length < 40) sqlMigrations.push(rel);
    }
    if (rel.endsWith("schema.prisma")) prismaSchemas.push(rel);
    if (/drizzle\.config\./i.test(rel)) drizzleConfigs.push(rel);
    if (rel.endsWith("alembic.ini") || /alembic\/env\.py$/i.test(rel)) alembicConfigs.push(rel);
    if (/^\.github\/workflows\/.+\.(yml|yaml)$/i.test(rel)) ciWorkflows.push(rel);
    if (/(^|\/)wrangler\.(toml|jsonc|json)$/i.test(rel)) {
      const content = safeReadText(path.join(rootDir, rel), 16384);
      const dbNameMatches = content.matchAll(/database_name\s*=\s*"([^"]+)"/g);
      const bindingMatches = content.matchAll(/binding\s*=\s*"([^"]+)"/g);
      const dbNames = Array.from(dbNameMatches).map((m) => m[1]);
      const bindings = Array.from(bindingMatches).map((m) => m[1]);
      if (dbNames.length > 0 || /d1_databases/i.test(content)) {
        d1Bindings.push({
          file: rel,
          databaseNames: Array.from(new Set(dbNames)),
          bindings: Array.from(new Set(bindings)),
        });
      }
    }
  }

  return {
    sqlMigrations,
    prismaSchemas,
    drizzleConfigs,
    alembicConfigs,
    d1Bindings,
    ciWorkflows,
  };
}

function loadOptionalUserHarnessConfig(rootDir) {
  const constitutionPaths = [
    path.join(rootDir, ".ssanj", "constitution.md"),
    path.join(rootDir, "SSANJ.md"),
  ];
  let constitution = null;
  for (const p of constitutionPaths) {
    const txt = safeReadText(p, 8192);
    if (txt.trim()) {
      constitution = {
        path: path.relative(rootDir, p).replace(/\\/g, "/"),
        excerpt: txt.trim().slice(0, 4096),
      };
      break;
    }
  }
  const userPolicyPath = path.join(rootDir, ".ssanj", "policy.json");
  const userPolicy = safeReadJson(userPolicyPath);
  return { constitution, userPolicy };
}

function inferEgressAllowlist(rootDir, files, packageManagers, userPolicy) {
  const domains = new Set(["api.github.com"]);
  if (packageManagers.some((m) => ["npm", "pnpm", "yarn", "bun"].includes(m))) {
    domains.add("registry.npmjs.org");
  }
  if (packageManagers.some((m) => ["pip", "uv", "poetry"].includes(m))) {
    domains.add("pypi.org");
    domains.add("files.pythonhosted.org");
  }
  if (packageManagers.includes("cargo")) domains.add("crates.io");
  if (packageManagers.includes("pub")) domains.add("pub.dev");
  if (packageManagers.includes("go")) domains.add("proxy.golang.org");

  // Extract explicit registry/API hosts from wrangler.*, Dockerfile*, package.json, lockfiles
  const inspectFiles = files
    .filter((f) =>
      /(^|\/)(package\.json|wrangler\.(toml|jsonc|json)|Dockerfile[^/]*|\.npmrc|pyproject\.toml)$/i.test(f),
    )
    .slice(0, 25);

  for (const rel of inspectFiles) {
    const txt = safeReadText(path.join(rootDir, rel), 24 * 1024);
    if (!txt) continue;
    if (/wrangler\./i.test(rel)) {
      domains.add("api.cloudflare.com");
      domains.add("dash.cloudflare.com");
    }
    if (/Dockerfile/i.test(rel)) {
      domains.add("registry-1.docker.io");
      domains.add("auth.docker.io");
      domains.add("hub.docker.com");
    }
    const urlMatches = txt.matchAll(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi);
    for (const m of urlMatches) {
      const host = String(m[1] || "").toLowerCase();
      if (host && !host.includes("localhost") && !host.startsWith("127.")) {
        domains.add(host);
      }
    }
  }

  if (Array.isArray(userPolicy?.egressAllowlist)) {
    for (const d of userPolicy.egressAllowlist) {
      const clean = String(d || "").trim().toLowerCase();
      if (clean) domains.add(clean);
    }
  }
  return Array.from(domains).sort();
}

/**
 * Zero-Config sub-second repository auto-profiler.
 * Works with ZERO manual SSANJ.md, .ssanj/policy.json, or MCP config.
 */
export function profileRepo(workspaceRoot, options = {}) {
  const startedAt = Date.now();
  const rootDir = fs.realpathSync(workspaceRoot);
  const folderName = path.basename(rootDir);
  const gitHead = runGitShort(rootDir, ["rev-parse", "HEAD"]) || null;
  const gitBranch = runGitShort(rootDir, ["rev-parse", "--abbrev-ref", "HEAD"]) || null;
  const gitRemote = runGitShort(rootDir, ["config", "--get", "remote.origin.url"]) || "";

  const pkgJson = safeReadJson(path.join(rootDir, "package.json"));
  const { files, extCounts, truncated } = walkBounded(
    rootDir,
    Number(options.maxFiles) || 1800,
    Number(options.maxDepth) || 6,
  );

  const packageManagers = detectPackageManagers(rootDir);
  const { languages, frameworks } = detectLanguagesAndFrameworks(rootDir, files, extCounts, pkgJson);
  const installedVersions = extractInstalledVersions(rootDir, pkgJson);
  const { commands, scripts } = detectCommands(rootDir, pkgJson, packageManagers, languages);
  const dbAndCi = detectDatabasesAndCi(rootDir, files);
  const { constitution, userPolicy } = loadOptionalUserHarnessConfig(rootDir);
  const egressAllowlist = inferEgressAllowlist(rootDir, files, packageManagers, userPolicy);

  const sensitiveGlobs = Array.from(
    new Set([
      ...DEFAULT_SENSITIVE_ZONE_GLOBS,
      ...(Array.isArray(userPolicy?.sensitiveZones) ? userPolicy.sensitiveZones : []),
    ]),
  );
  const testGlobs = Array.from(
    new Set([
      ...DEFAULT_TEST_GLOBS,
      ...(Array.isArray(userPolicy?.testGlobs) ? userPolicy.testGlobs : []),
    ]),
  );

  const sensitiveRegexes = sensitiveGlobs.map(globToRegex);
  const testRegexes = testGlobs.map(globToRegex);

  const matchedSensitiveFiles = [];
  const matchedTestFiles = [];
  for (const rel of files) {
    if (matchedSensitiveFiles.length < 60 && sensitiveRegexes.some((re) => re.test(rel))) {
      matchedSensitiveFiles.push(rel);
    }
    if (matchedTestFiles.length < 60 && testRegexes.some((re) => re.test(rel))) {
      matchedTestFiles.push(rel);
    }
  }

  const fingerprintSeed = `${gitRemote || rootDir}::${pkgJson?.name || folderName}`;
  const repoFingerprint = crypto
    .createHash("sha256")
    .update(fingerprintSeed)
    .digest("hex")
    .slice(0, 16);

  // Invisible Harness Policy synthesized purely in memory (merged with optional user config)
  const invisibleHarnessPolicy = {
    source: userPolicy || constitution ? "auto_profile_merged_with_user_config" : "zero_config_auto_synthesized",
    zeroConfigReady: true,
    requireConfigFiles: false,
    permissionModel: {
      silentAutoApprove: [
        "read_file",
        "glob",
        "grep",
        "read_installed_types",
        "profile_repo",
        "lsp_diagnostics",
        "lsp_definition",
        "lsp_references",
        "format_code",
        "typecheck",
        "shadow_worktree_tests",
      ],
      highSignalPromptGates: [
        "calibrated_uncertainty_clarification",
        "tx_commit_proof_bundle",
        "external_or_production_side_effect",
        "tier3_destructive_action",
      ],
    },
    sensitiveZones: sensitiveGlobs,
    testGlobs,
    requireDryRunForInfra: true,
    requireMigrationRollbackNote: true,
    blockUnverifiedPackages: userPolicy?.blockUnverifiedPackages !== false,
    sandboxMode: userPolicy?.sandboxMode || "strict",
    egressAllowlist,
    constitution,
  };

  const manifestSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify({ repoFingerprint, egressAllowlist, sensitiveZones: sensitiveGlobs, testGlobs }))
    .digest("hex");

  return {
    repoName: pkgJson?.name || folderName,
    folderName,
    workspaceRoot: rootDir,
    repoFingerprint,
    manifestSha256,
    egressAllowlist,
    gitHead,
    gitBranch,
    languages,
    frameworks,
    packageManagers,
    installedVersions,
    commands,
    scripts,
    databases: {
      sqlMigrations: dbAndCi.sqlMigrations,
      prismaSchemas: dbAndCi.prismaSchemas,
      drizzleConfigs: dbAndCi.drizzleConfigs,
      alembicConfigs: dbAndCi.alembicConfigs,
      d1Bindings: dbAndCi.d1Bindings,
    },
    ciWorkflows: dbAndCi.ciWorkflows,
    sensitiveZones: {
      globs: sensitiveGlobs,
      matchedCount: matchedSensitiveFiles.length,
      sampleFiles: matchedSensitiveFiles.slice(0, 20),
    },
    tests: {
      globs: testGlobs,
      matchedCount: matchedTestFiles.length,
      sampleFiles: matchedTestFiles.slice(0, 20),
    },
    invisibleHarnessPolicy,
    stats: {
      scannedFiles: files.length,
      truncated,
      profileMs: Date.now() - startedAt,
    },
    profiledAt: new Date().toISOString(),
  };
}
