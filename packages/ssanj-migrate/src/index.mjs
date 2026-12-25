import fs from 'node:fs';
import path from 'node:path';

const SSANJ_VERSION = '3.5.0';
const MAX_SKILL_WALK_DEPTH = 6;

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.ssanj',
  '.next',
  '.nuxt',
  '.cache',
]);

const SECRET_KEY_RE =
  /(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?)/i;

const LITERAL_SECRET_VALUE_RE =
  /(?:^(?:Bearer|Basic)\s+\S+|^sk-[A-Za-z0-9_-]{8,}|^gh[pousr]_[A-Za-z0-9_]{8,}|^github_pat_[A-Za-z0-9_]{8,}|^xox[baprs]-[A-Za-z0-9-]{8,}|^AKIA[0-9A-Z]{16}|^AIza[0-9A-Za-z_-]{20,}|^pk_(?:live|test)_[A-Za-z0-9]{8,})/i;

const ENV_REF_ONLY_RE = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$|^\$[A-Za-z_][A-Za-z0-9_]*$/;
const OPENCODE_ENV_REF_RE = /^\{env:([A-Za-z_][A-Za-z0-9_]*)\}$/;
const AUTHORIZATION_SCHEME_RE = /^(Bearer|Basic)\s+(.+)$/i;

const FRONTIER_PROVIDER_IDS = new Set([
  'anthropic',
  'openai',
  'google',
  'gemini',
  'vertex',
  'google-vertex',
  'bedrock',
  'amazon-bedrock',
  'xai',
  'mistral',
  'deepseek',
  'cohere',
  'openrouter',
  'groq',
  'fireworks',
  'together',
  'ollama',
  'lmstudio',
  'vllm',
  'openai-compatible',
  'openai_compatible',
  'compatible',
  'local',
]);

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function toPortablePath(rootDir, filePath) {
  const rel = path.relative(rootDir, filePath);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return toPosix(rel);
  }
  return toPosix(filePath);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function sanitizeEnvName(input) {
  const cleaned = String(input)
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || 'SECRET';
}

function stripJsonCommentsAndTrailingCommas(input) {
  const source = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
  let withoutComments = '';
  let i = 0;
  let inString = false;
  let escape = false;

  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];

    if (inString) {
      withoutComments += ch;
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      withoutComments += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < source.length && source[i] !== '\n' && source[i] !== '\r') {
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) {
        i += 1;
      }
      i += 2;
      continue;
    }

    withoutComments += ch;
    i += 1;
  }

  let cleaned = '';
  inString = false;
  escape = false;
  for (let j = 0; j < withoutComments.length; j += 1) {
    const ch = withoutComments[j];
    if (inString) {
      cleaned += ch;
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }

    if (ch === ',') {
      let k = j + 1;
      while (k < withoutComments.length && /\s/.test(withoutComments[k])) {
        k += 1;
      }
      if (withoutComments[k] === '}' || withoutComments[k] === ']') {
        continue;
      }
    }

    cleaned += ch;
  }

  return cleaned;
}

function readJsonFile(filePath, { allowComments = false } = {}) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const source = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  try {
    return JSON.parse(source);
  } catch (strictErr) {
    if (!allowComments) {
      throw new Error(`Failed to parse JSON file ${filePath}: ${strictErr.message}`);
    }
    try {
      return JSON.parse(stripJsonCommentsAndTrailingCommas(source));
    } catch (jsoncErr) {
      throw new Error(`Failed to parse JSON/JSONC file ${filePath}: ${jsoncErr.message}`);
    }
  }
}

function readDirEntriesSafe(dir) {
  try {
    return fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return [];
  }
}

function parseSkillName(skillPath, content) {
  const frontmatterMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (frontmatterMatch) {
    const nameMatch = frontmatterMatch[1].match(/^name:\s*(?:"([^"]+)"|'([^']+)'|([^\s#]+))/m);
    const parsed = nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3];
    if (parsed && parsed.trim().length > 0) {
      return parsed.trim();
    }
  }
  const parentName = path.basename(path.dirname(skillPath));
  return parentName || 'root';
}

function isFileSafe(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isDirectorySafe(dirPath) {
  try {
    return fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function collectSkillsUnder(baseDir, skillMap, maxDepth = MAX_SKILL_WALK_DEPTH, depth = 0) {
  if (depth > maxDepth) return;
  const entries = readDirEntriesSafe(baseDir);
  for (const entry of entries) {
    const fullPath = path.join(baseDir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      collectSkillsUnder(fullPath, skillMap, maxDepth, depth + 1);
    } else if (entry.isFile() && entry.name === 'SKILL.md') {
      const resolved = path.resolve(fullPath);
      if (!skillMap.has(resolved)) {
        const content = fs.readFileSync(resolved, 'utf8');
        skillMap.set(resolved, {
          path: resolved,
          name: parseSkillName(resolved, content),
          content,
        });
      }
    }
  }
}

function normalizeStartDir(cwd) {
  const resolved = path.resolve(cwd ?? process.cwd());
  try {
    const stat = fs.statSync(resolved);
    return stat.isDirectory() ? resolved : path.dirname(resolved);
  } catch {
    return resolved;
  }
}

/**
 * Walks upward from `cwd` to the nearest `.git` root (or filesystem root if none),
 * discovering AGENTS.md, SKILL.md, opencode.json(c), and .mcp.json files.
 */
export function discoverConfigs(cwd = process.cwd()) {
  const startDir = normalizeStartDir(cwd);
  const fsRoot = path.parse(startDir).root;

  const chain = [];
  let current = startDir;
  let rootDir = fsRoot;
  let hasGitRoot = false;

  while (true) {
    chain.push(current);
    const gitMarker = path.join(current, '.git');
    if (fs.existsSync(gitMarker)) {
      rootDir = current;
      hasGitRoot = true;
      break;
    }
    if (current === fsRoot) {
      rootDir = fsRoot;
      break;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      rootDir = current;
      break;
    }
    current = parent;
  }

  // Root-to-CWD order so broader repository rules precede narrower subdirectory rules.
  const dirsRootToCwd = [...chain].reverse();
  const agentsMd = [];
  const seenAgents = new Set();

  for (const dir of dirsRootToCwd) {
    const candidate = path.join(dir, 'AGENTS.md');
    if (isFileSafe(candidate) && !seenAgents.has(candidate)) {
      seenAgents.add(candidate);
      agentsMd.push({
        path: candidate,
        content: fs.readFileSync(candidate, 'utf8'),
      });
    }
  }

  const skillMap = new Map();

  for (const dir of dirsRootToCwd) {
    const directSkill = path.join(dir, 'SKILL.md');
    if (isFileSafe(directSkill)) {
      const resolved = path.resolve(directSkill);
      if (!skillMap.has(resolved)) {
        const content = fs.readFileSync(resolved, 'utf8');
        skillMap.set(resolved, {
          path: resolved,
          name: parseSkillName(resolved, content),
          content,
        });
      }
    }

    for (const skillsSubdir of [path.join(dir, '.opencode', 'skills'), path.join(dir, 'skills')]) {
      if (isDirectorySafe(skillsSubdir)) {
        collectSkillsUnder(skillsSubdir, skillMap, MAX_SKILL_WALK_DEPTH);
      }
    }
  }

  // Inspect sub-paths of `cwd` (and `rootDir` when bounded by `.git`) without crawling `/`.
  if (isDirectorySafe(startDir)) {
    collectSkillsUnder(startDir, skillMap, MAX_SKILL_WALK_DEPTH);
  }
  if (hasGitRoot && rootDir !== startDir && isDirectorySafe(rootDir)) {
    collectSkillsUnder(rootDir, skillMap, MAX_SKILL_WALK_DEPTH);
  }

  const skillMd = [...skillMap.values()].sort((a, b) => a.path.localeCompare(b.path));

  // Closest configuration wins when walking upward from CWD to rootDir.
  let opencodeJson = null;
  for (const dir of chain) {
    for (const filename of ['opencode.json', 'opencode.jsonc']) {
      const candidate = path.join(dir, filename);
      if (isFileSafe(candidate)) {
        opencodeJson = {
          path: candidate,
          data: readJsonFile(candidate, { allowComments: true }),
        };
        break;
      }
    }
    if (opencodeJson) break;
  }

  let mcpJson = null;
  for (const dir of chain) {
    const candidate = path.join(dir, '.mcp.json');
    if (isFileSafe(candidate)) {
      mcpJson = {
        path: candidate,
        data: readJsonFile(candidate, { allowComments: false }),
      };
      break;
    }
  }

  return {
    rootDir,
    agentsMd,
    skillMd,
    opencodeJson,
    mcpJson,
  };
}

function normalizeExistingEnvRef(rawValue) {
  const trimmed = rawValue.trim();
  const openCodeMatch = trimmed.match(OPENCODE_ENV_REF_RE);
  if (openCodeMatch) {
    return `\${${openCodeMatch[1]}}`;
  }
  if (ENV_REF_ONLY_RE.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function redactMapEntries({
  entries,
  kind,
  scopeName,
  serverPrefix,
  secretRefs,
  warnings,
}) {
  const out = {};
  if (!isPlainObject(entries)) return out;

  for (const [rawKey, rawVal] of Object.entries(entries)) {
    const key = String(rawKey);
    if (rawVal === null || rawVal === undefined) continue;
    const val = String(rawVal);

    if (val.trim() === '') {
      out[key] = val;
      continue;
    }

    const existingRef = normalizeExistingEnvRef(val);
    if (existingRef) {
      out[key] = existingRef;
      continue;
    }

    const authMatch = kind === 'header' ? val.trim().match(AUTHORIZATION_SCHEME_RE) : null;
    if (authMatch) {
      const scheme = authMatch[1];
      const credential = authMatch[2].trim();
      const existingCredRef = normalizeExistingEnvRef(credential);
      if (existingCredRef) {
        out[key] = `${scheme} ${existingCredRef}`;
        continue;
      }
      const suffix = scheme.toLowerCase() === 'bearer' ? 'TOKEN' : 'CREDENTIALS';
      const varName = `${serverPrefix}_${suffix}`;
      const replacement = `${scheme} \${${varName}}`;
      out[key] = replacement;
      secretRefs.push({ var: varName, scope: scopeName, target: `${kind}:${key}` });
      warnings.push(
        `Redacted literal secret in ${scopeName} ${kind} "${key}"; replaced with "${replacement}". Secrets are injected via the egress proxy and are never stored in plaintext or passed raw to agent subprocesses.`
      );
      continue;
    }

    const isSecretByKey = SECRET_KEY_RE.test(key);
    const isSecretByValue = LITERAL_SECRET_VALUE_RE.test(val.trim());

    if (isSecretByKey || isSecretByValue) {
      const varName = kind === 'env' ? sanitizeEnvName(key) : `${serverPrefix}_${sanitizeEnvName(key)}`;
      const replacement = `\${${varName}}`;
      out[key] = replacement;
      secretRefs.push({ var: varName, scope: scopeName, target: `${kind}:${key}` });
      warnings.push(
        `Redacted literal secret in ${scopeName} ${kind} "${key}"; replaced with "${replacement}". Secrets are injected via the egress proxy and are never stored in plaintext or passed raw to agent subprocesses.`
      );
      continue;
    }

    out[key] = val;
  }

  return out;
}

function resolveTransport(rawCfg) {
  const declared = typeof rawCfg.type === 'string' ? rawCfg.type.toLowerCase() : '';
  if (declared === 'local' || declared === 'stdio') return 'stdio';
  if (declared === 'sse') return 'sse';
  if (declared === 'remote' || declared === 'http') return 'http';
  if (typeof rawCfg.url === 'string' && rawCfg.url.trim().length > 0) {
    return rawCfg.url.toLowerCase().includes('/sse') ? 'sse' : 'http';
  }
  return 'stdio';
}

function normalizeCommandAndArgs(rawCfg) {
  if (Array.isArray(rawCfg.command)) {
    const parts = rawCfg.command.map(String);
    return {
      command: parts[0] ?? '',
      args: [...parts.slice(1), ...(Array.isArray(rawCfg.args) ? rawCfg.args.map(String) : [])],
    };
  }
  if (typeof rawCfg.command === 'string') {
    return {
      command: rawCfg.command,
      args: Array.isArray(rawCfg.args) ? rawCfg.args.map(String) : [],
    };
  }
  return {
    command: '',
    args: Array.isArray(rawCfg.args) ? rawCfg.args.map(String) : [],
  };
}

function translateMcpServer(name, rawCfg, source, allowHostSet, secretRefs, warnings) {
  if (!isPlainObject(rawCfg)) {
    warnings.push(`Skipped MCP server "${name}" from ${source}: expected an object definition.`);
    return null;
  }

  const transport = resolveTransport(rawCfg);
  const scopeName = `mcp:${name}`;
  const serverPrefix = `MCP_${sanitizeEnvName(name)}`;
  const enabled = rawCfg.enabled !== false;

  const base = {
    source,
    transport,
    enabled,
    sandbox: {
      require_strict: false,
      strip_env: true,
      secret_injection: 'egress_proxy',
    },
  };

  if (transport === 'stdio') {
    const { command, args } = normalizeCommandAndArgs(rawCfg);
    if (!command) {
      warnings.push(`MCP server "${name}" (${source}) is stdio/local but missing a command.`);
    }
    const rawEnv = isPlainObject(rawCfg.env)
      ? rawCfg.env
      : isPlainObject(rawCfg.environment)
        ? rawCfg.environment
        : {};
    const env = redactMapEntries({
      entries: rawEnv,
      kind: 'env',
      scopeName,
      serverPrefix,
      secretRefs,
      warnings,
    });
    return {
      ...base,
      command,
      args,
      env,
    };
  }

  const url = typeof rawCfg.url === 'string' ? rawCfg.url.trim() : '';
  let egressHost = null;
  if (url) {
    try {
      const parsed = new URL(url);
      if (parsed.hostname) {
        egressHost = parsed.hostname.toLowerCase();
        allowHostSet.add(egressHost);
      }
    } catch {
      warnings.push(`MCP server "${name}" (${source}) has an invalid URL; skipped egress host extraction.`);
    }
  } else {
    warnings.push(`MCP server "${name}" (${source}) is ${transport} but missing a url.`);
  }

  const headers = redactMapEntries({
    entries: rawCfg.headers,
    kind: 'header',
    scopeName,
    serverPrefix,
    secretRefs,
    warnings,
  });

  return {
    ...base,
    url,
    headers,
    egress_host: egressHost,
  };
}

function translateCommands(openCodeData, warnings) {
  const translated = {};
  const sources = [openCodeData?.command, openCodeData?.commands].filter(isPlainObject);

  for (const map of sources) {
    for (const [name, def] of Object.entries(map)) {
      if (typeof def === 'string') {
        translated[name] = {
          description: '',
          template: def,
          ast_gate: { enabled: true, mode: 'block' },
          sandbox: { require_strict: false, strip_env: true },
        };
      } else if (isPlainObject(def)) {
        const template =
          typeof def.template === 'string'
            ? def.template
            : typeof def.command === 'string'
              ? def.command
              : '';
        const entry = {
          description: typeof def.description === 'string' ? def.description : '',
          template,
          ast_gate: { enabled: true, mode: 'block' },
          sandbox: { require_strict: false, strip_env: true },
        };
        if (typeof def.agent === 'string') entry.agent = def.agent;
        if (typeof def.model === 'string') entry.model = def.model;
        if (typeof def.subtask === 'boolean') entry.subtask = def.subtask;
        translated[name] = entry;
      } else {
        warnings.push(`Skipped custom command "${name}" from opencode.json: unsupported definition type.`);
      }
    }
  }

  return translated;
}

function isSupportedProvider(providerId, def) {
  const idLower = providerId.toLowerCase();
  if (FRONTIER_PROVIDER_IDS.has(idLower)) return true;
  if (!isPlainObject(def)) return false;
  if (typeof def.npm === 'string' && /openai-compatible|ollama/i.test(def.npm)) return true;
  const options = isPlainObject(def.options) ? def.options : {};
  const baseUrl = options.baseURL ?? options.baseUrl ?? def.baseURL ?? def.baseUrl ?? def.api;
  if (typeof baseUrl === 'string' && /^https?:\/\//i.test(baseUrl.trim())) return true;
  return false;
}

function translateProviders(openCodeData, secretRefs, warnings) {
  const configured = {};
  const result = {
    default_model: typeof openCodeData?.model === 'string' ? openCodeData.model : null,
    small_model: typeof openCodeData?.small_model === 'string' ? openCodeData.small_model : null,
    configured,
  };

  const rawProviders = isPlainObject(openCodeData?.provider)
    ? openCodeData.provider
    : isPlainObject(openCodeData?.providers)
      ? openCodeData.providers
      : null;

  if (!rawProviders) return result;

  for (const [id, def] of Object.entries(rawProviders)) {
    if (!isSupportedProvider(id, def)) {
      warnings.push(`Skipped provider "${id}": not in supported frontier, OpenAI-compatible, or Ollama endpoints.`);
      continue;
    }

    const scopeName = `provider:${id}`;
    const prefix = `PROVIDER_${sanitizeEnvName(id)}`;
    const entry = {};

    if (isPlainObject(def)) {
      if (typeof def.npm === 'string') entry.npm = def.npm;
      const options = isPlainObject(def.options) ? def.options : {};
      const baseUrl = options.baseURL ?? options.baseUrl ?? def.baseURL ?? def.baseUrl ?? def.api;
      if (typeof baseUrl === 'string' && baseUrl.trim().length > 0) {
        entry.base_url = baseUrl.trim();
      }
      const rawApiKey = options.apiKey ?? def.apiKey;
      if (typeof rawApiKey === 'string' && rawApiKey.trim().length > 0) {
        const providerKeyName = `${sanitizeEnvName(id)}_API_KEY`;
        const redacted = redactMapEntries({
          entries: { [providerKeyName]: rawApiKey },
          kind: 'env',
          scopeName,
          serverPrefix: prefix,
          secretRefs,
          warnings,
        });
        entry.api_key = redacted[providerKeyName];
      }
      if (isPlainObject(def.models)) {
        entry.models = Object.keys(def.models).sort();
      }
    }

    configured[id] = entry;
  }

  return result;
}

/**
 * Discovers OpenCode/AGENTS/MCP configs and translates them into a SSANJ policy object.
 */
export function migrateFromOpenCode({ cwd = process.cwd(), write = false, outPath } = {}) {
  const discovered = discoverConfigs(cwd);
  const warnings = [];
  const allowHostSet = new Set();
  const secretRefs = [];
  const mcpServers = {};

  const openCodeData = isPlainObject(discovered.opencodeJson?.data) ? discovered.opencodeJson.data : null;
  const mcpJsonData = isPlainObject(discovered.mcpJson?.data) ? discovered.mcpJson.data : null;

  if (openCodeData && isPlainObject(openCodeData.mcp)) {
    for (const [name, rawCfg] of Object.entries(openCodeData.mcp)) {
      const translated = translateMcpServer(name, rawCfg, 'opencode.json', allowHostSet, secretRefs, warnings);
      if (translated) {
        mcpServers[name] = translated;
      }
    }
  }

  if (mcpJsonData && isPlainObject(mcpJsonData.mcpServers)) {
    for (const [name, rawCfg] of Object.entries(mcpJsonData.mcpServers)) {
      if (Object.hasOwn(mcpServers, name)) {
        warnings.push(`MCP server "${name}" defined in both opencode.json and .mcp.json; using .mcp.json definition.`);
      }
      const translated = translateMcpServer(name, rawCfg, '.mcp.json', allowHostSet, secretRefs, warnings);
      if (translated) {
        mcpServers[name] = translated;
      }
    }
  }

  const allowHosts = [...allowHostSet].sort((a, b) => a.localeCompare(b));
  if (allowHosts.length > 0) {
    warnings.push(
      `Extracted ${allowHosts.length} remote MCP egress host(s) into egress_proxy.allow_hosts (needs_review: true): ${allowHosts.join(', ')}`
    );
  }

  const commands = translateCommands(openCodeData, warnings);
  const providers = translateProviders(openCodeData, secretRefs, warnings);

  const policy = {
    ssanj_version: SSANJ_VERSION,
    schema_version: '1.0',
    migrated_from: {
      opencode_json: discovered.opencodeJson
        ? toPortablePath(discovered.rootDir, discovered.opencodeJson.path)
        : null,
      mcp_json: discovered.mcpJson ? toPortablePath(discovered.rootDir, discovered.mcpJson.path) : null,
    },
    instructions: {
      agents_md: discovered.agentsMd.map((entry) => ({
        path: toPortablePath(discovered.rootDir, entry.path),
      })),
      skills: discovered.skillMd.map((entry) => ({
        name: entry.name,
        path: toPortablePath(discovered.rootDir, entry.path),
      })),
    },
    egress_proxy: {
      allow_hosts: allowHosts,
      needs_review: allowHosts.length > 0,
      secret_injection: 'egress_proxy',
      secret_refs: secretRefs,
    },
    sandbox: {
      require_strict: false,
      strip_env: true,
    },
    ast_gate: {
      enabled: true,
      mode: 'block',
    },
    mcp_servers: mcpServers,
    commands,
    providers,
  };

  const policyPath = outPath
    ? path.resolve(outPath)
    : path.join(discovered.rootDir, '.ssanj', 'policy.json');

  if (write) {
    fs.mkdirSync(path.dirname(policyPath), { recursive: true });
    fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`, 'utf8');
  }

  const summary = {
    rootDir: discovered.rootDir,
    written: Boolean(write),
    agentsMdCount: discovered.agentsMd.length,
    skillMdCount: discovered.skillMd.length,
    mcpServerCount: Object.keys(mcpServers).length,
    commandCount: Object.keys(commands).length,
    providerCount: Object.keys(providers.configured).length,
    redactedSecretCount: secretRefs.length,
    egressHostCount: allowHosts.length,
    needsReview: allowHosts.length > 0 || secretRefs.length > 0,
  };

  return {
    policyPath,
    policy,
    warnings,
    summary,
  };
}

/**
 * Probes a local Ollama daemon via GET /api/tags without throwing on network errors or timeouts.
 */
export async function detectOllama({ baseUrl = 'http://127.0.0.1:11434', timeoutMs = 1200 } = {}) {
  const normalizedBaseUrl = String(baseUrl).replace(/\/+$/, '');
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error(`Timed out after ${timeoutMs}ms`));
  }, timeoutMs);

  try {
    const response = await fetch(`${normalizedBaseUrl}/api/tags`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      signal: controller.signal,
    });

    if (!response.ok) {
      return {
        available: false,
        baseUrl: normalizedBaseUrl,
        models: [],
        error: `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}`,
      };
    }

    const payload = await response.json();
    const models = Array.isArray(payload?.models)
      ? payload.models
          .map((item) => (typeof item === 'string' ? item : item?.name))
          .filter((name) => typeof name === 'string' && name.length > 0)
      : [];

    return {
      available: true,
      baseUrl: normalizedBaseUrl,
      models,
    };
  } catch (err) {
    const message =
      controller.signal.aborted && controller.signal.reason instanceof Error
        ? controller.signal.reason.message
        : err instanceof Error
          ? err.message
          : String(err);

    return {
      available: false,
      baseUrl: normalizedBaseUrl,
      models: [],
      error: message,
    };
  } finally {
    clearTimeout(timer);
  }
}
