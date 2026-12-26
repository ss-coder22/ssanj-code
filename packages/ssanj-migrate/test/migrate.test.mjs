import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { detectOllama, discoverConfigs, migrateFromOpenCode } from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const INSTALL_SH = path.join(REPO_ROOT, 'install.sh');

function makeTempDir(prefix = 'ssanj-migrate-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

function withTempDir(fn) {
  const dir = makeTempDir();
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function withServer(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

describe('discoverConfigs', () => {
  it('walks upward to nearest .git root and stops before parent directories above .git', () => {
    withTempDir((tmp) => {
      const outsideAgents = path.join(tmp, 'AGENTS.md');
      writeFile(outsideAgents, '# Outside repo\n');
      writeFile(path.join(tmp, 'opencode.json'), JSON.stringify({ mcp: { outside: { type: 'local', command: ['echo'] } } }));

      const repo = path.join(tmp, 'repo');
      fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
      const rootAgents = path.join(repo, 'AGENTS.md');
      const midDir = path.join(repo, 'packages', 'web');
      const midAgents = path.join(repo, 'packages', 'AGENTS.md');
      const cwdAgents = path.join(midDir, 'AGENTS.md');

      writeFile(rootAgents, '# Root\n');
      writeFile(midAgents, '# Packages\n');
      writeFile(cwdAgents, '# Web\n');

      const result = discoverConfigs(midDir);

      assert.equal(result.rootDir, repo);
      assert.deepEqual(
        result.agentsMd.map((a) => a.path),
        [rootAgents, midAgents, cwdAgents]
      );
      assert.equal(result.opencodeJson, null);
      assert.equal(result.mcpJson, null);
    });
  });

  it('discovers SKILL.md under direct, .opencode/skills, and skills paths while ignoring node_modules and .git', () => {
    withTempDir((tmp) => {
      const repo = path.join(tmp, 'project');
      fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
      const cwd = path.join(repo, 'apps', 'api');
      fs.mkdirSync(cwd, { recursive: true });

      const directSkill = path.join(repo, 'SKILL.md');
      const openCodeSkill = path.join(repo, '.opencode', 'skills', 'reviewer', 'SKILL.md');
      const nestedSkill = path.join(cwd, 'skills', 'db-migrator', 'SKILL.md');
      const nodeModulesSkill = path.join(repo, 'node_modules', 'pkg', 'SKILL.md');
      const gitSkill = path.join(repo, '.git', 'hooks', 'SKILL.md');

      writeFile(directSkill, '---\nname: root-guide\n---\n# Root\n');
      writeFile(openCodeSkill, '---\nname: "pr-reviewer"\n---\n# Review\n');
      writeFile(nestedSkill, '# DB Migrator without frontmatter\n');
      writeFile(nodeModulesSkill, '---\nname: ignored-nm\n---\n');
      writeFile(gitSkill, '---\nname: ignored-git\n---\n');

      const result = discoverConfigs(cwd);
      const discoveredPaths = result.skillMd.map((s) => s.path);
      const discoveredNames = result.skillMd.map((s) => s.name);

      assert.ok(discoveredPaths.includes(directSkill));
      assert.ok(discoveredPaths.includes(openCodeSkill));
      assert.ok(discoveredPaths.includes(nestedSkill));
      assert.ok(!discoveredPaths.includes(nodeModulesSkill));
      assert.ok(!discoveredPaths.includes(gitSkill));
      assert.ok(discoveredNames.includes('root-guide'));
      assert.ok(discoveredNames.includes('pr-reviewer'));
      assert.ok(discoveredNames.includes('db-migrator'));
    });
  });

  it('supports opencode.jsonc with comments, trailing commas, and URLs containing //', () => {
    withTempDir((tmp) => {
      const repo = path.join(tmp, 'jsonc-repo');
      fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
      writeFile(
        path.join(repo, 'opencode.jsonc'),
        `{
          // Line comment with trailing slash
          "mcp": {
            "remoteDocs": {
              "type": "remote",
              "url": "https://docs.example.com/mcp", /* inline block comment */
            },
          },
        }`
      );

      const result = discoverConfigs(repo);
      assert.ok(result.opencodeJson);
      assert.equal(result.opencodeJson.data.mcp.remoteDocs.url, 'https://docs.example.com/mcp');
    });
  });

  it('works cleanly when no .git directory exists', () => {
    withTempDir((tmp) => {
      const parent = path.join(tmp, 'no-git');
      const child = path.join(parent, 'sub');
      writeFile(path.join(parent, 'AGENTS.md'), '# Parent AGENTS\n');
      writeFile(path.join(parent, 'opencode.json'), JSON.stringify({ model: 'anthropic/claude-sonnet-4' }));
      writeFile(path.join(child, 'skills', 'alpha', 'SKILL.md'), '---\nname: alpha\n---\n');

      const result = discoverConfigs(child);
      assert.equal(result.rootDir, path.parse(child).root);
      assert.ok(result.agentsMd.some((a) => a.path === path.join(parent, 'AGENTS.md')));
      assert.equal(result.opencodeJson?.path, path.join(parent, 'opencode.json'));
      assert.ok(result.skillMd.some((s) => s.name === 'alpha'));
    });
  });
});

describe('migrateFromOpenCode', () => {
  it('translates opencode.json and .mcp.json servers, redacts secrets, extracts egress hosts, wraps commands, and writes policy', () => {
    withTempDir((tmp) => {
      const repo = path.join(tmp, 'workspace');
      fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
      const cwd = path.join(repo, 'services', 'core');

      writeFile(path.join(repo, 'AGENTS.md'), '# Root rules\n');
      writeFile(path.join(repo, '.opencode', 'skills', 'audit', 'SKILL.md'), '---\nname: audit\n---\n');

      const secretSk = 'sk-proj-SUPERSECRETVALUE987654';
      const secretBearer = 'tok_live_BEARERSECRET123456';
      const secretGh = 'ghp_FAKEGITHUBTOKEN00112233';
      const secretPass = 'correct-horse-battery-staple';
      const secretProvider = 'sk-ant-PROVIDERSECRET112233';

      writeFile(
        path.join(repo, 'opencode.json'),
        JSON.stringify(
          {
            model: 'anthropic/claude-sonnet-4',
            small_model: 'ollama/qwen2.5-coder:7b',
            mcp: {
              github: {
                type: 'local',
                command: ['npx', '-y', '@modelcontextprotocol/server-github'],
                environment: {
                  GITHUB_TOKEN: secretGh,
                  EXISTING_REF: '{env:SAFE_EXISTING_VAR}',
                  LOG_LEVEL: 'info',
                },
              },
              docs: {
                type: 'remote',
                url: 'https://mcp.zeta.example.com/v1',
                headers: {
                  Authorization: `Bearer ${secretBearer}`,
                  'X-Custom-Note': 'hello',
                },
              },
              events: {
                type: 'sse',
                url: 'https://alpha.example.com:8443/sse',
                headers: {
                  'X-API-Key': secretSk,
                },
              },
              dupDocs: {
                type: 'http',
                url: 'https://mcp.zeta.example.com/other',
              },
              shared: {
                type: 'stdio',
                command: 'node',
                args: ['old.mjs'],
              },
            },
            command: {
              lint: {
                description: 'Run linter safely',
                template: 'npm run lint',
                agent: 'reviewer',
              },
            },
            commands: {
              quickcheck: 'npm test',
            },
            provider: {
              anthropic: {
                options: {
                  apiKey: secretProvider,
                },
              },
              ollama: {
                npm: '@ai-sdk/openai-compatible',
                options: {
                  baseURL: 'http://127.0.0.1:11434/v1',
                },
                models: {
                  'qwen2.5-coder:7b': {},
                },
              },
              mysteryVendor: {
                models: {
                  'foo-1': {},
                },
              },
            },
          },
          null,
          2
        )
      );

      writeFile(
        path.join(cwd, '.mcp.json'),
        JSON.stringify(
          {
            mcpServers: {
              db: {
                command: 'node',
                args: ['db-mcp.mjs'],
                env: {
                  DB_PASSWORD: secretPass,
                  CUSTOM_SECRET_HOLDER: secretSk,
                  PRE_REF: '${ALREADY_REF}',
                },
              },
              shared: {
                type: 'stdio',
                command: 'node',
                args: ['new.mjs'],
              },
            },
          },
          null,
          2
        )
      );

      // First run with write: false
      const dry = migrateFromOpenCode({ cwd, write: false });
      assert.equal(fs.existsSync(dry.policyPath), false);
      assert.equal(dry.summary.written, false);
      assert.equal(dry.policyPath, path.join(repo, '.ssanj', 'policy.json'));

      // Now run with write: true
      const result = migrateFromOpenCode({ cwd, write: true });
      assert.equal(result.summary.written, true);
      assert.ok(fs.existsSync(result.policyPath));

      const writtenPolicy = JSON.parse(fs.readFileSync(result.policyPath, 'utf8'));
      assert.deepEqual(writtenPolicy, result.policy);

      // Version & instructions
      assert.equal(result.policy.ssanj_version, '3.5.0');
      assert.deepEqual(result.policy.instructions.agents_md, [{ path: 'AGENTS.md' }]);
      assert.deepEqual(result.policy.instructions.skills, [
        { name: 'audit', path: '.opencode/skills/audit/SKILL.md' },
      ]);

      // MCP translation & override
      assert.equal(result.policy.mcp_servers.github.transport, 'stdio');
      assert.equal(result.policy.mcp_servers.github.command, 'npx');
      assert.deepEqual(result.policy.mcp_servers.github.args, ['-y', '@modelcontextprotocol/server-github']);
      assert.equal(result.policy.mcp_servers.github.env.GITHUB_TOKEN, '${GITHUB_TOKEN}');
      assert.equal(result.policy.mcp_servers.github.env.EXISTING_REF, '${SAFE_EXISTING_VAR}');
      assert.equal(result.policy.mcp_servers.github.env.LOG_LEVEL, 'info');

      assert.equal(result.policy.mcp_servers.docs.transport, 'http');
      assert.equal(result.policy.mcp_servers.docs.headers.Authorization, 'Bearer ${MCP_DOCS_TOKEN}');
      assert.equal(result.policy.mcp_servers.docs.headers['X-Custom-Note'], 'hello');

      assert.equal(result.policy.mcp_servers.events.transport, 'sse');
      assert.equal(result.policy.mcp_servers.events.headers['X-API-Key'], '${MCP_EVENTS_X_API_KEY}');

      assert.equal(result.policy.mcp_servers.db.env.DB_PASSWORD, '${DB_PASSWORD}');
      assert.equal(result.policy.mcp_servers.db.env.CUSTOM_SECRET_HOLDER, '${CUSTOM_SECRET_HOLDER}');
      assert.equal(result.policy.mcp_servers.db.env.PRE_REF, '${ALREADY_REF}');

      assert.equal(result.policy.mcp_servers.shared.source, '.mcp.json');
      assert.deepEqual(result.policy.mcp_servers.shared.args, ['new.mjs']);

      // Egress allowlist deduplicated & sorted
      assert.deepEqual(result.policy.egress_proxy.allow_hosts, [
        'alpha.example.com',
        'mcp.zeta.example.com',
      ]);
      assert.equal(result.policy.egress_proxy.needs_review, true);
      assert.ok(result.warnings.some((w) => w.includes('needs_review: true')));

      // Commands wrapped with AST gate + sandbox
      assert.deepEqual(result.policy.commands.lint.ast_gate, { enabled: true, mode: 'block' });
      assert.deepEqual(result.policy.commands.lint.sandbox, { require_strict: false, strip_env: true });
      assert.equal(result.policy.commands.quickcheck.template, 'npm test');
      assert.deepEqual(result.policy.commands.quickcheck.ast_gate, { enabled: true, mode: 'block' });
      assert.deepEqual(result.policy.commands.quickcheck.sandbox, { require_strict: false, strip_env: true });

      // Providers filtered & provider key redacted
      assert.equal(result.policy.providers.configured.anthropic.api_key, '${ANTHROPIC_API_KEY}');
      assert.equal(result.policy.providers.configured.ollama.base_url, 'http://127.0.0.1:11434/v1');
      assert.equal(Object.hasOwn(result.policy.providers.configured, 'mysteryVendor'), false);

      // No plaintext secrets leaked anywhere in output
      const serialized = JSON.stringify(result);
      for (const secret of [secretSk, secretBearer, secretGh, secretPass, secretProvider]) {
        assert.equal(serialized.includes(secret), false, 'Plaintext secret must never appear in migration output');
      }
      assert.ok(result.warnings.some((w) => w.toLowerCase().includes('egress proxy')));
    });
  });

  it('supports custom outPath and handles invalid remote MCP URLs gracefully', () => {
    withTempDir((tmp) => {
      fs.mkdirSync(path.join(tmp, '.git'), { recursive: true });
      writeFile(
        path.join(tmp, 'opencode.json'),
        JSON.stringify({
          mcp: {
            broken: { type: 'http', url: 'not-a-valid-url' },
          },
        })
      );
      const customOut = path.join(tmp, 'custom', 'out.json');
      const result = migrateFromOpenCode({ cwd: tmp, write: true, outPath: customOut });
      assert.equal(result.policyPath, customOut);
      assert.ok(fs.existsSync(customOut));
      assert.deepEqual(result.policy.egress_proxy.allow_hosts, []);
      assert.ok(result.warnings.some((w) => w.includes('invalid URL')));
    });
  });
});

describe('detectOllama', () => {
  it('returns available=true and model names from mock /api/tags server', async () => {
    await withServer(
      (req, res) => {
        assert.equal(req.url, '/api/tags');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            models: [{ name: 'qwen2.5-coder:7b' }, { name: 'llama3.2:3b' }],
          })
        );
      },
      async (baseUrl) => {
        const res = await detectOllama({ baseUrl: `${baseUrl}/`, timeoutMs: 1200 });
        assert.deepEqual(res, {
          available: true,
          baseUrl,
          models: ['qwen2.5-coder:7b', 'llama3.2:3b'],
        });
      }
    );
  });

  it('returns available=false cleanly for non-2xx HTTP status', async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(503, 'Service Unavailable');
        res.end('down');
      },
      async (baseUrl) => {
        const res = await detectOllama({ baseUrl, timeoutMs: 1200 });
        assert.equal(res.available, false);
        assert.equal(res.baseUrl, baseUrl);
        assert.deepEqual(res.models, []);
        assert.match(res.error ?? '', /503/);
      }
    );
  });

  it('returns available=false cleanly on timeout', async () => {
    await withServer(
      (_req, res) => {
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ models: [] }));
          }
        }, 500);
      },
      async (baseUrl) => {
        const res = await detectOllama({ baseUrl, timeoutMs: 60 });
        assert.equal(res.available, false);
        assert.deepEqual(res.models, []);
        assert.match(res.error ?? '', /Timed out/i);
      }
    );
  });

  it('returns available=false cleanly on unreachable port', async () => {
    const server = http.createServer();
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    await new Promise((resolve) => server.close(resolve));

    const baseUrl = `http://127.0.0.1:${port}`;
    const res = await detectOllama({ baseUrl, timeoutMs: 500 });
    assert.equal(res.available, false);
    assert.equal(res.baseUrl, baseUrl);
    assert.deepEqual(res.models, []);
    assert.ok(typeof res.error === 'string' && res.error.length > 0);
  });
});

describe('install.sh and packaging templates', () => {
  it('install.sh passes syntax check and --dry-run under both sh and bash without writing files', (t) => {
    if (!fs.existsSync(INSTALL_SH)) {
      t.skip('install.sh not yet present in monorepo (owned by packaging lane)');
      return;
    }
    const version = fs.readFileSync(path.join(REPO_ROOT, 'VERSION'), 'utf8').trim();
    const siteCfgPath = path.join(REPO_ROOT, 'site.config.json');
    const baseUrl = fs.existsSync(siteCfgPath)
      ? `${JSON.parse(fs.readFileSync(siteCfgPath, 'utf8')).siteBaseUrl.replace(/\/+$/, '')}/releases/`
      : 'https://ss-coder22.github.io/ssanj-code/releases/';
    const escapedBaseUrl = baseUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const escapedVersion = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

    withTempDir((tmp) => {
      const prefix = path.join(tmp, 'install-prefix');
      execFileSync('sh', ['-n', INSTALL_SH], { encoding: 'utf8' });

      for (const shell of ['sh', 'bash']) {
        const output = execFileSync(
          shell,
          [
            INSTALL_SH,
            '--dry-run',
            '--version',
            version,
            '--prefix',
            prefix,
            '--base-url',
            baseUrl,
          ],
          { encoding: 'utf8' }
        );
        assert.match(output, /dry-run/i);
        assert.match(
          output,
          new RegExp(`${escapedBaseUrl}v${escapedVersion}/ssanj-code-v${escapedVersion}-(?:linux|darwin)-(?:arm64|x64)\\.tar\\.gz`)
        );
        assert.match(output, /SHA-256/i);
        assert.match(output, /ssanj init --from-opencode/);
        assert.equal(fs.existsSync(prefix), false);
      }
    });
  });

  it('onboarding and packaging files stay free of legacy domains and stray MIT claims', (t) => {
    const version = fs.readFileSync(path.join(REPO_ROOT, 'VERSION'), 'utf8').trim();
    const siteCfgPath = path.join(REPO_ROOT, 'site.config.json');
    const expectedHomepage = fs.existsSync(siteCfgPath)
      ? JSON.parse(fs.readFileSync(siteCfgPath, 'utf8')).siteBaseUrl.replace(/\/+$/, '')
      : 'https://ss-coder22.github.io/ssanj-code';
    const migratePkg = path.join(REPO_ROOT, 'packages', 'ssanj-migrate', 'package.json');
    const optionalFiles = [
      INSTALL_SH,
      path.join(REPO_ROOT, 'packaging', 'homebrew', 'ssanj.rb'),
      path.join(REPO_ROOT, 'packaging', 'npm', 'package.json'),
    ];
    const files = [migratePkg, ...optionalFiles.filter((f) => fs.existsSync(f))];
    const legacyDomainRe = new RegExp(['orbzz', 'tech'].join('\\.'), 'i');
    const mitClaimRe = new RegExp(['MIT', 'License'].join('\\s+'), 'i');

    for (const file of files) {
      const text = fs.readFileSync(file, 'utf8');
      assert.equal(legacyDomainRe.test(text), false, `${file} must not reference legacy domain`);
      assert.equal(mitClaimRe.test(text), false, `${file} must not claim a stray permissive license`);
      assert.equal(/windows/i.test(text), false, `${file} must not include Windows-first wording`);
    }

    const formulaPath = path.join(REPO_ROOT, 'packaging', 'homebrew', 'ssanj.rb');
    if (fs.existsSync(formulaPath)) {
      const formula = fs.readFileSync(formulaPath, 'utf8');
      for (const placeholder of [
        'REPLACE_WITH_TAGGED_RELEASE_SHA256_DARWIN_ARM64',
        'REPLACE_WITH_TAGGED_RELEASE_SHA256_DARWIN_X64',
        'REPLACE_WITH_TAGGED_RELEASE_SHA256_LINUX_ARM64',
        'REPLACE_WITH_TAGGED_RELEASE_SHA256_LINUX_X64',
      ]) {
        assert.ok(formula.includes(placeholder), `Missing placeholder ${placeholder}`);
      }
    }

    const npmPkgPath = path.join(REPO_ROOT, 'packaging', 'npm', 'package.json');
    if (fs.existsSync(npmPkgPath)) {
      const npmPkg = JSON.parse(fs.readFileSync(npmPkgPath, 'utf8'));
      assert.equal(npmPkg.name, 'ssanj-code-cli');
      assert.equal(npmPkg.version, version);
      assert.ok(
        npmPkg.license === 'SEE LICENSE IN ../../PROPRIETARY-EULA.md' ||
          npmPkg.license === 'SEE LICENSE IN ../../LICENSE',
        `Unexpected license: ${npmPkg.license}`
      );
      assert.equal(String(npmPkg.homepage ?? '').replace(/\/+$/, ''), expectedHomepage);
    } else {
      t.diagnostic('packaging/npm/package.json not yet present; verified packages/ssanj-migrate/package.json');
    }
  });
});
