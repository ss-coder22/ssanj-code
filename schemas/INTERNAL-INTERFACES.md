# Internal Package Interface Contracts

All packages use zero-dependency Node.js >=22 ESM (`.mjs`). Root `VERSION` is `3.5.0`.

## 1. `@ssanj/verify` (`packages/ssanj-verify/src/index.mjs`) — MIT Open Source
- `canonicalizeJson(value) -> string`: Deterministic RFC 8785-style sorted-key JSON serialization.
- `sha256Hex(input: string | Buffer) -> string`: Lowercase hex SHA-256.
- `generateSigningKeyPair() -> { publicKeyPem: string, privateKeyPem: string, keyId: string }`: Ed25519 key pair.
- `createAuditChain({ privateKeyPem, keyId? }) -> { append(eventPayload), finalize(), toJsonl(), getHeadHash(), getEvents() }`
  - Each event contains:
    - `seq` (1-indexed integer)
    - `timestamp` (ISO-8601 UTC string)
    - `action` (string)
    - `ast_verdict` (`{ allowed: boolean, engine: string, findings: Array<object> }`)
    - `egress_log` (`Array<{ host: string, port?: number, allowed: boolean, status: number, reason?: string }>`)
    - `diff_sha256` (64-char hex SHA-256 of the exact UTF-8 Git diff string)
    - `prev_hash` (`"0".repeat(64)` for seq=1, else previous `event_hash`)
    - `event_hash` (`SHA256(prev_hash + canonicalizeJson(payloadWithoutHashAndSig))`)
    - `key_id` (string)
    - `signature` (base64 Ed25519 signature over UTF-8 `event_hash`)
- `verifyAuditBundle({ auditJsonl, publicKeyPem, diffText? }) -> { ok: boolean, eventCount: number, headHash: string | null, errors: Array<{ seq: number | null, code: string, message: string }> }`
- CLI: `packages/ssanj-verify/bin/ssanj-verify.mjs --audit <path> --pubkey <path> [--diff <path>] [--json]`
  - Exit codes: `0` valid, `1` verification mismatch / invalid schema / tampered signature or diff, `2` usage or I/O error.

## 2. `@ssanj/sandbox` (`packages/ssanj-sandbox/src/index.mjs`)
- `probeSandboxCapabilities() -> { platform, mode: 'strict' | 'degraded', unshareAvailable, userNamespacesAllowed, bwrapAvailable, seatbeltAvailable, notes: string[] }`
- `inspectAstPolicy({ code, filePath?, command? }) -> { allowed: boolean, engine: 'ast-tokenizer+shell-parser', riskLevel: 'low'|'medium'|'high'|'critical', findings: Array<{ ruleId: string, severity: string, message: string, snippet?: string }> }`
- `startEgressProxy({ allowHosts: string[], bindHost?: '127.0.0.1', port?: 0 }) -> Promise<{ url: string, host: string, port: number, getLog(): Array<object>, close(): Promise<void> }>`
  - Returns HTTP `403` for any host not matching `allowHosts` (exact or `*.domain` allowlist). Logs every attempted host.
- `runSandboxedCommand({ worktreePath, command, args?: string[], allowHosts?: string[], timeoutMs?: number, envAllow?: Record<string,string>, requireStrict?: boolean }) -> Promise<{ exitCode: number, stdout: string, stderr: string, mode: 'strict'|'degraded', backend: string, envStripped: boolean, egressLog: Array<object>, durationMs: number, timedOut: boolean }>`
- `generateSeatbeltProfile({ worktreePath, allowHosts }) -> string`
- `generateWindowsPolicy({ worktreePath, allowHosts }) -> object`

## 3. `@ssanj/migrate` (`packages/ssanj-migrate/src/index.mjs`)
- `discoverConfigs(cwd) -> { rootDir, agentsMd: Array<{path, content}>, skillMd: Array<{path, name, content}>, opencodeJson: {path, data} | null, mcpJson: {path, data} | null }`
- `migrateFromOpenCode({ cwd, write?: boolean, outPath?: string }) -> { policyPath, policy: object, warnings: string[], summary: object }`
- `detectOllama({ baseUrl?: 'http://127.0.0.1:11434', timeoutMs?: 1200 }) -> Promise<{ available: boolean, baseUrl: string, models: string[], error?: string }>`

## 4. `@ssanj/daemon` (`packages/ssanj-daemon/src/index.mjs`)
- `createDaemonServer({ repoRoot, port?: 0, host?: '127.0.0.1', allowHosts?: string[] }) -> Promise<{ server, url: string, port: number, close(): Promise<void> }>`
  - Endpoints:
    - `GET /v1/health`
    - `POST /v1/sessions`
    - `GET /v1/sessions/:id`
    - `POST /v1/swarm`
    - `GET /v1/sessions/:id/events` (SSE stream or `?format=json` snapshot)
    - `POST /v1/hunks/:id/approve`
    - `POST /v1/ci/verify`
- `runCiVerify({ repoRoot, diffText?, diffFile?, allowHosts?: string[], testCommand?: string, outputDir?: string, privateKeyPem?: string, publicKeyPem?: string }) -> Promise<{ exitCode: 0|1|2, status: 'pass'|'policy_violation'|'runtime_error', report: object, auditJsonl: string, publicKeyPem: string, diffText: string }>`
