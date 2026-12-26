# ssanj-code (v3.5.0)

**SSANJ.AI & SSANJ Code** — Verifiable, Egress-Safe AI Coding Runtime with Policy-as-Code, Host Credential Broker, Kill Switch, Shadow Git Worktrees, and Ed25519 Signed Proof Bundles.

## Install & Run
```bash
npx ssanj-code
# or install globally:
npm i -g ssanj-code
ssanj --version
```

## Unified CLI Commands (v3.5.0)
- `ssanj wrap [--policy ssanj.policy.yaml] [--require-strict] [--allow-host <host>] [--bundle-out <dir>] [--auto-apply] [--unlock-protected] -- <cmd> [args...]` — Run any agent or command in an isolated shadow Git worktree with `env -i`, mount/PID/network namespaces, default-deny `127.0.0.1` egress proxy (`HTTP 403`), ephemeral credential broker, and Ed25519-signed Proof Bundle (`audit.jsonl`, `public.pem`, `patch.diff`, `report.json`).
- `ssanj kill <run-id> | --all` — Revoke the run's ephemeral token immediately via sentinel file, `SIGKILL` the entire process tree in `<1000 ms`, append a signed `kill_switch_triggered` event to `audit.jsonl`, and preserve the shadow worktree for forensics.
- `ssanj ps [--active] [--json]` — List wrapped runs and live process status.
- `ssanj init --from-opencode` — Migrate `AGENTS.md`, `SKILL.md`, `opencode.json`, and `.mcp.json` into `.ssanj/policy.json` with literal secret redaction.
- `ssanj serve` / `ssanj attach` — Localhost daemon server & session event attachment.
- `ssanj ci verify` — Verify a diff inside an isolated shadow worktree and emit a signed Proof Bundle.
- `ssanj verify --audit <path> --pubkey <path> [--diff <path>] [--json]` — Offline cryptographic verification of Proof Bundles.
- `ssanj sandbox probe` — Report honest sandbox capabilities (`strict` vs `degraded`).
- `ssanj ollama detect` — Detect local Ollama runtime and available models.

## Interactive Studio & Track A Engines
- `ssanj` / `ssanj --code` / `ssanj -p "<prompt>"` — Full-screen Studio UI or lean 6-Plane REPL.
- `ssanj --demo-run` / `ssanj --doctor` / `ssanj --dots-daemon` / `ssanj --companion`
- `ssanj --benchmark` / `ssanj --eval` / `ssanj --daemon` / `ssanj local`

## License
Proprietary — see `../../PROPRIETARY-EULA.md`.
