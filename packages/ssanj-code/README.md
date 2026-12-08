# ssanj-code (v3.1.0)

**SSANJ.AI & SSANJ Code** — Autonomous 5-Plane Engineering Agent for Terminal, VS Code, Web, and Desktop.

## Install & Run Globally
```bash
npx ssanj-code
# or install globally:
npm i -g ssanj-code
ssanj
```

## Included v3.1 Capabilities
- **5-Plane ACID Safety:** Isolated shadow Git worktrees, WAL + LIFO Saga rollback, AST Gate, Embedded LSP, Egress Allowlist, and Hash-Chained Audit Log.
- **Native Multi-Model Streaming Function Calling:** OpenAI, Anthropic, and Gemini structured `tools` / `tool_calls` with automatic `<ssanj_tool>` XML fallback for local Ollama models.
- **Parallel Subagent Swarms + Auto-Compaction:** Concurrent research & code lanes with cross-lane conflict detection and rolling context compaction.
- **Real-Time Semantic Index & AST Call Graph:** Sub-50ms `/index find` & `/index callers` persisted to `.ssanj/index.json`.
- **Interactive Permission & Lifecycle Hooks:** `PreToolUse` / `PostToolUse` rules in `.ssanj/hooks.json` (`/hooks init`).
- **Universal MCP Client:** Zero-dependency `stdio` + `Streamable HTTP/SSE` with `.mcp.json` drop-in support and 10 one-command presets (`/mcp presets`).
