# SSANJ Code Studio (VS Code Extension v3.0.0)

Native VS Code companion for **SSANJ Code v3.0** (`orbzz.tech`) — zero external dependencies, speaking HMAC-SHA256 + ACP JSON-RPC 2.0 to your local 5-Plane daemon (`cli/ssanj-daemon.mjs`).

## Key Capabilities
- **Inline Per-Hunk Accept / Reject Diffs:** Open any shadow transaction file in VS Code's native side-by-side diff (`ssanj-base://` vs `ssanj-shadow://`) with inline olive decorations and CodeLens buttons (`Accept Hunk`, `Reject Hunk`, `Accept All`, `Reject All`).
- **Activity Bar Studio Sidebar:** Launch parallel subagent swarms, rewind shadow worktree checkpoints, commit or roll back transactions, and verify the hash-chained audit ledger in one click.
- **1-Click MCP Marketplace:** Install, connect, and toggle universal `stdio` and `Streamable HTTP` MCP servers (GitHub, Postgres, Linear, Figma, Playwright, Context7, Filesystem, Fetch, Memory, Slack).

## Quick Install (Local `.vsix` or Marketplace)
```bash
code --install-extension extensions/ssanj-vscode/ssanj-code-acp-3.0.0.vsix
```
Or publish to the VS Code Marketplace:
```bash
cd extensions/ssanj-vscode && npx @vscode/vsce publish
```
