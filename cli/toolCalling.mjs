// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Phase 1: True Multi-Model Streaming Function Calling Engine for SSANJ Code v3.1
// Supports native OpenAI/OpenRouter/Orbzz tool_calls, Anthropic tool_use, Gemini functionCall,
// AND automatic <ssanj_tool> XML fallback for local Ollama / non-tool models.

/**
 * Canonical JSON-Schema tool definitions for SSANJ Code autonomous agents.
 */
export function buildCoreToolSchemas({ readOnly = false } = {}) {
  const tools = [
    {
      name: "glob",
      description: "Find files in the workspace matching a glob pattern (e.g. '**/*.ts', 'src/**/*.tsx').",
      parameters: {
        type: "object",
        properties: {
          pattern: { type: "string", description: "Glob pattern to match file paths." },
        },
        required: ["pattern"],
      },
    },
    {
      name: "read_file",
      description: "Read a slice of lines from a workspace file with line numbers.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string", description: "Relative file path from workspace root." },
          startLine: { type: "integer", description: "1-based starting line number (default 1)." },
          endLine: { type: "integer", description: "1-based ending line number (default startLine+140)." },
        },
        required: ["path"],
      },
    },
    {
      name: "grep",
      description: "Fast regex/text search across workspace files.",
      parameters: {
        type: "object",
        properties: {
          query: { type: "string", description: "Search string or regular expression." },
        },
        required: ["query"],
      },
    },
    {
      name: "symbol_search",
      description: "Sub-50ms semantic + AST symbol and call-graph search across the indexed repository.",
      parameters: {
        type: "object",
        properties: {
          query: { type: "string", description: "Symbol name, concept, or function/type query." },
          mode: {
            type: "string",
            enum: ["search", "callers", "outline"],
            description: "search = semantic/symbol lookup; callers = find call-graph callers; outline = list symbols in a file.",
          },
          limit: { type: "integer", description: "Max results (default 12)." },
        },
        required: ["query"],
      },
    },
  ];

  if (!readOnly) {
    tools.push(
      {
        name: "apply_patch",
        description: "Apply a surgical search-and-replace patch inside the active shadow worktree (AST + LSP verified).",
        parameters: {
          type: "object",
          properties: {
            path: { type: "string", description: "Relative file path to modify or create." },
            oldText: { type: "string", description: "Exact or whitespace-similar text block to replace (empty to create/overwrite)." },
            newText: { type: "string", description: "Replacement text block." },
          },
          required: ["path", "newText"],
        },
      },
      {
        name: "run_command",
        description: "Execute a shell command (tests, typecheck, lint, build) inside the shadow worktree, gated by AST & Hooks.",
        parameters: {
          type: "object",
          properties: {
            cmd: { type: "string", description: "Shell command to run." },
          },
          required: ["cmd"],
        },
      },
      {
        name: "spawn_subagent",
        description: "Delegate an independent research or code slice to an isolated subagent worker.",
        parameters: {
          type: "object",
          properties: {
            task: { type: "string", description: "Clear task instructions for the subagent." },
            mode: { type: "string", enum: ["research", "code"], description: "Read-only research or isolated shadow worktree code mode." },
            role: { type: "string", enum: ["architect", "dev", "qa", "security", "devops"], description: "Worker role." },
          },
          required: ["task"],
        },
      },
    );
  }

  return tools;
}

/**
 * Converts live connected MCP tools into canonical tool schemas (`mcp__<server>__<tool>`).
 */
export function buildMcpToolSchemas(mcpManager) {
  if (!mcpManager || !mcpManager.toolCache) return [];
  const schemas = [];
  for (const [server, tools] of mcpManager.toolCache.entries()) {
    if (!Array.isArray(tools)) continue;
    for (const t of tools.slice(0, 30)) {
      schemas.push({
        name: `mcp__${server}__${t.name}`,
        description: `[MCP:${server}] ${String(t.description || t.name).slice(0, 180)}`,
        parameters:
          t.inputSchema && typeof t.inputSchema === "object"
            ? t.inputSchema
            : { type: "object", properties: {} },
      });
    }
  }
  return schemas;
}

/**
 * Provider-specific native tool schema encoders.
 */
export function toOpenAiTools(canonicalTools) {
  return canonicalTools.map((t) => ({
    type: "function",
    function: {
      name: t.name,
      description: t.description,
      parameters: t.parameters || { type: "object", properties: {} },
    },
  }));
}

export function toAnthropicTools(canonicalTools) {
  return canonicalTools.map((t) => ({
    name: t.name,
    description: t.description,
    input_schema: t.parameters || { type: "object", properties: {} },
  }));
}

export function toGeminiTools(canonicalTools) {
  return [
    {
      functionDeclarations: canonicalTools.map((t) => ({
        name: t.name,
        description: t.description,
        parameters: t.parameters || { type: "object", properties: {} },
      })),
    },
  ];
}

/**
 * Safe JSON arguments parser for streamed/partial function arguments.
 */
function safeParseArgs(raw) {
  if (raw && typeof raw === "object") return raw;
  const s = String(raw || "").trim();
  if (!s) return {};
  try {
    return JSON.parse(s);
  } catch {
    // Attempt light recovery if trailing whitespace/newlines or single trailing comma
    try {
      return JSON.parse(s.replace(/,\s*([}\]])/g, "$1"));
    } catch {
      return { _raw: s };
    }
  }
}

/**
 * Extracts <ssanj_tool>{...}</ssanj_tool> tags as fallback for Ollama / models without native tool_calls.
 */
export function parseXmlToolCalls(text) {
  const calls = [];
  const re = /<ssanj_tool>\s*(\{[\s\S]*?\})\s*<\/ssanj_tool>/g;
  let m;
  let idx = 0;
  while ((m = re.exec(String(text || ""))) !== null) {
    try {
      const parsed = JSON.parse(m[1]);
      if (parsed && typeof parsed.tool === "string") {
        calls.push({
          id: `xml_call_${++idx}`,
          name: parsed.tool,
          args: parsed.args && typeof parsed.args === "object" ? parsed.args : {},
          source: "xml_fallback",
        });
      }
    } catch {}
  }
  return calls;
}

/**
 * Stateful SSE Streaming Accumulator that normalizes tool calls across:
 *   - OpenAI / OpenRouter / Orbzz / DeepSeek / Groq (`choices[0].delta.tool_calls` & non-streaming `message.tool_calls`)
 *   - Anthropic Messages API (`content_block_start` tool_use + `input_json_delta`)
 *   - Google Gemini API (`candidates[0].content.parts[].functionCall`)
 *   - Fallback XML (`<ssanj_tool>`) when no native tool calls were emitted
 */
export class StreamToolCallAccumulator {
  constructor() {
    this.text = "";
    this.openaiByIndex = new Map();
    this.anthropicByIndex = new Map();
    this.geminiCalls = [];
    this.finishReason = null;
  }

  /**
   * Feed one parsed JSON SSE chunk or full non-streaming completion response.
   * Returns any newly emitted visible text token string.
   */
  feed(parsed) {
    if (!parsed || typeof parsed !== "object") return "";
    let emittedText = "";

    // 1. Orbzz / custom simple stream `{ token: "..." }` or `{ tool_calls: [...] }`
    if (typeof parsed.token === "string") {
      emittedText += parsed.token;
    }
    if (Array.isArray(parsed.tool_calls)) {
      this._ingestOpenAiToolCalls(parsed.tool_calls);
    }

    // 2. OpenAI / OpenRouter / Ollama /v1/chat/completions (streaming delta OR full message)
    const choice = parsed?.choices?.[0];
    if (choice) {
      if (choice.finish_reason) this.finishReason = choice.finish_reason;
      const delta = choice.delta;
      if (delta) {
        if (typeof delta.content === "string") emittedText += delta.content;
        if (Array.isArray(delta.tool_calls)) {
          this._ingestOpenAiToolCalls(delta.tool_calls);
        }
      }
      const msg = choice.message;
      if (msg) {
        if (typeof msg.content === "string") emittedText += msg.content;
        if (Array.isArray(msg.tool_calls)) {
          this._ingestOpenAiToolCalls(msg.tool_calls);
        }
      }
    }

    // 3. Anthropic Messages API SSE (`content_block_start`, `content_block_delta`, or full `content[]`)
    if (parsed.type === "content_block_start" && parsed.content_block?.type === "tool_use") {
      const idx = Number(parsed.index ?? this.anthropicByIndex.size);
      this.anthropicByIndex.set(idx, {
        id: parsed.content_block.id || `anth_${idx}`,
        name: parsed.content_block.name || "",
        argsBuf: parsed.content_block.input && Object.keys(parsed.content_block.input).length
          ? JSON.stringify(parsed.content_block.input)
          : "",
      });
    } else if (parsed.type === "content_block_delta") {
      const idx = Number(parsed.index ?? 0);
      if (parsed.delta?.type === "text_delta" && typeof parsed.delta.text === "string") {
        emittedText += parsed.delta.text;
      } else if (parsed.delta?.type === "input_json_delta" && typeof parsed.delta.partial_json === "string") {
        const entry = this.anthropicByIndex.get(idx);
        if (entry) entry.argsBuf += parsed.delta.partial_json;
      }
    } else if (Array.isArray(parsed.content)) {
      for (let i = 0; i < parsed.content.length; i++) {
        const blk = parsed.content[i];
        if (blk?.type === "text" && typeof blk.text === "string") emittedText += blk.text;
        if (blk?.type === "tool_use" && blk.name) {
          this.anthropicByIndex.set(i, {
            id: blk.id || `anth_${i}`,
            name: blk.name,
            argsBuf: JSON.stringify(blk.input || {}),
          });
        }
      }
    }

    // 4. Google Gemini API (`candidates[0].content.parts[]`)
    const parts = parsed?.candidates?.[0]?.content?.parts;
    if (Array.isArray(parts)) {
      for (const p of parts) {
        if (typeof p.text === "string") emittedText += p.text;
        if (p.functionCall && typeof p.functionCall.name === "string") {
          this.geminiCalls.push({
            id: `gem_${this.geminiCalls.length + 1}`,
            name: p.functionCall.name,
            args: p.functionCall.args && typeof p.functionCall.args === "object" ? p.functionCall.args : {},
            source: "gemini_native",
          });
        }
      }
    }

    if (emittedText) this.text += emittedText;
    return emittedText;
  }

  _ingestOpenAiToolCalls(list) {
    for (let k = 0; k < list.length; k++) {
      const tc = list[k];
      if (!tc) continue;
      const idx = tc.index !== undefined ? Number(tc.index) : k;
      let slot = this.openaiByIndex.get(idx);
      if (!slot) {
        slot = { id: tc.id || `call_${idx + 1}`, name: "", argsBuf: "" };
        this.openaiByIndex.set(idx, slot);
      }
      if (tc.id) slot.id = tc.id;
      if (tc.function?.name) slot.name += tc.function.name;
      if (typeof tc.function?.arguments === "string") slot.argsBuf += tc.function.arguments;
      else if (tc.function?.arguments && typeof tc.function.arguments === "object") {
        slot.argsBuf = JSON.stringify(tc.function.arguments);
      }
    }
  }

  /**
   * Returns finalized `{ text, toolCalls, mode }` — preferring native structured tool calls
   * and gracefully falling back to XML `<ssanj_tool>` tags if none were emitted.
   */
  finalize() {
    const nativeCalls = [];

    for (const [, slot] of [...this.openaiByIndex.entries()].sort((a, b) => a[0] - b[0])) {
      if (!slot.name) continue;
      nativeCalls.push({
        id: slot.id,
        name: slot.name,
        args: safeParseArgs(slot.argsBuf),
        source: "openai_native",
      });
    }

    for (const [, slot] of [...this.anthropicByIndex.entries()].sort((a, b) => a[0] - b[0])) {
      if (!slot.name) continue;
      nativeCalls.push({
        id: slot.id,
        name: slot.name,
        args: safeParseArgs(slot.argsBuf),
        source: "anthropic_native",
      });
    }

    for (const gc of this.geminiCalls) {
      nativeCalls.push(gc);
    }

    if (nativeCalls.length > 0) {
      return { text: this.text, toolCalls: nativeCalls, mode: "native_json" };
    }

    const xmlCalls = parseXmlToolCalls(this.text);
    return {
      text: this.text,
      toolCalls: xmlCalls,
      mode: xmlCalls.length > 0 ? "xml_fallback" : "text_only",
    };
  }
}

/**
 * Normalizes a tool call into `{ toolName, args }`, automatically routing `mcp__srv__tool`
 * into `{ toolName: "mcp_call", args: { server, tool, arguments } }`.
 */
export function normalizeToolDispatch(call) {
  const name = String(call?.name || call?.tool || "").trim();
  const args = call?.args && typeof call.args === "object" ? call.args : {};
  if (name.startsWith("mcp__")) {
    const parts = name.split("__");
    if (parts.length >= 3) {
      return {
        toolName: "mcp_call",
        args: { server: parts[1], tool: parts.slice(2).join("__"), arguments: args },
      };
    }
  }
  return { toolName: name, args };
}

/**
 * Formats an assistant tool-calling turn + tool execution results in OpenAI-compatible message format.
 */
export function buildOpenAiToolHistoryMessages(assistantText, toolCalls, toolResults) {
  const nativeCalls = toolCalls.filter((c) => c.source !== "xml_fallback");
  if (nativeCalls.length === 0) {
    const combined = toolResults
      .map((r, i) => `[Tool Output for ${toolCalls[i]?.name || "tool"}]\n${r.output}`)
      .join("\n\n");
    return [
      { role: "assistant", content: assistantText || "" },
      { role: "user", content: combined },
    ];
  }

  const msgs = [
    {
      role: "assistant",
      content: assistantText || null,
      tool_calls: nativeCalls.map((c) => ({
        id: c.id,
        type: "function",
        function: { name: c.name, arguments: JSON.stringify(c.args || {}) },
      })),
    },
  ];
  for (let i = 0; i < nativeCalls.length; i++) {
    msgs.push({
      role: "tool",
      tool_call_id: nativeCalls[i].id,
      name: nativeCalls[i].name,
      content: String(toolResults[i]?.output || ""),
    });
  }
  return msgs;
}
