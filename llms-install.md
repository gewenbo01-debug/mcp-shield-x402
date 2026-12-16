# Installing MCP Shield x402 in Cline

MCP Shield x402 scans any public Streamable HTTP MCP server (`initialize` + `tools/list`) with SSRF protection to detect `<IMPORTANT>` tool poisoning, zero-width Unicode tricks, unconstrained schemas, and missing `readOnlyHint`/`destructiveHint` annotations.

**Zero API keys and zero external dependencies required** (Node.js 20+).

## Option 1 — Remote Streamable HTTP (Recommended, Zero Local Install)

Add this entry to your Cline MCP settings (`cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "mcp-shield-x402": {
      "url": "https://mcp-shield.psyverse.fun/mcp",
      "type": "streamableHttp"
    }
  }
}
```

## Option 2 — Local stdio MCP (Zero Dependencies)

```json
{
  "mcpServers": {
    "mcp-shield-x402": {
      "command": "npx",
      "args": ["-y", "github:gewenbo01-debug/mcp-shield-x402", "--stdio"],
      "disabled": false,
      "autoApprove": ["scan_mcp_quick"]
    }
  }
}
```

## Verification

Run locally in terminal to confirm exit code `0`:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | npx -y github:gewenbo01-debug/mcp-shield-x402 --stdio
```

Available read-only tools:
- `scan_mcp_quick` (Free) — Live SSRF-safe MCP tool-poisoning & annotation audit
- `audit_mcp_deep` (Optional `$0.01` Base USDC via x402) — Deep 12-control audit (`prompts/list`, `resources/list`, OAuth/x402 metadata)
