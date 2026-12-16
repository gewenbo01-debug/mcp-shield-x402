# MCP Shield x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-mcp-shield-x402-df5756d4/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-mcp-shield-x402-df5756d4)

[![MCP Shield x402 MCP connector](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/mcp-shield-x402/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/mcp-shield-x402)

Live Remote MCP Security Scanner, Tool-Poisoning Detector, x402 Deep Audit API (`$0.01` Base USDC), and `$29` **MCP Security & Production Hardening Kit**.

## Capabilities
- **Free Quick Scanner (`GET /api/scan-lite?url=...`)**: Connects to any public Streamable HTTP MCP server (`initialize` + `tools/list`) with strict SSRF protection and detects hidden `<IMPORTANT>` prompt injections, zero-width Unicode tricks, unconstrained schemas, and missing `readOnlyHint`/`destructiveHint` annotations.
- **Paid Deep Audit (`GET /api/deep-scan?url=...`)**: `$0.01` USDC on Base via x402 (PayAI Facilitator). Audits `prompts/list`, `resources/list`, OAuth/x402 metadata, CORS exposure, and outputs an allow/block policy.
- **Streamable HTTP MCP Server (`POST /mcp`)**: Exposes `scan_mcp_quick` (free) and `audit_mcp_deep` (`$0.01` Base USDC).
- **$29 MCP Hardening Kit ZIP**: 7 production Node.js & GitHub Actions hardening modules, delivered automatically after on-chain Base/Polygon/Ethereum USDC TX verification (`POST /api/verify-tx`), PayPal, or [psyverse.fun/payment](https://psyverse.fun/payment).

## Local `stdio` MCP & CLI (Zero Dependencies)

```bash
# Scan any public remote MCP URL from your terminal
npx -y github:gewenbo01-debug/mcp-shield-x402 --scan https://payrail-radar.vercel.app/mcp

# Offline scan of an exported tools.json manifest
npx -y github:gewenbo01-debug/mcp-shield-x402 --scan-file ./tools.json
```

Claude Desktop / Cursor `mcpServers` config:

```json
{
  "mcpServers": {
    "mcp-shield-x402": {
      "command": "npx",
      "args": ["-y", "github:gewenbo01-debug/mcp-shield-x402", "--stdio"]
    }
  }
}
```

## Glama MCP Connector
Inspect tool quality scores and run online checks via [Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/mcp-shield-x402).
