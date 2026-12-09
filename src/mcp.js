/**
 * Streamable HTTP MCP Server (JSON-RPC 2.0) for MCP Shield x402.
 */

import { PRICING, SERVICE_ID, SERVICE_VERSION } from "./config.js";
import { runDeepAudit, runQuickScan } from "./scanner.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

export const MCP_TOOLS = [
  {
    name: "scan_mcp_quick",
    description:
      "FREE. Scan a public remote MCP endpoint for tool poisoning, prompt injection markers, missing readOnlyHint/destructiveHint annotations, and SSRF-prone schema patterns.",
    annotations: {
      title: "Quick MCP Security & Poisoning Scan",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public HTTPS Streamable HTTP MCP URL to scan" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "audit_mcp_deep",
    description:
      "PAID ($0.01 USDC on Base via x402). Run a full 12-control MCP security audit including prompts/list, resources/list, OAuth/x402 metadata checks, and recommended allow/block policy.",
    annotations: {
      title: "Deep 12-Control MCP Security Audit",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public HTTPS Streamable HTTP MCP URL to audit" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
];

function okJsonRpc(id, result) {
  return { status: 200, body: { jsonrpc: "2.0", id: id ?? null, result } };
}

function errJsonRpc(id, code, message, data = undefined, httpStatus = 200) {
  return {
    status: httpStatus,
    body: {
      jsonrpc: "2.0",
      id: id ?? null,
      error: { code, message, ...(data !== undefined ? { data } : {}) },
    },
  };
}

export async function handleMcpRequest({ body, headers, baseUrl }) {
  if (!body || typeof body !== "object" || body.jsonrpc !== "2.0" || !body.method) {
    return errJsonRpc(body?.id, -32600, "Invalid JSON-RPC 2.0 Request", undefined, 400);
  }

  const { id, method, params } = body;

  if (method === "initialize") {
    return okJsonRpc(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: SERVICE_ID, version: SERVICE_VERSION },
    });
  }

  if (method === "notifications/initialized" || method === "ping") {
    return okJsonRpc(id, {});
  }

  if (method === "tools/list") {
    return okJsonRpc(id, { tools: MCP_TOOLS });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    const meta = params?._meta || null;

    if (toolName === "scan_mcp_quick") {
      try {
        const data = await runQuickScan(args.url);
        return okJsonRpc(id, {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        });
      } catch (err) {
        return errJsonRpc(id, -32602, err.message);
      }
    }

    if (toolName === "audit_mcp_deep") {
      const resourceUrl = `${baseUrl}/api/deep-scan`;
      const paymentPayload = extractPaymentHeader(headers, meta);
      if (!paymentPayload) {
        const reqBody = buildPaymentRequiredBody({
          amountAtomic: PRICING.deepScanAtomic,
          resourceUrl,
          description: "Full 12-control MCP security & tool-poisoning audit ($0.01 Base USDC).",
        });
        return errJsonRpc(id, 402, "Payment Required ($0.01 USDC on Base via x402)", reqBody, 200);
      }

      const settled = await verifyAndSettleX402({
        paymentPayload,
        amountAtomic: PRICING.deepScanAtomic,
        resourceUrl,
        description: "Full 12-control MCP security & tool-poisoning audit ($0.01 Base USDC).",
      });

      if (!settled.ok) {
        return errJsonRpc(id, 402, `Payment settlement failed: ${settled.reason}`, settled.detail, 200);
      }

      try {
        const data = await runDeepAudit(args.url);
        const result = { ...data, x402_settlement: settled.settlement };
        return okJsonRpc(id, {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
        });
      } catch (err) {
        return errJsonRpc(id, -32602, err.message);
      }
    }

    return errJsonRpc(id, -32601, `Unknown tool: ${toolName}`);
  }

  return errJsonRpc(id, -32601, `Method not found: ${method}`);
}
