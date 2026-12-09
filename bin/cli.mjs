#!/usr/bin/env node
/**
 * Local stdio MCP server & zero-dependency CLI for MCP Shield x402.
 */
import fs from "node:fs";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import { analyzeMcpSurface, runQuickScan } from "../src/scanner.js";

const DEFAULT_BASE_URL = "https://mcp-shield-x402.vercel.app";

function runStdioMcp() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let body;
    try {
      body = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"
      );
      return;
    }
    if (body && typeof body.method === "string" && body.method.startsWith("notifications/") && body.id === undefined) {
      return;
    }
    const out = await handleMcpRequest({ body, headers: {}, baseUrl: DEFAULT_BASE_URL });
    if (body && body.id !== undefined) {
      process.stdout.write(JSON.stringify(out.body) + "\n");
    }
  });
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--stdio") || (args.length === 0 && !process.stdin.isTTY)) {
    runStdioMcp();
    return;
  }

  if (args.includes("--scan")) {
    const targetUrl = args[args.indexOf("--scan") + 1];
    if (!targetUrl) {
      console.error("Usage: mcp-shield-x402 --scan <https://your-mcp.example.com/mcp>");
      process.exit(1);
    }
    const report = await runQuickScan(targetUrl);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (args.includes("--scan-file")) {
    const filePath = args[args.indexOf("--scan-file") + 1];
    if (!filePath || !fs.existsSync(filePath)) {
      console.error("Usage: mcp-shield-x402 --scan-file <tools.json>");
      process.exit(1);
    }
    const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
    const tools = Array.isArray(raw) ? raw : Array.isArray(raw?.tools) ? raw.tools : [];
    const report = analyzeMcpSurface({
      targetUrl: `file://${filePath}`,
      httpsOk: true,
      initializeOk: true,
      protocolVersion: "2024-11-05",
      toolsListOk: true,
      tools,
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(
    `MCP Shield x402 CLI\n` +
      `Usage:\n` +
      `  npx -y github:gewenbo01-debug/mcp-shield-x402 --stdio\n` +
      `  npx -y github:gewenbo01-debug/mcp-shield-x402 --scan https://payrail-radar.vercel.app/mcp\n` +
      `  npx -y github:gewenbo01-debug/mcp-shield-x402 --scan-file ./tools.json\n` +
      `Live Web Scanner: ${DEFAULT_BASE_URL}\n`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
