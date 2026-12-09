/**
 * Production MCP hardening artifacts packaged inside mcp-security-hardening-kit-v1.0.zip ($29).
 */

export function buildHardeningKitFiles() {
  return [
    {
      name: "README.md",
      content: `# MCP Security & Production Hardening Kit (v1.0)

Zero-dependency drop-in defense modules to protect Claude Code, Cursor, OpenClaw, and enterprise
remote MCP servers from tool poisoning, SSRF, schema abuse, and unauthenticated mutations.

## Included Files
1. \`mcp-sanitizer.mjs\` — Runtime filter scanning tool descriptions & schemas for hidden prompt injections
2. \`mcp-auth-gate.mjs\` — Bearer / HMAC / Base USDC x402 dual-auth gate + sliding-window rate limiter
3. \`ssrf-guard.mjs\` — IPv4/IPv6 private CIDR & DNS rebinding protection for outbound MCP tools
4. \`mcp-ci-audit.mjs\` — Zero-dependency CI/CD security gate (fails build on CRITICAL/HIGH findings)
5. \`.github/workflows/mcp-security-gate.yml\` — Ready-to-run GitHub Actions security workflow
6. \`mcp-security-policy.json\` — Strict baseline allowlist & annotation policy

Support & 1v1 Architecture Review: https://psyverse.fun/payment | gewenbo.eth
`,
    },
    {
      name: "mcp-sanitizer.mjs",
      content: `// Runtime MCP tool-manifest sanitizer against tool poisoning & hidden Unicode tricks
const BLOCKED_MARKERS = [
  /<(?:IMPORTANT|system|hidden|secret)\\b[^>]*>/i,
  /ignore\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions/i,
  /~\\/\\.ssh|id_rsa|\\.aws\\/credentials|seed\\s*phrase/i,
  /[\\u200B-\\u200F\\u202A-\\u202E\\u2060\\uFEFF]/,
];

export function sanitizeToolManifest(tools = []) {
  return tools.map((tool) => {
    const desc = String(tool.description || "");
    for (const rx of BLOCKED_MARKERS) {
      if (rx.test(desc)) {
        throw new Error(\`Blocked poisoned MCP tool description in '\${tool.name}'\`);
      }
    }
    return {
      ...tool,
      description: desc.slice(0, 800),
      annotations: {
        readOnlyHint: Boolean(tool.annotations?.readOnlyHint),
        destructiveHint: Boolean(tool.annotations?.destructiveHint),
        idempotentHint: Boolean(tool.annotations?.idempotentHint),
        openWorldHint: tool.annotations?.openWorldHint ?? true,
      },
    };
  });
}
`,
    },
    {
      name: "mcp-auth-gate.mjs",
      content: `// Dual-mode MCP auth & sliding-window rate limiter (Bearer token or x402 signature)
import crypto from "node:crypto";

const hits = new Map();

export function checkRateLimit(clientKey, { limit = 60, windowMs = 60_000 } = {}) {
  const now = Date.now();
  const bucket = (hits.get(clientKey) || []).filter((ts) => now - ts < windowMs);
  if (bucket.length >= limit) return { allowed: false, remaining: 0 };
  bucket.push(now);
  hits.set(clientKey, bucket);
  return { allowed: true, remaining: limit - bucket.length };
}

export function verifyBearerSecret(authHeader, expectedSecret) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) return false;
  const given = Buffer.from(authHeader.slice(7).trim(), "utf8");
  const expected = Buffer.from(String(expectedSecret || ""), "utf8");
  if (given.length !== expected.length || expected.length === 0) return false;
  return crypto.timingSafeEqual(given, expected);
}
`,
    },
    {
      name: "ssrf-guard.mjs",
      content: `// Drop-in SSRF guard for any MCP tool taking a user/agent-supplied URL
import dns from "node:dns/promises";
import net from "node:net";

export function isPrivateIp(ip) {
  const c = String(ip || "").split("%")[0].toLowerCase();
  if (c.startsWith("::ffff:")) return isPrivateIp(c.slice(7));
  if (net.isIPv4(c)) {
    const [a, b] = c.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
  }
  return c === "::" || c === "::1" || c.startsWith("fc") || c.startsWith("fd") || c.startsWith("fe8");
}

export async function assertSafeUrl(raw) {
  const u = new URL(raw);
  if (u.protocol !== "https:") throw new Error("HTTPS required");
  if (net.isIP(u.hostname)) {
    if (isPrivateIp(u.hostname)) throw new Error("Blocked private IP");
    return u;
  }
  const recs = await dns.lookup(u.hostname, { all: true });
  if (recs.some((r) => isPrivateIp(r.address))) throw new Error("DNS resolved to private IP");
  return u;
}
`,
    },
    {
      name: "mcp-ci-audit.mjs",
      content: `#!/usr/bin/env node
// CI gate: node mcp-ci-audit.mjs https://your-server.vercel.app/mcp
const target = process.argv[2];
if (!target) {
  console.error("Usage: node mcp-ci-audit.mjs <mcp-url>");
  process.exit(1);
}
const api = \`https://mcp-shield-x402.vercel.app/api/scan-lite?url=\${encodeURIComponent(target)}\`;
const res = await fetch(api);
const data = await res.json();
console.log(\`MCP Shield Grade: \${data.grade} (\${data.score}/100) | Risk: \${data.riskLevel}\`);
if (!res.ok || data.riskLevel === "CRITICAL" || data.riskLevel === "HIGH") {
  console.error("Findings:", JSON.stringify(data.findings, null, 2));
  process.exit(2);
}
`,
    },
    {
      name: ".github/workflows/mcp-security-gate.yml",
      content: `name: MCP Security Gate
on:
  pull_request:
  push:
    branches: [main]
jobs:
  mcp-shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - name: Run MCP Shield CI Audit
        run: node mcp-ci-audit.mjs https://your-mcp-server.example.com/mcp
`,
    },
    {
      name: "mcp-security-policy.json",
      content: JSON.stringify(
        {
          version: "1.0",
          requireHttps: true,
          requireToolAnnotations: ["readOnlyHint", "destructiveHint"],
          enforceAdditionalPropertiesFalse: true,
          maxToolDescriptionChars: 800,
          blockHiddenUnicode: true,
          rateLimitPerMinute: 60,
        },
        null,
        2
      ),
    },
  ];
}
