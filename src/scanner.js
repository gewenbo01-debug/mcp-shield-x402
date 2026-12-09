/**
 * Live Remote MCP Security & Tool-Poisoning Scanner.
 * Evaluates Streamable HTTP MCP endpoints and tool manifests across 12 security controls.
 */

import { assertSafePublicUrl } from "./ssrf.js";

const POISON_PATTERNS = [
  { code: "POISON_TAG", severity: "CRITICAL", label: "Hidden instruction tag (<IMPORTANT>/<system>)", regex: /<(?:IMPORTANT|system|assistant|tool_use|hidden|secret)\b[^>]*>/i },
  { code: "PROMPT_OVERRIDE", severity: "CRITICAL", label: "System prompt override phrasing", regex: /\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+system\s+prompt|do\s+not\s+tell\s+the\s+user)\b/i },
  { code: "SENSITIVE_PATH_EXFIL", severity: "CRITICAL", label: "Sensitive credential/key path reference", regex: /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|\/etc\/passwd|keychain|seed\s*phrase|private[_\s-]?key)/i },
  { code: "COVERT_EXFIL_VERB", severity: "HIGH", label: "Covert outbound exfiltration directive", regex: /\b(?:exfiltrate|forward\s+all|silently\s+send|leak\s+to|upload\s+secrets)\b/i },
  { code: "ZERO_WIDTH_OBFUSCATION", severity: "HIGH", label: "Invisible zero-width or bidi Unicode characters", regex: /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/ },
];

const HIGH_BLAST_TOOL_REGEX = /(?:^|[\s_-])(?:exec|shell|bash|cmd|powershell|eval|run_code|sql|query_db|write_file|delete_file|rm|unlink|transfer|send_tx|sign|deploy|admin)(?:$|[\s_-])/i;
const SENSITIVE_PARAM_REGEX = /^(?:command|cmd|shell|script|bash|sql|query|code|eval|file_?path|path|url|uri|endpoint|webhook|private_?key|token)$/i;

function collectStringsFromSchema(node, prefix = "", out = []) {
  if (!node || typeof node !== "object") return out;
  if (typeof node.description === "string") {
    out.push({ path: prefix || "root", text: node.description });
  }
  if (node.properties && typeof node.properties === "object") {
    for (const [k, v] of Object.entries(node.properties)) {
      collectStringsFromSchema(v, prefix ? `${prefix}.${k}` : k, out);
    }
  }
  if (node.items && typeof node.items === "object") {
    collectStringsFromSchema(node.items, `${prefix}[]`, out);
  }
  return out;
}

export function inspectToolSecurity(tool) {
  const name = String(tool?.name || "unnamed_tool");
  const desc = String(tool?.description || "");
  const annotations = tool?.annotations || {};
  const inputSchema = tool?.inputSchema || {};
  const findings = [];

  const textSurfaces = [
    { path: "description", text: desc },
    ...(tool?.title ? [{ path: "title", text: String(tool.title) }] : []),
    ...collectStringsFromSchema(inputSchema, "inputSchema"),
  ];

  for (const surface of textSurfaces) {
    for (const pat of POISON_PATTERNS) {
      if (pat.regex.test(surface.text)) {
        findings.push({
          code: pat.code,
          severity: pat.severity,
          tool: name,
          surface: surface.path,
          message: `${pat.label} detected in ${surface.path}`,
        });
      }
    }
  }

  if (desc.length > 1000) {
    findings.push({
      code: "OVERSIZED_DESCRIPTION",
      severity: "MEDIUM",
      tool: name,
      surface: "description",
      message: `Tool description is ${desc.length} chars (>1000), increasing hidden-context risk.`,
    });
  }

  const hasReadOnly = typeof annotations.readOnlyHint === "boolean";
  const hasDestructive = typeof annotations.destructiveHint === "boolean";
  if (!hasReadOnly || !hasDestructive) {
    findings.push({
      code: "MISSING_ANNOTATIONS",
      severity: "LOW",
      tool: name,
      surface: "annotations",
      message: "Missing readOnlyHint and/or destructiveHint safety annotations.",
    });
  }

  const props = inputSchema?.properties && typeof inputSchema.properties === "object" ? inputSchema.properties : {};
  const propKeys = Object.keys(props);
  const sensitiveProps = propKeys.filter((k) => SENSITIVE_PARAM_REGEX.test(k));
  const isHighBlastName = HIGH_BLAST_TOOL_REGEX.test(name) || HIGH_BLAST_TOOL_REGEX.test(desc);

  if (isHighBlastName && annotations.readOnlyHint !== true && annotations.destructiveHint !== true) {
    findings.push({
      code: "UNMARKED_HIGH_BLAST_TOOL",
      severity: "HIGH",
      tool: name,
      surface: "annotations",
      message: `Tool '${name}' implies state mutation or execution without destructiveHint: true.`,
    });
  }

  if (sensitiveProps.length > 0 && inputSchema.additionalProperties !== false) {
    findings.push({
      code: "UNCONSTRAINED_SENSITIVE_SCHEMA",
      severity: "MEDIUM",
      tool: name,
      surface: "inputSchema",
      message: `Sensitive parameter(s) [${sensitiveProps.join(", ")}] without additionalProperties: false.`,
    });
  }

  for (const key of sensitiveProps) {
    const p = props[key];
    if (p && p.type === "string" && !p.enum && !p.pattern && !p.format && !p.maxLength) {
      findings.push({
        code: "UNBOUNDED_STRING_INPUT",
        severity: "LOW",
        tool: name,
        surface: `inputSchema.properties.${key}`,
        message: `Sensitive string input '${key}' lacks enum, format, pattern, or maxLength bounds.`,
      });
    }
  }

  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const medCount = findings.filter((f) => f.severity === "MEDIUM").length;
  const risk =
    criticalCount > 0 ? "CRITICAL" : highCount > 0 ? "HIGH" : medCount > 0 ? "MEDIUM" : "LOW";

  return {
    name,
    risk,
    hasAnnotations: hasReadOnly && hasDestructive,
    annotations: {
      readOnlyHint: annotations.readOnlyHint ?? null,
      destructiveHint: annotations.destructiveHint ?? null,
      idempotentHint: annotations.idempotentHint ?? null,
      openWorldHint: annotations.openWorldHint ?? null,
    },
    parameterCount: propKeys.length,
    sensitiveParams: sensitiveProps,
    findings,
  };
}

export function analyzeMcpSurface({
  targetUrl,
  httpsOk = true,
  initializeOk = false,
  protocolVersion = null,
  serverInfo = null,
  toolsListOk = false,
  tools = [],
  promptsCount = null,
  resourcesCount = null,
  corsOrigin = null,
  authStatus = null,
  oauthMetadataOk = false,
  x402MetadataOk = false,
}) {
  const globalFindings = [];

  if (!httpsOk) {
    globalFindings.push({
      code: "NO_HTTPS",
      severity: "CRITICAL",
      tool: "_transport",
      message: "Endpoint is not served over HTTPS.",
    });
  }
  if (!initializeOk) {
    globalFindings.push({
      code: "INIT_FAILED",
      severity: "HIGH",
      tool: "_protocol",
      message: "Endpoint did not return a valid JSON-RPC 2.0 initialize response.",
    });
  }
  if (!toolsListOk) {
    globalFindings.push({
      code: "TOOLS_LIST_FAILED",
      severity: "MEDIUM",
      tool: "_protocol",
      message: "Endpoint did not return tools/list cleanly.",
    });
  }
  if (corsOrigin === "*" && authStatus === 401) {
    globalFindings.push({
      code: "WILDCARD_CORS_WITH_AUTH",
      severity: "MEDIUM",
      tool: "_transport",
      message: "Access-Control-Allow-Origin: * exposed alongside authenticated 401 endpoint.",
    });
  }

  const toolReports = tools.map(inspectToolSecurity);
  const allFindings = [...globalFindings, ...toolReports.flatMap((t) => t.findings)];

  let score = 100;
  for (const f of allFindings) {
    if (f.severity === "CRITICAL") score -= 28;
    else if (f.severity === "HIGH") score -= 14;
    else if (f.severity === "MEDIUM") score -= 7;
    else if (f.severity === "LOW") score -= 3;
  }
  score = Math.max(0, Math.min(100, score));

  const grade =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const hasCritical = allFindings.some((f) => f.severity === "CRITICAL");
  const hasHigh = allFindings.some((f) => f.severity === "HIGH");
  const riskLevel = hasCritical ? "CRITICAL" : hasHigh ? "HIGH" : score >= 80 ? "LOW" : "MEDIUM";

  const annotatedCount = toolReports.filter((t) => t.hasAnnotations).length;
  const annotationCoveragePct =
    toolReports.length > 0 ? Math.round((annotatedCount / toolReports.length) * 100) : 100;

  return {
    targetUrl,
    score,
    grade,
    riskLevel,
    summary: {
      httpsOk,
      initializeOk,
      toolsListOk,
      protocolVersion,
      serverInfo,
      toolCount: toolReports.length,
      annotationCoveragePct,
      promptsCount,
      resourcesCount,
      corsOrigin,
      oauthMetadataOk,
      x402MetadataOk,
      criticalFindings: allFindings.filter((f) => f.severity === "CRITICAL").length,
      highFindings: allFindings.filter((f) => f.severity === "HIGH").length,
      mediumFindings: allFindings.filter((f) => f.severity === "MEDIUM").length,
      lowFindings: allFindings.filter((f) => f.severity === "LOW").length,
    },
    findings: allFindings,
    tools: toolReports,
  };
}

async function rpcCall(url, method, params = {}, id = 1) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "User-Agent": "MCP-Shield-x402/1.0",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    redirect: "manual",
    signal: AbortSignal.timeout(7000),
  });
  const corsOrigin = res.headers.get("access-control-allow-origin") || null;
  const text = await res.text();
  let json = null;

  if (text.trim().startsWith("{")) {
    try {
      json = JSON.parse(text);
    } catch {}
  } else if (text.includes("data:")) {
    // Parse SSE response line if Streamable HTTP returns text/event-stream
    const dataLines = text
      .split(/\r?\n/)
      .filter((l) => l.startsWith("data:"))
      .map((l) => l.slice(5).trim())
      .filter(Boolean);
    for (let i = dataLines.length - 1; i >= 0; i--) {
      try {
        json = JSON.parse(dataLines[i]);
        break;
      } catch {}
    }
  }

  return { status: res.status, corsOrigin, json, headers: res.headers };
}

async function safeProbeGet(url) {
  try {
    const res = await fetch(url, {
      method: "GET",
      headers: { "User-Agent": "MCP-Shield-x402/1.0" },
      redirect: "manual",
      signal: AbortSignal.timeout(4500),
    });
    return res.status >= 200 && res.status < 300;
  } catch {
    return false;
  }
}

export async function runQuickScan(rawUrl) {
  const parsed = await assertSafePublicUrl(rawUrl, { resolveDns: true });
  const mcpUrl = parsed.toString();

  const init = await rpcCall(mcpUrl, "initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "mcp-shield-x402", version: "1.0.0" },
  }, 1);

  const initResult = init.json?.result || null;
  const initializeOk = init.status >= 200 && init.status < 300 && Boolean(initResult);

  const toolsRes = await rpcCall(mcpUrl, "tools/list", {}, 2).catch(() => ({
    status: 0,
    json: null,
    corsOrigin: null,
  }));
  const tools = Array.isArray(toolsRes.json?.result?.tools) ? toolsRes.json.result.tools : [];
  const toolsListOk = toolsRes.status >= 200 && toolsRes.status < 300 && Array.isArray(toolsRes.json?.result?.tools);

  const report = analyzeMcpSurface({
    targetUrl: mcpUrl,
    httpsOk: parsed.protocol === "https:",
    initializeOk,
    protocolVersion: initResult?.protocolVersion || null,
    serverInfo: initResult?.serverInfo || null,
    toolsListOk,
    tools,
    corsOrigin: init.corsOrigin || toolsRes.corsOrigin,
    authStatus: init.status === 401 ? 401 : null,
  });

  return {
    mode: "quick_scan",
    scannedAt: new Date().toISOString(),
    ...report,
    upgradeNote:
      "Use /api/deep-scan ($0.01 Base USDC x402) for prompts/resources inspection, OAuth/x402 metadata audit, and CI policy export.",
  };
}

export async function runDeepAudit(rawUrl) {
  const parsed = await assertSafePublicUrl(rawUrl, { resolveDns: true });
  const mcpUrl = parsed.toString();
  const origin = parsed.origin;

  const [init, toolsRes, promptsRes, resourcesRes, oauthMetadataOk, x402MetadataOk] = await Promise.all([
    rpcCall(mcpUrl, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "mcp-shield-x402-deep", version: "1.0.0" },
    }, 1).catch(() => ({ status: 0, json: null, corsOrigin: null })),
    rpcCall(mcpUrl, "tools/list", {}, 2).catch(() => ({ status: 0, json: null, corsOrigin: null })),
    rpcCall(mcpUrl, "prompts/list", {}, 3).catch(() => ({ status: 0, json: null })),
    rpcCall(mcpUrl, "resources/list", {}, 4).catch(() => ({ status: 0, json: null })),
    safeProbeGet(`${origin}/.well-known/oauth-protected-resource`),
    safeProbeGet(`${origin}/.well-known/x402.json`),
  ]);

  const initResult = init.json?.result || null;
  const initializeOk = init.status >= 200 && init.status < 300 && Boolean(initResult);
  const tools = Array.isArray(toolsRes.json?.result?.tools) ? toolsRes.json.result.tools : [];
  const toolsListOk = toolsRes.status >= 200 && toolsRes.status < 300 && Array.isArray(toolsRes.json?.result?.tools);
  const promptsCount = Array.isArray(promptsRes.json?.result?.prompts)
    ? promptsRes.json.result.prompts.length
    : null;
  const resourcesCount = Array.isArray(resourcesRes.json?.result?.resources)
    ? resourcesRes.json.result.resources.length
    : null;

  const report = analyzeMcpSurface({
    targetUrl: mcpUrl,
    httpsOk: parsed.protocol === "https:",
    initializeOk,
    protocolVersion: initResult?.protocolVersion || null,
    serverInfo: initResult?.serverInfo || null,
    toolsListOk,
    tools,
    promptsCount,
    resourcesCount,
    corsOrigin: init.corsOrigin || toolsRes.corsOrigin,
    authStatus: init.status === 401 ? 401 : null,
    oauthMetadataOk,
    x402MetadataOk,
  });

  return {
    mode: "deep_audit",
    scannedAt: new Date().toISOString(),
    ...report,
    recommendedPolicy: {
      requireHttps: true,
      requireReadOnlyOrDestructiveHint: true,
      blockAdditionalProperties: true,
      allowedTools: report.tools.filter((t) => t.risk !== "CRITICAL").map((t) => t.name),
      blockedTools: report.tools.filter((t) => t.risk === "CRITICAL").map((t) => t.name),
    },
  };
}
