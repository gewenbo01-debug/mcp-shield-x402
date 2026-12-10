/**
 * Unified HTTP router for local Node server and Vercel serverless deployment.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { GUIDE_PAGES, PRICING, SERVICE_ID, SERVICE_VERSION } from "./config.js";
import {
  buildLlmsTxt,
  buildOpenApiSpec,
  buildRobotsTxt,
  buildSitemapXml,
  buildX402Discovery,
} from "./discovery.js";
import { handleMcpRequest } from "./mcp.js";
import { renderGuidePage, renderHomePage } from "./pages.js";
import { runDeepAudit, runQuickScan } from "./scanner.js";
import {
  buildSampleKitZipBuffer,
  buildZipBuffer,
  getKitManifest,
  verifyKitToken,
  verifyOnChainUsdcOrder,
} from "./txVerifier.js";
import { buildPaymentRequiredBody, encodeBase64Json, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ICON_PATH = path.resolve(__dirname, "../public/icon.svg");
const OG_IMAGE_PATH = path.resolve(__dirname, "../public/og.png");

function getBaseUrl(req) {
  const proto = req.headers["x-forwarded-proto"] || "https";
  const host = req.headers["x-forwarded-host"] || req.headers.host || "mcp-shield-x402.vercel.app";
  return `${proto}://${host}`;
}

function send(res, status, contentType, body, extraHeaders = {}, isHead = false) {
  res.writeHead(status, {
    "Content-Type": contentType,
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS, HEAD",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, Authorization",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extraHeaders,
  });
  res.end(isHead ? "" : body);
}

function sendJson(res, status, data, extraHeaders = {}, isHead = false) {
  send(res, status, "application/json; charset=utf-8", JSON.stringify(data, null, 2), extraHeaders, isHead);
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

export async function routeRequest(req, res) {
  const rawMethod = (req.method || "GET").toUpperCase();
  const isHead = rawMethod === "HEAD";
  const method = isHead ? "GET" : rawMethod;

  if (rawMethod === "OPTIONS") {
    return send(res, 204, "text/plain", "");
  }

  const baseUrl = getBaseUrl(req);
  const parsedUrl = new URL(req.url || "/", baseUrl);
  const pathname = parsedUrl.pathname;
  const query = Object.fromEntries(parsedUrl.searchParams.entries());

  if (pathname === "/" && method === "GET") {
    return send(res, 200, "text/html; charset=utf-8", renderHomePage(baseUrl), {}, isHead);
  }

  if (pathname === "/icon.svg" && method === "GET") {
    const svg = fs.existsSync(ICON_PATH)
      ? fs.readFileSync(ICON_PATH, "utf8")
      : '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#38bdf8"/></svg>';
    return send(res, 200, "image/svg+xml; charset=utf-8", svg, {}, isHead);
  }

  if (pathname === "/og.png" && method === "GET" && fs.existsSync(OG_IMAGE_PATH)) {
    return send(res, 200, "image/png", fs.readFileSync(OG_IMAGE_PATH), {}, isHead);
  }

  if (pathname.startsWith("/guides/") && method === "GET") {
    const slug = pathname.replace("/guides/", "").replace(/\/+$/, "");
    const guide = GUIDE_PAGES.find((g) => g.slug === slug);
    if (!guide) {
      return sendJson(res, 404, { error: "Guide not found" }, {}, isHead);
    }
    return send(res, 200, "text/html; charset=utf-8", renderGuidePage(guide, baseUrl), {}, isHead);
  }

  if (pathname === "/api/health" && method === "GET") {
    return sendJson(res, 200, { ok: true, service: SERVICE_ID, version: SERVICE_VERSION }, {}, isHead);
  }

  if ((pathname === "/.well-known/x402.json" || pathname === "/.well-known/x402") && method === "GET") {
    return sendJson(res, 200, buildX402Discovery(baseUrl), {}, isHead);
  }

  if (pathname === "/openapi.json" && method === "GET") {
    return sendJson(res, 200, buildOpenApiSpec(baseUrl), {}, isHead);
  }

  if (pathname === "/llms.txt" && method === "GET") {
    return send(res, 200, "text/plain; charset=utf-8", buildLlmsTxt(baseUrl), {}, isHead);
  }

  if (pathname === "/robots.txt" && method === "GET") {
    return send(res, 200, "text/plain; charset=utf-8", buildRobotsTxt(baseUrl), {}, isHead);
  }

  if (pathname === "/sitemap.xml" && method === "GET") {
    return send(res, 200, "application/xml; charset=utf-8", buildSitemapXml(baseUrl), {}, isHead);
  }

  if (pathname === "/api/scan-lite" && method === "GET") {
    if (!query.url) {
      return sendJson(res, 400, { error: "Missing required ?url= parameter" }, {}, isHead);
    }
    try {
      const report = await runQuickScan(query.url);
      return sendJson(res, 200, report, {}, isHead);
    } catch (err) {
      return sendJson(res, 400, { error: err.message }, {}, isHead);
    }
  }

  if (pathname === "/api/deep-scan" && (method === "GET" || rawMethod === "POST")) {
    const resourceUrl = `${baseUrl}/api/deep-scan`;
    const description = "Full 12-control MCP security & tool-poisoning audit ($0.01 Base USDC).";
    const paymentPayload = extractPaymentHeader(req.headers);

    if (!paymentPayload) {
      const body402 = buildPaymentRequiredBody({
        amountAtomic: PRICING.deepScanAtomic,
        resourceUrl,
        description,
      });
      return sendJson(res, 402, body402, { "PAYMENT-REQUIRED": encodeBase64Json(body402) }, isHead);
    }

    const bodyParams = rawMethod === "POST" ? await readJsonBody(req).catch(() => ({})) : {};
    const params = { ...query, ...bodyParams };

    if (!params.url) {
      return sendJson(res, 400, { error: "Missing required ?url= parameter" }, {}, isHead);
    }

    const settled = await verifyAndSettleX402({
      paymentPayload,
      amountAtomic: PRICING.deepScanAtomic,
      resourceUrl,
      description,
    });

    if (!settled.ok) {
      const body402 = {
        ...buildPaymentRequiredBody({
          amountAtomic: PRICING.deepScanAtomic,
          resourceUrl,
          description,
        }),
        verificationFailedReason: settled.reason,
        verificationDetail: settled.detail || null,
      };
      return sendJson(res, 402, body402, { "PAYMENT-REQUIRED": encodeBase64Json(body402) }, isHead);
    }

    try {
      const report = await runDeepAudit(params.url);
      const receipt = encodeBase64Json({ success: true, payer: settled.payer, settlement: settled.settlement });
      return sendJson(
        res,
        200,
        { ...report, x402_settlement: settled.settlement },
        { "PAYMENT-RESPONSE": receipt, "X-PAYMENT-RESPONSE": receipt },
        isHead
      );
    } catch (err) {
      return sendJson(res, 400, { error: err.message }, {}, isHead);
    }
  }

  if (pathname === "/api/kit-manifest" && method === "GET") {
    return sendJson(res, 200, getKitManifest(), {}, isHead);
  }

  if (pathname === "/api/sample-kit" && method === "GET") {
    const sampleBuf = buildSampleKitZipBuffer();
    res.writeHead(200, {
      "Content-Type": "application/zip",
      "Content-Disposition": 'attachment; filename="mcp-shield-sanitizer-sample.zip"',
      "Content-Length": String(sampleBuf.length),
      "Access-Control-Allow-Origin": "*",
    });
    return res.end(isHead ? "" : sampleBuf);
  }

  if (pathname === "/api/verify-tx" && rawMethod === "POST") {
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, reason: "invalid_json_body" });
    }
    const result = await verifyOnChainUsdcOrder({
      chain: body.chain || "base",
      txHash: body.txHash || "",
      minUsdc: PRICING.kitUsd,
    });
    return sendJson(res, result.status || 400, result);
  }

  if (pathname === "/api/verify-token" && method === "GET") {
    const verified = verifyKitToken(query.token || "");
    return sendJson(res, verified.valid ? 200 : 400, verified, {}, isHead);
  }

  if (pathname === "/api/download-kit" && method === "GET") {
    const verified = verifyKitToken(query.token || "");
    if (!verified.valid) {
      return sendJson(
        res,
        402,
        {
          ok: false,
          reason: verified.reason,
          message: "Valid $29 MCPSHIELD-PRO license token required. Pay USDC on Base/Polygon/Ethereum via POST /api/verify-tx.",
        },
        {},
        isHead
      );
    }
    const zipBuf = buildZipBuffer();
    res.writeHead(200, {
      "Content-Type": "application/zip",
      "Content-Disposition": 'attachment; filename="mcp-security-hardening-kit-v1.0.zip"',
      "Content-Length": String(zipBuf.length),
      "Access-Control-Allow-Origin": "*",
    });
    return res.end(isHead ? "" : zipBuf);
  }

  if (pathname === "/mcp") {
    if (method === "GET") {
      return sendJson(
        res,
        200,
        {
          protocol: "mcp",
          transport: "streamable-http",
          endpoint: `${baseUrl}/mcp`,
          methods: ["initialize", "tools/list", "tools/call", "ping"],
        },
        {},
        isHead
      );
    }
    if (rawMethod === "POST") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      }
      const rpcRes = await handleMcpRequest({ body, headers: req.headers, baseUrl });
      return sendJson(res, rpcRes.status, rpcRes.body);
    }
  }

  return sendJson(res, 404, { error: "Not found", path: pathname }, {}, isHead);
}
