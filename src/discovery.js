/**
 * Machine-readable discovery documents for x402scan, @agentcash/discovery, OpenAPI 3.1,
 * llms.txt, robots.txt, and sitemap.xml.
 */

import {
  BASE_USDC_ADDRESS,
  GUIDE_PAGES,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { buildPaymentRequiredBody } from "./x402.js";

export function buildX402Discovery(baseUrl) {
  const deepUrl = `${baseUrl}/api/deep-scan`;
  return {
    version: 2,
    service: SERVICE_NAME,
    description:
      "Live remote MCP security & tool-poisoning auditor, annotation compliance checker, and $29 MCP Security Hardening Kit.",
    wallet: PAY_TO_ADDRESS,
    ens: "gewenbo.eth",
    human_payment_portal: PAYMENT_PORTAL,
    mcp_endpoint: `${baseUrl}/mcp`,
    openapi: `${baseUrl}/openapi.json`,
    resources: [
      {
        url: deepUrl,
        method: "GET",
        priceUsd: PRICING.deepScanUsd,
        network: "eip155:8453",
        asset: BASE_USDC_ADDRESS,
        payTo: PAY_TO_ADDRESS,
        description: "Full 12-control MCP tool-poisoning, annotation, SSRF, and OAuth/x402 security audit.",
        paymentRequiredSample: buildPaymentRequiredBody({
          amountAtomic: PRICING.deepScanAtomic,
          resourceUrl: deepUrl,
          description: "Full 12-control MCP security & tool-poisoning audit ($0.01 Base USDC).",
        }),
      },
    ],
  };
}

export function buildOpenApiSpec(baseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Audit remote Streamable HTTP MCP endpoints for tool poisoning, missing annotations, schema risks, and CORS/OAuth hygiene.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          summary: "Service health status",
          responses: { "200": { description: "Healthy JSON payload" } },
        },
      },
      "/api/scan-lite": {
        get: {
          summary: "Free MCP quick security & tool-poisoning scan",
          parameters: [
            { name: "url", in: "query", required: true, schema: { type: "string", format: "uri" } },
          ],
          responses: { "200": { description: "MCP trust score and findings" } },
        },
      },
      "/api/deep-scan": {
        get: {
          summary: "Paid x402 MCP deep security & policy audit ($0.01 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: PRICING.deepScanUsd,
            currency: "USDC",
            network: "eip155:8453",
          },
          parameters: [
            { name: "url", in: "query", required: true, schema: { type: "string", format: "uri" } },
          ],
          responses: {
            "200": { description: "Deep audit report with recommended tool policy" },
            "402": { description: "x402 Payment Required challenge" },
          },
        },
      },
      "/api/verify-tx": {
        post: {
          summary: "Verify on-chain Base/Polygon/Ethereum USDC payment for the $29 MCP Hardening Kit ZIP",
          responses: { "200": { description: "Signed license token + download URL" } },
        },
      },
      "/mcp": {
        post: {
          summary: "Streamable HTTP MCP JSON-RPC 2.0 endpoint",
          responses: { "200": { description: "JSON-RPC 2.0 response" } },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl) {
  return `# ${SERVICE_NAME}
> Live Remote MCP Security Scanner, Tool-Poisoning Detector & $29 Production Hardening Kit.

## Endpoints
- Free quick MCP security scan: ${baseUrl}/api/scan-lite?url=https://payrail-radar.vercel.app/mcp
- Paid deep MCP security audit ($0.01 Base USDC x402): ${baseUrl}/api/deep-scan?url=https://payrail-radar.vercel.app/mcp
- Streamable HTTP MCP Server: ${baseUrl}/mcp
- OpenAPI 3.1 Spec: ${baseUrl}/openapi.json
- x402 Discovery: ${baseUrl}/.well-known/x402.json
- $29 Hardening Kit Payment Portal: ${PAYMENT_PORTAL} (or Base/Polygon/ETH USDC to ${PAY_TO_ADDRESS})

## Guides
${GUIDE_PAGES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`).join("\n")}
`;
}

export function buildRobotsTxt(baseUrl) {
  return `User-agent: *\nAllow: /\nSitemap: ${baseUrl}/sitemap.xml\n`;
}

export function buildSitemapXml(baseUrl) {
  const urls = [
    `${baseUrl}/`,
    `${baseUrl}/llms.txt`,
    `${baseUrl}/openapi.json`,
    ...GUIDE_PAGES.map((g) => `${baseUrl}/guides/${g.slug}`),
  ];
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `  <url><loc>${u}</loc></url>`).join("\n")}
</urlset>`;
}
