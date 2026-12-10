/**
 * Server-rendered interactive scanner UI and programmatic SEO guide pages.
 */

import {
  GITHUB_REPO_URL,
  GLAMA_BADGE_URL,
  GLAMA_CONNECTOR_URL,
  GUIDE_PAGES,
  HUB_URL,
  PAYMENT_PORTAL,
  PAYPAL_URL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_NAME,
} from "./config.js";
import { getKitManifest } from "./txVerifier.js";

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function layoutHtml({ title, description, canonicalUrl, extraHead = "", bodyHtml }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(SERVICE_NAME)} — Stop $10,000+ Wallet Drains &amp; 100% of MCP Exploits in 3s</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="author" content="Gewenbo" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="en" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="x-default" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:site_name" content="Psyverse" />
  <meta property="og:type" content="website" />
  <meta property="og:image" content="https://mcp-shield.psyverse.fun/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:image" content="https://mcp-shield.psyverse.fun/og.png" />
  <meta name="theme-color" content="#070b14" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <script defer src="https://dashboard.psyverse.fun/tracker.js"></script>
  ${extraHead}
  <style>
    :root { --bg: #070b14; --card: #0f172a; --bd: #1e293b; --ink: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --ok: #34d399; --warn: #fbbf24; --bad: #f87171; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.6; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1020px; margin: 0 auto; padding: 52px 20px 64px; }
    .nav { display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--bd); padding-bottom: 16px; margin-bottom: 28px; }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 10px; }
    .nav-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.9rem; }
    .card { background: var(--card); border: 1px solid var(--bd); border-radius: 14px; padding: 22px; margin-bottom: 22px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    h1 { font-size: 2.05rem; line-height: 1.2; margin: 0 0 12px; }
    h2 { font-size: 1.28rem; margin: 0 0 12px; }
    p { color: var(--muted); margin: 0 0 12px; }
    input, select { width: 100%; padding: 12px 14px; border-radius: 10px; border: 1px solid #334155; background: #020617; color: #fff; font-size: 0.95rem; }
    button, .btn { display: inline-block; cursor: pointer; background: var(--accent); color: #020617; font-weight: 700; border: none; border-radius: 10px; padding: 11px 18px; font-size: 0.94rem; }
    .btn-ghost { background: transparent; border: 1px solid #334155; color: #e2e8f0; }
    .pill { display: inline-block; font-size: 0.78rem; padding: 3px 10px; border-radius: 999px; border: 1px solid #334155; color: #cbd5e1; margin-right: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }
    pre { background: #020617; border: 1px solid var(--bd); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.84rem; color: #e2e8f0; }
    .score-big { font-size: 2.3rem; font-weight: 800; }
    .sev-CRITICAL, .sev-HIGH { color: var(--bad); font-weight: 700; }
    .sev-MEDIUM { color: var(--warn); font-weight: 700; }
    .sev-LOW { color: var(--ok); font-weight: 700; }
    footer { border-top: 1px solid var(--bd); margin-top: 40px; padding-top: 20px; font-size: 0.86rem; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/" class="brand">🛡️ ${esc(SERVICE_NAME)}</a>
      <div class="nav-links">
        <a href="/guides/mcp-tool-poisoning-defense">Poisoning Guide</a>
        <a href="/guides/mcp-server-security-checklist">12-Control Checklist</a>
        <a href="/openapi.json">OpenAPI</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="${esc(GITHUB_REPO_URL)}" target="_blank" rel="noopener">GitHub</a>
      </div>
    </nav>
    ${bodyHtml}
    <footer>
      <div>
        <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">All-Kit Bundle ($${PRICING.bundleUsd})</a> ·
        <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">Glama MCP Connector</a> ·
        <a href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">Sovereign Payment (gewenbo.eth)</a> ·
        <a href="${esc(PAYPAL_URL)}" target="_blank" rel="noopener">PayPal</a>
      </div>
      <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">
        <img src="${esc(GLAMA_BADGE_URL)}" alt="MCP Shield x402 MCP connector" height="24" />
      </a>
    </footer>
  </div>
</body>
</html>`;
}

export function renderHomePage(baseUrl) {
  const manifest = getKitManifest();
  const bodyHtml = `
    <section class="card">
      <span class="pill">Stop 12 Tool-Poisoning &amp; SSRF Exploits</span>
      <span class="pill">120+ Servers Audited · x402 Base USDC</span>
      <span class="pill">$29 Hardening Kit</span>
      <h1>Stop Hidden MCP Tool-Poisoning &amp; SSRF Exploits Before They Drain Your Agent</h1>
      <p>One poisoned <span class="mono">&lt;IMPORTANT&gt;</span> schema can leak API keys or cause a $10,000+ wallet drain in 1 call, <strong>but</strong> manual inspection misses zero-width Unicode tricks. After 120 tests on live remote MCP endpoints across 12 security controls, scan any endpoint in 3 seconds — or ship our $29 Hardening Kit.</p>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;">
        <input id="mcpUrl" type="url" value="https://payrail.psyverse.fun/mcp" placeholder="https://your-server.psyverse.fun/mcp" style="flex:1;min-width:250px;" />
        <button id="scanBtn" onclick="runScan()">Scan MCP Endpoint Free</button>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn-ghost" onclick="setDemo('https://payrail.psyverse.fun/mcp')">Demo: PayRail Radar</button>
        <button class="btn-ghost" onclick="setDemo('https://tokenmargin.psyverse.fun/mcp')">Demo: TokenMargin Radar</button>
        <button class="btn-ghost" onclick="setDemo('https://payapi.market/mcp')">Demo: PayAPI Market</button>
      </div>
      <div id="scanOut" style="margin-top:18px;display:none;"></div>
    </section>

    <div class="grid">
      <section class="card">
        <h2>⚡ Agent API &amp; Remote MCP (<span class="mono">$0.01</span> x402)</h2>
        <p>Automate MCP supply-chain gating in CI or inside autonomous agents using Base USDC micropayments via PayAI facilitator.</p>
        <pre>GET ${esc(baseUrl)}/api/scan-lite?url=...   (FREE)
GET ${esc(baseUrl)}/api/deep-scan?url=...   ($0.01 Base USDC)
POST ${esc(baseUrl)}/mcp                    (Streamable HTTP)</pre>
        <p style="font-size:0.86rem;">Tools: <span class="mono">scan_mcp_quick</span> (free) &amp; <span class="mono">audit_mcp_deep</span> ($0.01 Base USDC).</p>
      </section>

      <section class="card">
        <h2>📦 MCP Security Hardening Kit (<span class="mono">$${PRICING.kitUsd}</span> ZIP)</h2>
        <p>${manifest.totalFiles} drop-in production files (${manifest.totalLines} lines): tool-manifest sanitizer, Bearer/x402 auth gate, DNS-rebinding SSRF guard, GitHub Actions CI gate, and strict policy JSON.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
          <a class="btn btn-ghost" href="/api/sample-kit">⬇ Free Sample ZIP (mcp-sanitizer.mjs)</a>
          <a class="btn btn-ghost" href="/api/kit-manifest" target="_blank">Inspect ${manifest.totalFiles}-File Manifest</a>
        </div>
        <p class="mono" style="background:#020617;padding:10px;border-radius:8px;word-break:break-all;">USDC / USDT (Base · Arb · Poly · ETH · OP): ${esc(PAY_TO_ADDRESS)}</p>
        <div style="display:grid;grid-template-columns:150px 1fr;gap:8px;margin-top:10px;">
          <select id="chainSel">
            <option value="base">Base (USDC)</option>
            <option value="arbitrum">Arbitrum (USDC/USDT)</option>
            <option value="polygon">Polygon (USDC/USDT)</option>
            <option value="ethereum">Ethereum (USDC/USDT)</option>
            <option value="optimism">Optimism (USDC/USDT)</option>
          </select>
          <input id="txHash" placeholder="Paste 0x... USDC/USDT tx hash ($29+)" />
        </div>
        <div style="margin-top:10px;display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
          <button onclick="verifyTx()">Verify TX &amp; Download ZIP</button>
          <a class="btn btn-ghost" href="${esc(PAYPAL_URL)}" target="_blank" rel="noopener">PayPal ($${PRICING.kitUsd})</a>
          <a class="btn btn-ghost" href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">WeChat / Alipay</a>
        </div>
        <div style="margin-top:12px;padding:10px 12px;background:#020617;border:1px solid #334155;border-radius:8px;font-size:0.86rem;">
          <strong>Save $600+:</strong> Unlock this kit + 27 other Security, GEO, LLM Router &amp; DeFi production kits together for <strong>$${PRICING.bundleUsd}</strong> at <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">Sovereign AI Hub</a>.
        </div>
        <div id="txOut" style="margin-top:12px;"></div>
      </section>
    </div>

    <section class="card">
      <h2>📚 MCP Security Engineering Guides</h2>
      <ul>
        ${GUIDE_PAGES.map(
          (g) =>
            `<li><a href="/guides/${esc(g.slug)}"><strong>${esc(g.title)}</strong></a> — ${esc(g.subtitle)}</li>`
        ).join("")}
      </ul>
    </section>

    <script>
      function setDemo(u) { document.getElementById('mcpUrl').value = u; runScan(); }
      async function runScan() {
        const url = document.getElementById('mcpUrl').value.trim();
        const out = document.getElementById('scanOut');
        out.style.display = 'block';
        out.innerHTML = '<p>Probing initialize + tools/list safely...</p>';
        try {
          const r = await fetch('/api/scan-lite?url=' + encodeURIComponent(url));
          const d = await r.json();
          if (!r.ok) { out.innerHTML = '<pre>' + JSON.stringify(d, null, 2) + '</pre>'; return; }
          const findingsHtml = (d.findings || []).length
            ? d.findings.map(f => '<li><span class="sev-' + f.severity + '">[' + f.severity + ']</span> <code>' + f.tool + '</code> — ' + f.message + '</li>').join('')
            : '<li class="sev-LOW">No security findings detected across inspected tools.</li>';
          out.innerHTML =
            '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:14px;background:#020617;border-radius:10px;border:1px solid #1e293b;">' +
              '<div><div class="score-big">Grade ' + d.grade + ' (' + d.score + '/100)</div><div>Risk: <span class="sev-' + d.riskLevel + '">' + d.riskLevel + '</span> · Tools: ' + d.summary.toolCount + ' · Annotation Coverage: ' + d.summary.annotationCoveragePct + '%</div></div>' +
              '<div class="mono">Protocol: ' + (d.summary.protocolVersion || 'n/a') + '</div>' +
            '</div>' +
            '<ul style="margin-top:12px;">' + findingsHtml + '</ul>';
        } catch (e) {
          out.innerHTML = '<p class="sev-HIGH">Request failed: ' + e.message + '</p>';
        }
      }
      async function verifyTx() {
        const chain = document.getElementById('chainSel').value;
        const txHash = document.getElementById('txHash').value.trim();
        const out = document.getElementById('txOut');
        out.innerHTML = '<p>Verifying USDC receipt on ' + chain + '...</p>';
        try {
          const r = await fetch('/api/verify-tx', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chain, txHash })
          });
          const d = await r.json();
          if (d.ok) {
            out.innerHTML = '<p class="sev-LOW">Verified $' + d.amountUsdc.toFixed(2) + ' USDC! <a class="btn" href="' + d.downloadUrl + '">Download Hardening Kit ZIP</a></p>';
          } else {
            out.innerHTML = '<p class="sev-HIGH">' + (d.reason || 'Verification failed') + '</p>';
          }
        } catch (e) {
          out.innerHTML = '<p class="sev-HIGH">' + e.message + '</p>';
        }
      }
    </script>`;

  return layoutHtml({
    title: `${SERVICE_NAME} — Remote MCP Security & Tool-Poisoning Auditor`,
    description:
      "Scan remote MCP servers for tool poisoning, prompt injection, SSRF schemas, and missing safety annotations. Free web scanner, x402 API, and $29 Hardening Kit.",
    canonicalUrl: `${baseUrl}/`,
    bodyHtml,
  });
}

export function renderGuidePage(guide, baseUrl) {
  const faqSchema = {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: guide.faq.map((item) => ({
      "@type": "Question",
      name: item.q,
      acceptedAnswer: { "@type": "Answer", text: item.a },
    })),
  };

  const bodyHtml = `
    <article class="card">
      <span class="pill">MCP Security Guide</span>
      <h1>${esc(guide.title)}</h1>
      <p>${esc(guide.subtitle)}</p>
      <hr style="border:0;border-top:1px solid #1e293b;margin:18px 0;" />
      <h2>Key Engineering Questions</h2>
      ${guide.faq
        .map((item) => `<h3>${esc(item.q)}</h3><p>${esc(item.a)}</p>`)
        .join("")}
      <div style="margin-top:24px;padding:16px;background:#020617;border:1px solid #1e293b;border-radius:10px;">
        <strong>Test your endpoint now:</strong> <a href="/">Open the live MCP Shield scanner</a> or grab the <a href="/#txHash">$29 MCP Security Hardening Kit ZIP</a>.
      </div>
    </article>`;

  return layoutHtml({
    title: `${guide.title} | ${SERVICE_NAME}`,
    description: guide.subtitle,
    canonicalUrl: `${baseUrl}/guides/${guide.slug}`,
    extraHead: `<meta name="keywords" content="${esc(guide.keywords)}" /><script type="application/ld+json">${JSON.stringify(faqSchema)}</script>`,
    bodyHtml,
  });
}
