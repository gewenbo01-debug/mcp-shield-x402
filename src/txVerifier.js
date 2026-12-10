/**
 * Real On-Chain EVM USDC Transfer Receipt Verifier + HMAC-SHA256 Token Issuer
 * + Zero-Dependency Pure-Node ZIP Builder for MCP Security Hardening Kit ($29).
 */

import crypto from "node:crypto";
import { EVM_PAYMENT_CHAINS, LICENSE_SIGNING_SECRET, PAY_TO_ADDRESS, PRICING } from "./config.js";
import { buildHardeningKitFiles } from "./kitFiles.js";

const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function buildZipBuffer(files = buildHardeningKitFiles(), rootDir = "mcp-security-hardening-kit/") {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(`${rootDir}${file.name}`, "utf8");
    const dataBuf = Buffer.from(file.content, "utf8");
    const crc = crc32(dataBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0x5421, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x5421, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    localParts.push(local, dataBuf);
    centralParts.push(central);
    offset += local.length + dataBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function getKitManifest() {
  const files = buildHardeningKitFiles();
  return {
    sku: "MCPSHIELD-PRO-V1",
    priceUsd: PRICING.kitUsd,
    bundleUsd: PRICING.bundleUsd,
    totalFiles: files.length,
    totalBytes: files.reduce((a, f) => a + Buffer.byteLength(f.content, "utf8"), 0),
    totalLines: files.reduce((a, f) => a + f.content.split("\n").length, 0),
    files: files.map((f) => ({
      path: f.name,
      bytes: Buffer.byteLength(f.content, "utf8"),
      lines: f.content.split("\n").length,
    })),
  };
}

/**
 * Free 2-file runnable MCP sanitizer sample ZIP so visitors can test locally before purchasing.
 */
export function buildSampleKitZipBuffer() {
  const kitFiles = buildHardeningKitFiles();
  const sanitizerFile = kitFiles.find((f) => f.name === "mcp-sanitizer.mjs");
  const sampleFiles = [
    {
      name: "README-SAMPLE.md",
      content: `# MCP Shield Free Sanitizer Sample (1 of 7 files)

Drop-in Node 20+ runtime guard (zero dependencies) that blocks hidden <IMPORTANT> tags,
zero-width Unicode tricks, and credential-path exfiltration in MCP tools/list payloads:

\`\`\`js
import { sanitizeToolManifest } from "./mcp-sanitizer.mjs";
const safeTools = sanitizeToolManifest(remoteToolsList);
\`\`\`

Unlock all 7 production files (auth gate, DNS-rebinding SSRF guard, CI gate, GitHub Action, strict policy JSON) for $${PRICING.kitUsd} at https://mcp-shield.psyverse.fun/ or get the complete All-Kit Sovereign Bundle for $${PRICING.bundleUsd} at https://sovereign-ai.psyverse.fun/
`,
    },
    ...(sanitizerFile ? [sanitizerFile] : []),
  ];
  return buildZipBuffer(sampleFiles, "mcp-shield-sanitizer-sample/");
}

export function isValidTxHash(hash) {
  return typeof hash === "string" && /^0x[0-9a-fA-F]{64}$/.test(hash.trim());
}

export function issueKitToken({ payer, chain, txHash, amountUsdc }) {
  const payload = {
    sku: "MCPSHIELD-PRO-V1",
    payer,
    chain,
    txHash,
    amountUsdc,
    issuedAt: new Date().toISOString(),
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", LICENSE_SIGNING_SECRET)
    .update(encoded)
    .digest("base64url");
  return `MCPSHIELD-PRO.${encoded}.${sig}`;
}

export function verifyKitToken(token) {
  if (!token || typeof token !== "string") {
    return { valid: false, reason: "missing_token" };
  }
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "MCPSHIELD-PRO") {
    return { valid: false, reason: "invalid_token_format" };
  }
  const [, encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac("sha256", LICENSE_SIGNING_SECRET)
    .update(encoded)
    .digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { valid: false, reason: "invalid_signature" };
  }
  try {
    const claims = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    return { valid: true, claims };
  } catch {
    return { valid: false, reason: "corrupt_claims" };
  }
}

export function parseUsdcTransferFromReceipt(receipt, tokenContracts, payTo = PAY_TO_ADDRESS) {
  if (!receipt || receipt.status !== "0x1") {
    return { found: false, reason: "tx_failed_or_pending" };
  }
  const tokenMap = new Map();
  if (typeof tokenContracts === "string") {
    tokenMap.set(tokenContracts.toLowerCase(), { symbol: "USDC", decimals: 6 });
  } else if (tokenContracts && typeof tokenContracts === "object") {
    for (const [symbol, meta] of Object.entries(tokenContracts)) {
      if (meta?.address) {
        tokenMap.set(meta.address.toLowerCase(), { symbol, decimals: Number(meta.decimals || 6) });
      }
    }
  }
  const targetRecipient = payTo.toLowerCase().replace(/^0x/, "").padStart(64, "0");

  let totalScaled = 0;
  let fromAddr = "";
  let matchedSymbol = "USDC";
  let lastRaw = 0n;

  for (const log of receipt.logs || []) {
    const meta = tokenMap.get((log.address || "").toLowerCase());
    if (!meta) continue;
    const topics = log.topics || [];
    if (topics.length < 3) continue;
    if ((topics[0] || "").toLowerCase() !== TRANSFER_TOPIC) continue;
    const toTopic = (topics[2] || "").toLowerCase().replace(/^0x/, "");
    if (toTopic !== targetRecipient) continue;

    const rawAmount = BigInt(log.data || "0x0");
    if (rawAmount > 0n) {
      lastRaw += rawAmount;
      totalScaled += Number(rawAmount) / 10 ** meta.decimals;
      matchedSymbol = meta.symbol;
      fromAddr = "0x" + (topics[1] || "").slice(-40);
    }
  }

  if (lastRaw === 0n) {
    return { found: false, reason: "no_matching_stablecoin_transfer_to_merchant" };
  }

  return {
    found: true,
    symbol: matchedSymbol,
    from: fromAddr,
    rawAmount: lastRaw.toString(),
    usdcAmount: totalScaled,
  };
}

export async function verifyOnChainUsdcOrder({ chain = "base", txHash, minUsdc = PRICING.kitUsd }) {
  const chainKey = String(chain || "base").toLowerCase();
  const chainCfg = EVM_PAYMENT_CHAINS[chainKey];
  if (!chainCfg) {
    return {
      ok: false,
      status: 400,
      reason: `Unsupported chain '${chain}'. Use base, arbitrum, polygon, ethereum, or optimism.`,
    };
  }
  if (!isValidTxHash(txHash)) {
    return { ok: false, status: 400, reason: "Invalid transaction hash format (expected 0x + 64 hex chars)." };
  }

  try {
    const rpcRes = await fetch(chainCfg.rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_getTransactionReceipt",
        params: [txHash.trim()],
      }),
      signal: AbortSignal.timeout(8000),
    });
    const rpcJson = await rpcRes.json();
    const receipt = rpcJson?.result;
    if (!receipt) {
      return { ok: false, status: 404, reason: "Transaction receipt not found yet on " + chainCfg.name };
    }

    const match = parseUsdcTransferFromReceipt(receipt, chainCfg.tokens || chainCfg.usdcContract, PAY_TO_ADDRESS);
    if (!match.found) {
      return { ok: false, status: 402, reason: match.reason };
    }
    if (match.usdcAmount + 1e-6 < Number(minUsdc)) {
      return {
        ok: false,
        status: 402,
        reason: `Insufficient ${match.symbol} transfer: found $${match.usdcAmount.toFixed(2)}, minimum required $${minUsdc}.`,
      };
    }

    const token = issueKitToken({
      payer: match.from,
      chain: chainKey,
      txHash: txHash.trim(),
      amountUsdc: match.usdcAmount,
    });

    return {
      ok: true,
      status: 200,
      chain: chainCfg.name,
      symbol: match.symbol,
      explorerUrl: `${chainCfg.explorer}${txHash.trim()}`,
      payer: match.from,
      amountUsdc: match.usdcAmount,
      token,
      downloadUrl: `/api/download-kit?token=${encodeURIComponent(token)}`,
    };
  } catch (err) {
    return { ok: false, status: 502, reason: `RPC verification error: ${err.message}` };
  }
}
