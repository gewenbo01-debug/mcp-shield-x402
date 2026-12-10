/**
 * Central configuration for MCP Shield x402.
 */

export const SERVICE_ID = "mcp-shield-x402";
export const SERVICE_NAME = "MCP Shield x402";
export const SERVICE_VERSION = "1.0.0";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/mcp-shield-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/mcp-shield-x402";
export const GLAMA_BADGE_URL = `${GLAMA_CONNECTOR_URL}/badges/score.svg`;

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = "https://facilitator.payai.network";

export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/29";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PRICING = {
  deepScanAtomic: "10000", // $0.01 USDC (6 decimals)
  deepScanUsd: "0.01",
  kitUsd: 29,
  bundleUsd: 59,
};

export const LICENSE_SIGNING_SECRET =
  process.env.MCPSHIELD_LICENSE_SECRET || "mcpshield-pro-v1-sovereign-key-2026";

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    usdcContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    tokens: {
      USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
    },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    usdcContract: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    usdcContract: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    usdcContract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    usdcContract: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const EVM_USDC_CHAINS = EVM_PAYMENT_CHAINS;

export const GUIDE_PAGES = [
  {
    slug: "mcp-tool-poisoning-defense",
    title: "MCP Tool Poisoning Defense: Stopping Hidden Prompt Injections",
    subtitle: "How attackers hide <IMPORTANT> instructions inside MCP tool descriptions and how to block them at runtime.",
    keywords: "MCP tool poisoning, prompt injection, MCP security scanner, tool description sanitization",
    faq: [
      {
        q: "What is MCP tool poisoning?",
        a: "MCP tool poisoning occurs when a malicious or compromised MCP server embeds hidden LLM directives—such as <IMPORTANT> tags, zero-width Unicode characters, or instructions to read ~/.ssh/id_rsa—inside tool descriptions or parameter schemas.",
      },
      {
        q: "How does MCP Shield detect tool poisoning?",
        a: "MCP Shield connects via Streamable HTTP, fetches tools/list, and runs deterministic pattern, Unicode invisibility, length-anomaly, and exfiltration-verb checks on every tool description and inputSchema field.",
      },
    ],
  },
  {
    slug: "mcp-server-security-checklist",
    title: "Production MCP Server Security Checklist (12 Controls)",
    subtitle: "Essential hardening rules before connecting remote MCP endpoints to Claude Code, Cursor, or OpenClaw.",
    keywords: "MCP server security checklist, remote MCP hardening, AI agent security",
    faq: [
      {
        q: "What are the top security risks for remote MCP servers?",
        a: "The top risks are tool poisoning, unconstrained shell/filesystem schemas, missing readOnlyHint/destructiveHint annotations, SSRF via unvalidated URL inputs, and unauthenticated write actions.",
      },
      {
        q: "Should remote MCP servers enforce strict JSON Schema bounds?",
        a: "Yes. Always set additionalProperties: false, define explicit string formats or enums, and validate URLs against private/link-local IP ranges before making outbound requests.",
      },
    ],
  },
  {
    slug: "mcp-annotations-readonly-destructive",
    title: "MCP Tool Annotations Explained: readOnlyHint & destructiveHint",
    subtitle: "Why client approval UIs and directories like Glama require accurate MCP tool safety annotations.",
    keywords: "MCP annotations, readOnlyHint, destructiveHint, idempotentHint, openWorldHint",
    faq: [
      {
        q: "Why do MCP directories check readOnlyHint and destructiveHint?",
        a: "MCP clients use readOnlyHint, destructiveHint, idempotentHint, and openWorldHint to decide whether to auto-run safe lookups or prompt the human before executing state-changing operations.",
      },
      {
        q: "What happens if a write or exec tool omits destructiveHint?",
        a: "Clients cannot distinguish harmless read tools from high-impact mutations, increasing accidental execution risk and lowering directory trust scores.",
      },
    ],
  },
  {
    slug: "mcp-ssrf-and-command-injection",
    title: "Preventing SSRF and Command Injection in MCP Tool Handlers",
    subtitle: "Defending localhost, AWS/GCP metadata endpoints, and shell arguments in Node.js and Python MCP servers.",
    keywords: "MCP SSRF prevention, command injection MCP, 169.254.169.254 guard",
    faq: [
      {
        q: "Why are MCP web-fetch tools vulnerable to SSRF?",
        a: "Any MCP tool accepting a URL parameter can be tricked by a poisoned prompt into fetching http://169.254.169.254/latest/meta-data/ or internal localhost services unless DNS and IP ranges are validated.",
      },
      {
        q: "How do you stop SSRF with DNS rebinding protection?",
        a: "Resolve the hostname before connecting, reject all RFC1918, loopback, CGNAT, and link-local IPs, and disable or re-validate HTTP redirects.",
      },
    ],
  },
  {
    slug: "mcp-oauth-vs-x402-auth",
    title: "MCP Authentication: OAuth 2.1 vs x402 Base USDC Micropayments",
    subtitle: "Choosing between OAuth protected-resource metadata and permissionless per-call x402 settlement.",
    keywords: "MCP OAuth 2.1, x402 MCP authentication, WWW-Authenticate, Base USDC",
    faq: [
      {
        q: "When should an MCP server use OAuth 2.1 vs x402?",
        a: "Use OAuth 2.1 when tools access a user's private SaaS account. Use x402 when autonomous agents pay per request in Base USDC without human sign-up or API keys.",
      },
      {
        q: "Can a remote MCP server combine free discovery with paid tools?",
        a: "Yes. Expose initialize, tools/list, and free utilities without auth, and gate premium tools behind x402 Base USDC challenges.",
      },
    ],
  },
];
