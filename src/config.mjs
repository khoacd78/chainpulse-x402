import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const APP_ROOT = path.resolve(__dirname, "..");

export const DEFAULT_PAY_TO = "0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4";
export const PAY_TO = (process.env.PAY_TO || DEFAULT_PAY_TO).trim();
export const PORT = Number(process.env.PORT || 8080);
export const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL
  ? process.env.PUBLIC_BASE_URL.replace(/\/+$/, "")
  : "";
export const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(APP_ROOT, "data"));
export const DIST_DIR = path.resolve(process.env.DIST_DIR || path.join(APP_ROOT, "dist"));
export const STORE_FILE = path.join(DATA_DIR, "state.json");
export const FIREBASE_CONFIG_FILE = path.join(APP_ROOT, "firebase-applet-config.json");

export const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

export const CHAINS = {
  base: {
    key: "base",
    name: "Base",
    chainId: 8453,
    caip2: "eip155:8453",
    symbol: "USDC",
    assetName: "USD Coin",
    assetVersion: "2",
    token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    decimals: 6,
    nativeSymbol: "ETH",
    minConfirmations: 2,
    supportsX402Exact: true,
    rpcs: [
      "https://base-rpc.publicnode.com",
      "https://mainnet.base.org",
    ],
  },
  polygon: {
    key: "polygon",
    name: "Polygon",
    chainId: 137,
    caip2: "eip155:137",
    symbol: "USDC",
    assetName: "USD Coin",
    assetVersion: "2",
    token: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    decimals: 6,
    nativeSymbol: "POL",
    minConfirmations: 2,
    supportsX402Exact: true,
    rpcs: [
      "https://polygon-bor-rpc.publicnode.com",
    ],
  },
  arbitrum: {
    key: "arbitrum",
    name: "Arbitrum One",
    chainId: 42161,
    caip2: "eip155:42161",
    symbol: "USDC",
    assetName: "USD Coin",
    assetVersion: "2",
    token: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    decimals: 6,
    nativeSymbol: "ETH",
    minConfirmations: 2,
    supportsX402Exact: true,
    rpcs: [
      "https://arbitrum-one-rpc.publicnode.com",
      "https://arb1.arbitrum.io/rpc",
    ],
  },
  bsc: {
    key: "bsc",
    name: "BNB Smart Chain",
    chainId: 56,
    caip2: "eip155:56",
    symbol: "USDT",
    assetName: "Tether USD (BEP20)",
    assetVersion: "1",
    token: "0x55d398326f99059fF775485246999027B3197955",
    decimals: 18,
    nativeSymbol: "BNB",
    minConfirmations: 3,
    supportsX402Exact: false,
    rpcs: [
      "https://bsc-rpc.publicnode.com",
      "https://bsc-dataseed.binance.org/",
    ],
  },
};

export const EXTRA_TOKENS = {
  bsc: [
    { symbol: "USDC", address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", decimals: 18 },
    { symbol: "WBNB", address: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c", decimals: 18 },
  ],
  base: [
    { symbol: "WETH", address: "0x4200000000000000000000000000000000000006", decimals: 18 },
  ],
  polygon: [
    { symbol: "USDT", address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
  ],
  arbitrum: [
    { symbol: "USDT", address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
  ],
};

export const FACILITATORS_BY_CHAIN = {
  base: [
    "https://facilitator.payai.network",
    "https://x402.dexter.cash",
    "https://facilitator.ultravioletadao.xyz",
  ],
  polygon: [
    "https://facilitator.payai.network",
    "https://x402.polygon.technology",
    "https://x402.dexter.cash",
    "https://facilitator.ultravioletadao.xyz",
  ],
  arbitrum: [
    "https://facilitator.payai.network",
    "https://x402.dexter.cash",
    "https://facilitator.ultravioletadao.xyz",
  ],
};

export const PAID_ROUTES = {
  "GET /v1/evm/wallet-intel": {
    path: "/v1/evm/wallet-intel",
    method: "GET",
    priceUsd: process.env.PRICE_WALLET_INTEL || "0.005",
    description: "Multi-chain EVM wallet inspector across BSC, Base, Polygon & Arbitrum (native, USDT/USDC balances, tx counts, EOA/contract check).",
    sampleQuery: "?address=0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4",
  },
  "GET /v1/evm/contract-scan": {
    path: "/v1/evm/contract-scan",
    method: "GET",
    priceUsd: process.env.PRICE_CONTRACT_SCAN || "0.01",
    description: "Live EVM smart contract static security scanner (PUSH-aware opcode scan, EIP-1967/1167 proxy detection, ERC-20 owner/mint/blacklist/fee selector heuristics, risk score 0-100).",
    sampleQuery: "?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  },
  "POST /v1/evm/eip712-audit": {
    path: "/v1/evm/eip712-audit",
    method: "POST",
    priceUsd: process.env.PRICE_EIP712_AUDIT || "0.005",
    description: "EIP-712 typed-data signature phishing & drain risk auditor (Permit, Permit2, Seaport, EIP-3009) checking unlimited allowances, replay bindings, deadlines, and live on-chain spender bytecode.",
    sampleBody: {
      domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
      primaryType: "Permit",
      message: { owner: "0x000000000000000000000000000000000000dEaD", spender: "0x0000000000000000000000000000000000000001", value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: "0", deadline: "115792089237316195423570985008687907853269984665640564039457584007913129639935" },
    },
  },
  "GET /v1/evm/eip712-audit": {
    path: "/v1/evm/eip712-audit",
    method: "GET",
    priceUsd: process.env.PRICE_EIP712_AUDIT || "0.005",
    description: "EIP-712 typed-data signature phishing & drain risk auditor (GET variant accepting base64url ?payload= JSON or ?sample=permit).",
    sampleQuery: "?sample=permit",
  },
  "GET /v1/security/domain-audit": {
    path: "/v1/security/domain-audit",
    method: "GET",
    priceUsd: process.env.PRICE_DOMAIN_AUDIT || "0.005",
    description: "Live domain DNS, SPF, DMARC, TLS certificate expiry/SANs, and HTTPS security header audit with weighted 0-100 score and letter grade.",
    sampleQuery: "?domain=example.com",
  },
  "POST /v1/web/extract": {
    path: "/v1/web/extract",
    method: "POST",
    priceUsd: process.env.PRICE_WEB_EXTRACT || "0.002",
    description: "SSRF-hardened webpage to clean Markdown & structured metadata extractor (title, description, OpenGraph, JSON-LD, headings, links) built for AI agents.",
    sampleBody: { url: "https://example.com" },
  },
  "GET /v1/web/extract": {
    path: "/v1/web/extract",
    method: "GET",
    priceUsd: process.env.PRICE_WEB_EXTRACT || "0.002",
    description: "SSRF-hardened webpage to clean Markdown & structured metadata extractor (GET query variant for AI agents and automated x402 probes).",
    sampleQuery: "?url=https://example.com",
  },
  "GET /v1/evm/gas-oracle": {
    path: "/v1/evm/gas-oracle",
    method: "GET",
    priceUsd: process.env.PRICE_GAS_ORACLE || "0.002",
    description: "Live multi-chain EVM gas price oracle (BSC, Base, Polygon, Arbitrum) with native & USD fee estimates for native transfer, ERC-20 transfer, and DEX swap plus cheapest-chain pick.",
    sampleQuery: "?chains=bsc,base,polygon,arbitrum",
  },
  "GET /v1/evm/tx-intel": {
    path: "/v1/evm/tx-intel",
    method: "GET",
    priceUsd: process.env.PRICE_TX_INTEL || "0.005",
    description: "Live EVM transaction receipt decoder returning status, confirmations, gas fee paid, and decoded ERC-20 Transfer & Approval events with known stablecoin symbols.",
    sampleQuery: "?chain=base&tx=0x0000000000000000000000000000000000000000000000000000000000000001",
  },
  "GET /v1/web/seo-audit": {
    path: "/v1/web/seo-audit",
    method: "GET",
    priceUsd: process.env.PRICE_SEO_AUDIT || "0.002",
    description: "Live SSRF-hardened SEO & AI-readiness auditor checking HTTPS, title, meta description, canonical, H1, OpenGraph, JSON-LD, robots.txt, sitemap.xml, and llms.txt with 0-100 score.",
    sampleQuery: "?url=https://example.com",
  },
};

export const STORE_PRODUCTS = [
  {
    id: "evm-paygate-kit",
    name: "EVM PayGate & x402 Starter Kit",
    version: "1.0.0",
    priceUsd: "19.00",
    zipFile: "evm-paygate-kit-v1.0.0.zip",
    tagline: "Accept BEP20 USDT + Base/Polygon/Arbitrum USDC + x402 payments with zero KYC, zero private keys, and 0% processor fees.",
    highlights: [
      "Zero-dependency Node.js 22 library (verifyErc20Transfer, createX402Middleware, OrderStore)",
      "Zero-dependency Python 3.12 stdlib library + runnable HTTP checkout server",
      "Embeddable dark-mode crypto checkout widget (BSC, Base, Polygon, Arbitrum)",
      "Dockerfile, docker-compose.yml, Render blueprint, and automated test suites",
    ],
  },
  {
    id: "defi-security-ops-pack",
    name: "DeFi & EVM Security Ops Pack",
    version: "1.0.0",
    priceUsd: "15.00",
    zipFile: "defi-security-ops-pack-v1.0.0.zip",
    tagline: "PUSH-aware EVM contract risk scanner CLI, multi-chain stablecoin treasury watcher, and automation templates.",
    highlights: [
      "Standalone Python 3.12 EVM audit CLI (Markdown, JSON & CSV output)",
      "Multi-chain treasury balance & threshold watcher with Discord/Telegram/Slack webhook payloads",
      "Token due diligence checklist, n8n workflow JSON & GitHub Action monitor template",
      "Full unit + live read-only RPC test suite included",
    ],
  },
  {
    id: "mcp-x402-launch-kit",
    name: "MCP + x402 Launch Kit",
    version: "1.0.0",
    priceUsd: "9.00",
    zipFile: "mcp-x402-launch-kit-v1.0.0.zip",
    tagline: "Ship a spec-compliant x402 v2 + Streamable HTTP Remote MCP (/mcp) API scoring 100/100 on discovery & auto-registered across 5 directories.",
    highlights: [
      "Zero-dependency Node.js 22 server template (Verify -> Execute -> Settle, strict v2 challenge, /mcp)",
      "Standalone Python 3.12 quality grader CLI (x402_quality_audit.py, 0-100 score)",
      "Automated 5-directory submitter CLI (Agent402, x402dash, 402 Index, Market402, HIVE402)",
      "Official MCP Registry server.json template + passing Node & Python test suites",
    ],
  },
  {
    id: "telegram-treasury-bot-kit",
    name: "Telegram Crypto Treasury & Whale Alert Bot Kit",
    version: "1.0.0",
    priceUsd: "12.00",
    zipFile: "telegram-treasury-bot-kit-v1.0.0.zip",
    tagline: "24/7 read-only Telegram alerts for USDT/USDC inflows, outflows, low treasury thresholds, and gas spikes across BSC, Base, Polygon & Arbitrum.",
    highlights: [
      "Zero-dependency Node.js 22 watcher with automatic RPC failover (zero private keys)",
      "HTML-safe Telegram Bot API alerts + --dry-run testing mode",
      "Free 24/7 GitHub Actions 15-min cron workflow template + Dockerfile",
      "Full automated test suite (node --test) verified on live 4-chain RPCs",
    ],
  },
  {
    id: "chainpulse-all-in-one-bundle",
    name: "Complete ChainPulse Builder Bundle (3 Kits)",
    version: "1.0.0",
    priceUsd: "29.00",
    zipFile: "chainpulse-all-in-one-bundle-v1.0.0.zip",
    tagline: "Save $14 vs buying separately ($43 value): EVM PayGate Kit ($19) + DeFi Security Ops Pack ($15) + MCP + x402 Launch Kit ($9).",
    highlights: [
      "Full EVM PayGate & x402 Starter Kit v1.0.0 (Node.js + Python checkout & widget)",
      "Full DeFi & EVM Security Ops Pack v1.0.0 (CLI scanner + treasury watcher + n8n/GHA)",
      "Full MCP + x402 Launch Kit v1.0.0 (/mcp template + 100/100 grader + 5-directory submitter)",
      "Instant verified ZIP download via BEP20 USDT or Base/Polygon/Arbitrum USDC",
    ],
  },
];

export function decimalToRawBigInt(amountStr, decimals) {
  const s = String(amountStr).trim();
  if (!/^\d+(\.\d+)?$/.test(s)) {
    throw new Error(`Invalid decimal amount: ${amountStr}`);
  }
  const [whole, frac = ""] = s.split(".");
  if (frac.length > decimals) {
    throw new Error(`Too many decimal places (${frac.length} > ${decimals}) for ${amountStr}`);
  }
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, "0") || "0");
}

export function formatRawBigInt(raw, decimals, maxFrac = 6) {
  const value = BigInt(raw);
  const neg = value < 0n;
  const abs = neg ? -value : value;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  const fracFull = (abs % scale).toString().padStart(decimals, "0");
  const frac = decimals > maxFrac ? fracFull.slice(0, maxFrac) : fracFull.padEnd(maxFrac, "0");
  return `${neg ? "-" : ""}${whole}.${frac}`;
}
