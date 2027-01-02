import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  APP_ROOT,
  CHAINS,
  DIST_DIR,
  PAID_ROUTES,
  PAY_TO,
  PORT,
  PUBLIC_BASE_URL,
  STORE_FILE,
  STORE_PRODUCTS,
  decimalToRawBigInt,
  formatRawBigInt,
} from "./config.mjs";
import { rpcCall, verifyOnchainErc20Transfer } from "./evmRpc.mjs";
import { scanEvmContract } from "./services/contractScan.mjs";
import { auditDomain } from "./services/domainIntel.mjs";
import { SAMPLE_PHISHING_PERMIT, auditEip712TypedData } from "./services/eip712Audit.mjs";
import { inspectEvmWallet } from "./services/evmIntel.mjs";
import { getEvmGasOracle } from "./services/gasOracle.mjs";
import { auditSeoAndAiReadiness } from "./services/seoAudit.mjs";
import { inspectEvmTx } from "./services/txIntel.mjs";
import { extractWebContent } from "./services/webExtract.mjs";
import { handleMcpJsonRpc } from "./mcp.mjs";
import { createStore } from "./store.mjs";
import { buildPaymentRequirements, handleX402Payment } from "./x402.mjs";

const MAX_JSON_BODY = 64 * 1024;
const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0b0f17"/><circle cx="32" cy="32" r="20" fill="none" stroke="#38bdf8" stroke-width="5"/><path d="M18 33h8l4-10 6 18 4-8h6" fill="none" stroke="#34d399" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, X-ONCHAIN-TX, X-ONCHAIN-CHAIN",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, text, contentType = "text/plain; charset=utf-8") {
  res.writeHead(status, {
    "Content-Type": contentType,
    "Access-Control-Allow-Origin": "*",
  });
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_JSON_BODY) {
        reject(new Error("Request body too large (max 64 KiB)."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("Invalid JSON body."));
      }
    });
    req.on("error", reject);
  });
}

function resolveEffectiveBase(req, configuredBase) {
  if (configuredBase) return configuredBase.replace(/\/+$/, "");
  const protoHeader = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim();
  const proto = protoHeader || (process.env.K_SERVICE ? "https" : "http");
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || `localhost:${PORT}`).split(",")[0].trim();
  return `${proto}://${host}`;
}

function buildLlmsTxt(baseUrl, payTo) {
  return `# ChainPulse x402 API & Crypto Digital Storefront (v1.1.0)

> Pay-per-call EVM intelligence, gas fee oracle, transaction decoder, smart contract static security scanning, domain/TLS auditing, SEO/AI-readiness checks, and SSRF-hardened web extraction for AI agents. Settled in USDC (Base, Polygon, Arbitrum via x402 v2/v1) or direct BEP20 USDT (BNB Smart Chain).

- Base URL: ${baseUrl}
- Remote MCP Server (Streamable HTTP): ${baseUrl}/mcp
- Official GitHub: https://github.com/khoacd78/chainpulse-x402
- Pay-To Wallet (receive-only): ${payTo}
- Protocol: x402 v2 (\`PAYMENT-REQUIRED\`, \`PAYMENT-SIGNATURE\`, \`PAYMENT-RESPONSE\`) + v1 compat + \`X-ONCHAIN-TX\` direct proof
- Machine Discovery:
  - ${baseUrl}/.well-known/x402
  - ${baseUrl}/.well-known/x402.json
  - ${baseUrl}/.well-known/mcp.json
  - ${baseUrl}/.well-known/agent.json
  - ${baseUrl}/.well-known/ai-catalog.json
  - ${baseUrl}/openapi.json
  - ${baseUrl}/mcp.json

## Paid Endpoints (Verify -> Execute -> Settle: errors are never charged)
- \`GET ${baseUrl}/v1/evm/wallet-intel?address=0x...\` — $0.005 USDC/USDT per call
- \`GET ${baseUrl}/v1/evm/contract-scan?chain=base&address=0x...\` — $0.01 USDC/USDT per call
- \`POST ${baseUrl}/v1/evm/eip712-audit\` (or \`GET ?sample=permit\`) — $0.005 USDC/USDT per call
- \`GET ${baseUrl}/v1/evm/gas-oracle?chains=bsc,base,polygon,arbitrum\` — $0.002 USDC/USDT per call
- \`GET ${baseUrl}/v1/evm/tx-intel?chain=base&tx=0x...\` — $0.005 USDC/USDT per call
- \`GET ${baseUrl}/v1/security/domain-audit?domain=example.com\` — $0.005 USDC/USDT per call
- \`GET ${baseUrl}/v1/web/extract?url=https://example.com\` (or \`POST\` JSON) — $0.002 USDC/USDT per call
- \`GET ${baseUrl}/v1/web/seo-audit?url=https://example.com\` — $0.002 USDC/USDT per call

## Free Preview Endpoints (Bounded Demos)
- \`GET ${baseUrl}/v1/demo/wallet-intel\`
- \`GET ${baseUrl}/v1/demo/contract-scan\`
- \`GET ${baseUrl}/v1/demo/eip712-audit\`
- \`GET ${baseUrl}/v1/demo/gas-oracle\`
- \`GET ${baseUrl}/v1/demo/domain-audit\`

## Digital Products (Self-Custody On-Chain Checkout)
- \`GET ${baseUrl}/store/products\`
- \`POST ${baseUrl}/store/orders\`
- \`POST ${baseUrl}/store/orders/{orderId}/verify\`
`;
}

function buildWellKnownX402(baseUrl, payTo) {
  return {
    x402Version: 2,
    provider: {
      name: "ChainPulse",
      description: "Pay-per-call EVM, EIP-712 phishing audit, gas oracle, tx decoder, smart contract security, domain audit, SEO/AI-readiness, and web extraction APIs for AI agents.",
      payTo,
      website: baseUrl,
      docs: `${baseUrl}/llms.txt`,
      openapi: `${baseUrl}/openapi.json`,
      mcp: `${baseUrl}/.well-known/mcp.json`,
      mcpEndpoint: `${baseUrl}/mcp`,
      agentCard: `${baseUrl}/.well-known/agent.json`,
    },
    networks: Object.values(CHAINS).map((c) => ({
      key: c.key,
      caip2: c.caip2,
      symbol: c.symbol,
      asset: c.token,
      decimals: c.decimals,
      scheme: c.supportsX402Exact ? "exact" : "onchain-proof",
    })),
    endpoints: Object.entries(PAID_ROUTES).map(([key, cfg]) => ({
      id: key,
      method: cfg.method,
      path: cfg.path,
      url: `${baseUrl}${cfg.path}`,
      priceUsd: cfg.priceUsd,
      description: cfg.description,
      paymentRequirements: buildPaymentRequirements({
        routeConfig: cfg,
        resourceUrl: `${baseUrl}${cfg.path}`,
        payTo,
      }),
    })),
  };
}

function buildOpenApi(baseUrl, payTo) {
  const xPay = (priceUsd) => ({
    protocols: ["x402"],
    x402Version: 2,
    scheme: "exact",
    priceUsd,
    asset: CHAINS.base.token,
    assetSymbol: "USDC",
    network: CHAINS.base.caip2,
    payTo,
    acceptedNetworks: [CHAINS.base.caip2, CHAINS.polygon.caip2, CHAINS.arbitrum.caip2, CHAINS.bsc.caip2],
  });

  return {
    openapi: "3.1.0",
    info: {
      title: "ChainPulse x402 API & Storefront",
      version: "1.2.0",
      description: "Dual-rail x402 v2/v1 USDC (Base/Polygon/Arbitrum) and direct BEP20 USDT (BSC) micro-APIs ($0.002-$0.01) with Remote MCP server (/mcp). Verify -> Execute -> Settle: callers are never charged on errors.",
      contact: {
        name: "ChainPulse Support",
        url: "https://github.com/khoacd78/chainpulse-x402/issues",
      },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/health": { get: { summary: "Service health check", responses: { 200: { description: "OK" } } } },
      "/v1/evm/wallet-intel": {
        get: {
          summary: "Multi-chain EVM wallet inspector ($0.005)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/evm/wallet-intel"].priceUsd),
          parameters: [{ name: "address", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Wallet report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/evm/contract-scan": {
        get: {
          summary: "EVM smart contract static security scanner ($0.01)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/evm/contract-scan"].priceUsd),
          parameters: [
            { name: "chain", in: "query", required: false, schema: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] } },
            { name: "address", in: "query", required: true, schema: { type: "string" } },
          ],
          responses: { 200: { description: "Contract scan report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/evm/eip712-audit": {
        get: {
          summary: "EIP-712 Permit/Permit2/Seaport phishing auditor - GET ($0.005)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/evm/eip712-audit"].priceUsd),
          parameters: [
            { name: "payload", in: "query", required: false, schema: { type: "string" } },
            { name: "sample", in: "query", required: false, schema: { type: "string", enum: ["permit"] } },
          ],
          responses: { 200: { description: "EIP-712 risk audit" }, 402: { description: "x402 Payment Required" } },
        },
        post: {
          summary: "EIP-712 Permit/Permit2/Seaport phishing auditor - POST ($0.005)",
          "x-payment-info": xPay(PAID_ROUTES["POST /v1/evm/eip712-audit"].priceUsd),
          requestBody: {
            required: true,
            content: { "application/json": { schema: { type: "object", properties: { domain: { type: "object" }, primaryType: { type: "string" }, types: { type: "object" }, message: { type: "object" } }, required: ["primaryType", "message"] } } },
          },
          responses: { 200: { description: "EIP-712 risk audit" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/evm/gas-oracle": {
        get: {
          summary: "Multi-chain EVM gas fee oracle with USD estimates ($0.002)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/evm/gas-oracle"].priceUsd),
          parameters: [{ name: "chains", in: "query", required: false, schema: { type: "string", example: "bsc,base,polygon,arbitrum" } }],
          responses: { 200: { description: "Gas oracle report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/evm/tx-intel": {
        get: {
          summary: "EVM transaction receipt & ERC-20 event decoder ($0.005)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/evm/tx-intel"].priceUsd),
          parameters: [
            { name: "chain", in: "query", required: false, schema: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] } },
            { name: "tx", in: "query", required: true, schema: { type: "string" } },
          ],
          responses: { 200: { description: "Decoded transaction report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/security/domain-audit": {
        get: {
          summary: "Domain DNS/SPF/DMARC/TLS/HTTPS header audit ($0.005)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/security/domain-audit"].priceUsd),
          parameters: [{ name: "domain", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Domain audit report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/web/extract": {
        get: {
          summary: "SSRF-hardened webpage to Markdown extractor - GET ($0.002)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/web/extract"].priceUsd),
          parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Extracted Markdown and metadata" }, 402: { description: "x402 Payment Required" } },
        },
        post: {
          summary: "SSRF-hardened webpage to Markdown extractor - POST ($0.002)",
          "x-payment-info": xPay(PAID_ROUTES["POST /v1/web/extract"].priceUsd),
          requestBody: {
            required: true,
            content: { "application/json": { schema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] } } },
          },
          responses: { 200: { description: "Extracted Markdown and metadata" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/web/seo-audit": {
        get: {
          summary: "SEO & AI-readiness (robots/sitemap/llms.txt) audit ($0.002)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/web/seo-audit"].priceUsd),
          parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "SEO & AI-readiness audit" }, 402: { description: "x402 Payment Required" } },
        },
      },
    },
  };
}

function buildMcpSchema(baseUrl) {
  return {
    name: "chainpulse-x402",
    version: "1.2.0",
    transport: "streamable-http",
    endpoint: `${baseUrl}/mcp`,
    discovery: `${baseUrl}/.well-known/x402.json`,
    tools: [
      { name: "chainpulse_demo_wallet_intel", description: "Free live preview for the ChainPulse receive wallet.", endpoint: `GET ${baseUrl}/v1/demo/wallet-intel` },
      { name: "chainpulse_demo_contract_scan", description: "Free live scan of official Base USDC FiatTokenProxy.", endpoint: `GET ${baseUrl}/v1/demo/contract-scan` },
      { name: "chainpulse_demo_eip712_audit", description: "Free preview auditing a synthetic Base USDC Permit phishing signature.", endpoint: `GET ${baseUrl}/v1/demo/eip712-audit` },
      { name: "chainpulse_demo_gas_oracle", description: "Free live multi-chain EVM gas snapshot.", endpoint: `GET ${baseUrl}/v1/demo/gas-oracle` },
      {
        name: "evm_wallet_intel",
        description: "Inspect an EVM address across BSC, Base, Polygon, and Arbitrum ($0.005 via x402).",
        endpoint: `GET ${baseUrl}/v1/evm/wallet-intel`,
        inputSchema: { type: "object", properties: { address: { type: "string" } }, required: ["address"] },
      },
      {
        name: "evm_contract_scan",
        description: "Scan an EVM smart contract for proxy slots, opcodes, and token control selectors ($0.01 via x402).",
        endpoint: `GET ${baseUrl}/v1/evm/contract-scan`,
        inputSchema: {
          type: "object",
          properties: { chain: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] }, address: { type: "string" } },
          required: ["address"],
        },
      },
      {
        name: "evm_eip712_audit",
        description: "Audit EIP-712 typed-data signatures (Permit/Permit2/Seaport/EIP-3009) for drain risks ($0.005 via x402).",
        endpoint: `POST ${baseUrl}/v1/evm/eip712-audit`,
        inputSchema: { type: "object", properties: { payload: { type: "string" }, sample: { type: "string", enum: ["permit"] } } },
      },
      {
        name: "evm_gas_oracle",
        description: "Live gas fees and USD costs across BSC, Base, Polygon, and Arbitrum ($0.002 via x402).",
        endpoint: `GET ${baseUrl}/v1/evm/gas-oracle`,
        inputSchema: { type: "object", properties: { chains: { type: "string" } } },
      },
      {
        name: "evm_tx_intel",
        description: "Decode an EVM transaction receipt and ERC-20 Transfer/Approval events ($0.005 via x402).",
        endpoint: `GET ${baseUrl}/v1/evm/tx-intel`,
        inputSchema: {
          type: "object",
          properties: { chain: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] }, tx: { type: "string" } },
          required: ["tx"],
        },
      },
      {
        name: "domain_security_audit",
        description: "Audit a public domain for DNS, SPF, DMARC, TLS expiry, and security headers ($0.005 via x402).",
        endpoint: `GET ${baseUrl}/v1/security/domain-audit`,
        inputSchema: { type: "object", properties: { domain: { type: "string" } }, required: ["domain"] },
      },
      {
        name: "web_extract_markdown",
        description: "Extract clean Markdown and metadata from a public URL with SSRF protection ($0.002 via x402).",
        endpoint: `GET ${baseUrl}/v1/web/extract`,
        inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] },
      },
      {
        name: "web_seo_audit",
        description: "Audit a public URL for SEO & AI-readiness including llms.txt ($0.002 via x402).",
        endpoint: `GET ${baseUrl}/v1/web/seo-audit`,
        inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] },
      },
    ],
  };
}

function buildAgentCard(baseUrl, payTo) {
  return {
    protocolVersion: "1.0",
    name: "ChainPulse x402",
    description: "Pay-per-call EVM wallet intelligence, EIP-712 phishing signature auditing, gas oracle, tx decoder, smart contract static security scanning, domain/TLS auditing, SEO/AI-readiness checks, and SSRF-hardened web extraction settled in USDC (Base/Polygon/Arbitrum) or BEP20 USDT (BSC).",
    url: baseUrl,
    version: "1.2.0",
    provider: { organization: "ChainPulse", url: baseUrl },
    documentationUrl: `${baseUrl}/llms.txt`,
    mcpEndpoint: `${baseUrl}/mcp`,
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
    payments: {
      protocol: "x402",
      version: 2,
      payTo,
      networks: [CHAINS.base.caip2, CHAINS.polygon.caip2, CHAINS.arbitrum.caip2, CHAINS.bsc.caip2],
      priceRangeUsd: "$0.002-$0.01",
    },
    skills: [
      { id: "evm-wallet-intel", name: "Multi-Chain EVM Wallet Intel", description: "Native + USDT/USDC balances, tx counts, and EOA/contract checks across BSC, Base, Polygon, Arbitrum ($0.005).", tags: ["evm", "crypto", "wallet", "x402"] },
      { id: "evm-contract-scan", name: "EVM Contract Security Scan", description: "PUSH-aware bytecode opcode scan, proxy detection (EIP-1967, ZeppelinOS, EIP-1167), and ERC-20 selector risk score ($0.01).", tags: ["security", "smart-contract", "evm", "x402"] },
      { id: "evm-eip712-audit", name: "EIP-712 Phishing Signature Audit", description: "Audit Permit, Permit2, Seaport, and EIP-3009 typed-data signatures for unlimited allowances, replay bugs, and EOA spenders ($0.005).", tags: ["security", "eip712", "permit", "phishing", "x402"] },
      { id: "evm-gas-oracle", name: "Multi-Chain EVM Gas Oracle", description: "Real-time gas prices and USD fee estimates across BSC, Base, Polygon, and Arbitrum ($0.002).", tags: ["evm", "gas", "oracle", "x402"] },
      { id: "evm-tx-intel", name: "EVM Transaction Decoder", description: "Transaction receipt, confirmations, gas fee, and ERC-20 Transfer/Approval decoder ($0.005).", tags: ["evm", "transaction", "erc20", "x402"] },
      { id: "domain-security-audit", name: "Domain DNS/TLS/Header Audit", description: "DNS, SPF, DMARC, TLS cert expiry, and HTTPS security header audit with A-F grade ($0.005).", tags: ["security", "dns", "tls", "x402"] },
      { id: "web-extract-markdown", name: "SSRF-Hardened Web Extractor", description: "Clean HTML-to-Markdown, OpenGraph, JSON-LD, headings, and links extraction ($0.002).", tags: ["scraping", "markdown", "web", "x402"] },
      { id: "web-seo-audit", name: "SEO & AI-Readiness Audit", description: "Audit robots.txt, sitemap.xml, llms.txt, OpenGraph, canonical, JSON-LD, and headings ($0.002).", tags: ["seo", "llms-txt", "web", "x402"] },
    ],
  };
}

function buildAiCatalog(baseUrl, payTo) {
  return {
    name: "ChainPulse x402 API",
    version: "1.2.0",
    origin: baseUrl,
    mcp: `${baseUrl}/mcp`,
    x402: `${baseUrl}/.well-known/x402.json`,
    llms: `${baseUrl}/llms.txt`,
    payTo,
    buyerQueries: [
      "check EVM wallet USDT USDC balance across BSC Base Polygon Arbitrum",
      "scan ERC-20 smart contract bytecode for honeypot proxy owner mint risk",
      "audit EIP-712 Permit Permit2 Seaport typed data signature for wallet drainer phishing",
      "compare cheapest EVM gas fees in USD across Base Polygon Arbitrum BSC",
      "decode EVM transaction hash ERC-20 Transfer and Approval events",
      "audit domain DNS SPF DMARC TLS certificate expiry and HTTPS headers",
      "extract clean markdown from URL or audit llms.txt SEO AI readiness",
    ],
  };
}

function computeOrderAmount(priceUsd, decimals) {
  const baseRaw = decimalToRawBigInt(priceUsd, decimals);
  const saltUnits = BigInt(crypto.randomInt(1, 100));
  const saltScale = 10n ** BigInt(decimals - 4);
  const totalRaw = baseRaw + saltUnits * saltScale;
  return {
    raw: totalRaw,
    display: formatRawBigInt(totalRaw, decimals, 4),
  };
}

export function createAppServer({
  payTo = PAY_TO,
  publicBaseUrl = PUBLIC_BASE_URL,
  storeFile = STORE_FILE,
  useFirestore,
  distDir = DIST_DIR,
  fetchFn = globalThis.fetch,
  rpcFn = rpcCall,
  facilitatorsByChain,
  nowSec,
  minConfirmations,
  domainAuditFn = auditDomain,
  webExtractFn = extractWebContent,
} = {}) {
  const store = createStore({ storeFile, useFirestore });
  const indexHtmlPath = path.join(APP_ROOT, "public", "index.html");

  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
      const pathname = reqUrl.pathname;
      const method = (req.method || "GET").toUpperCase();

      if (method === "OPTIONS") {
        sendText(res, 204, "");
        return;
      }

      const effectiveBase = resolveEffectiveBase(req, publicBaseUrl);

      if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        const html = fs.readFileSync(indexHtmlPath, "utf8");
        sendText(res, 200, html, "text/html; charset=utf-8");
        return;
      }

      if (method === "GET" && (pathname === "/favicon.svg" || pathname === "/favicon.ico")) {
        sendText(res, 200, FAVICON_SVG, "image/svg+xml");
        return;
      }
      if (method === "GET" && pathname === "/robots.txt") {
        sendText(res, 200, `User-agent: *\nAllow: /\nSitemap: ${effectiveBase}/sitemap.xml\n# LLM index: ${effectiveBase}/llms.txt\n`, "text/plain; charset=utf-8");
        return;
      }
      if (method === "GET" && pathname === "/sitemap.xml") {
        const urls = ["/", "/tools", "/llms.txt", "/openapi.json", "/.well-known/x402.json", "/.well-known/mcp.json", "/.well-known/agent.json", "/.well-known/ai-catalog.json", "/mcp"];
        const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map((u) => `  <url><loc>${effectiveBase}${u}</loc></url>`).join("\n")}\n</urlset>\n`;
        sendText(res, 200, xml, "application/xml; charset=utf-8");
        return;
      }
      if (method === "GET" && (pathname === "/tools" || pathname === "/tools/")) {
        const toolsHtml = fs.readFileSync(path.join(APP_ROOT, "public", "tools.html"), "utf8");
        sendText(res, 200, toolsHtml, "text/html; charset=utf-8");
        return;
      }

      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, {
          ok: true,
          service: "chainpulse-x402-api",
          version: "1.2.0",
          payTo,
          chains: Object.keys(CHAINS),
          mcpEndpoint: `${effectiveBase}/mcp`,
          paidEndpointsCount: 8,
          timestamp: new Date().toISOString(),
        });
        return;
      }
      if (method === "GET" && pathname === "/metrics") {
        sendJson(res, 200, await store.getPublicMetrics());
        return;
      }
      if (method === "GET" && pathname === "/llms.txt") {
        sendText(res, 200, buildLlmsTxt(effectiveBase, payTo), "text/plain; charset=utf-8");
        return;
      }
      if (method === "GET" && (pathname === "/.well-known/x402.json" || pathname === "/.well-known/x402")) {
        sendJson(res, 200, buildWellKnownX402(effectiveBase, payTo));
        return;
      }
      if (method === "GET" && pathname === "/openapi.json") {
        sendJson(res, 200, buildOpenApi(effectiveBase, payTo));
        return;
      }
      if (method === "GET" && (pathname === "/mcp.json" || pathname === "/.well-known/mcp.json")) {
        sendJson(res, 200, buildMcpSchema(effectiveBase));
        return;
      }
      if (method === "GET" && pathname === "/.well-known/agent.json") {
        sendJson(res, 200, buildAgentCard(effectiveBase, payTo));
        return;
      }
      if (method === "GET" && pathname === "/.well-known/ai-catalog.json") {
        sendJson(res, 200, buildAiCatalog(effectiveBase, payTo));
        return;
      }
      if (method === "GET" && pathname === "/mcp") {
        sendJson(res, 200, buildMcpSchema(effectiveBase));
        return;
      }
      if (method === "POST" && pathname === "/mcp") {
        const rpcReq = await readJsonBody(req);
        const mcpRes = await handleMcpJsonRpc({
          rpcReq,
          baseUrl: effectiveBase,
          payTo,
          demoHandlers: {
            chainpulse_demo_wallet_intel: async () => {
              await store.recordMetric("demoCalls", 1);
              return inspectEvmWallet(payTo, { rpcFn });
            },
            chainpulse_demo_contract_scan: async () => {
              await store.recordMetric("demoCalls", 1);
              return scanEvmContract({ chain: "base", address: CHAINS.base.token, rpcFn });
            },
            chainpulse_demo_eip712_audit: async () => {
              await store.recordMetric("demoCalls", 1);
              return auditEip712TypedData(SAMPLE_PHISHING_PERMIT, { skipRpc: false });
            },
            chainpulse_demo_gas_oracle: async () => {
              await store.recordMetric("demoCalls", 1);
              return getEvmGasOracle({ rpcFn, fetchFn });
            },
          },
        });
        if (mcpRes.body === null) {
          res.writeHead(mcpRes.status, { "Access-Control-Allow-Origin": "*" });
          res.end();
          return;
        }
        sendJson(res, mcpRes.status, mcpRes.body);
        return;
      }

      if (method === "GET" && pathname === "/v1/demo/wallet-intel") {
        await store.recordMetric("demoCalls", 1);
        const data = await inspectEvmWallet(payTo, { rpcFn });
        sendJson(res, 200, { demo: true, note: "Bounded preview for payTo wallet only. Use paid /v1/evm/wallet-intel?address=0x... for arbitrary targets.", data });
        return;
      }
      if (method === "GET" && pathname === "/v1/demo/contract-scan") {
        await store.recordMetric("demoCalls", 1);
        const data = await scanEvmContract({
          chain: "base",
          address: CHAINS.base.token,
          rpcFn,
        });
        sendJson(res, 200, { demo: true, note: "Bounded preview of official Base USDC contract. Use paid /v1/evm/contract-scan for arbitrary contracts.", data });
        return;
      }
      if (method === "GET" && pathname === "/v1/demo/eip712-audit") {
        await store.recordMetric("demoCalls", 1);
        const data = await auditEip712TypedData(SAMPLE_PHISHING_PERMIT, { skipRpc: false });
        sendJson(res, 200, { demo: true, note: "Synthetic Base USDC unlimited Permit phishing sample. POST your own EIP-712 JSON to /v1/evm/eip712-audit ($0.005 via x402).", data });
        return;
      }
      if (method === "GET" && pathname === "/v1/demo/gas-oracle") {
        await store.recordMetric("demoCalls", 1);
        const data = await getEvmGasOracle({ rpcFn, fetchFn });
        sendJson(res, 200, { demo: true, note: "Free live gas oracle preview across BSC, Base, Polygon, and Arbitrum. Paid route /v1/evm/gas-oracle supports custom chain filters.", data });
        return;
      }
      if (method === "GET" && pathname === "/v1/demo/domain-audit") {
        await store.recordMetric("demoCalls", 1);
        sendJson(res, 200, {
          demo: true,
          note: "Sample schema output. Use paid /v1/security/domain-audit?domain=... for live DNS/TLS/HTTPS audits.",
          sample: {
            domain: "example.com",
            score: 76,
            grade: "C",
            dns: { spf: "v=spf1 -all", dmarc: "v=DMARC1; p=reject;" },
            tls: { ok: true, authorized: true, daysRemaining: 120 },
          },
        });
        return;
      }

      if (method === "GET" && pathname === "/store/products") {
        const products = STORE_PRODUCTS.map((p) => {
          const fullZip = path.join(distDir, p.zipFile);
          const available = fs.existsSync(fullZip);
          const sizeBytes = available ? fs.statSync(fullZip).size : 0;
          return { ...p, available, sizeBytes };
        });
        sendJson(res, 200, {
          payTo,
          chains: Object.values(CHAINS).map((c) => ({
            key: c.key,
            name: c.name,
            caip2: c.caip2,
            symbol: c.symbol,
            token: c.token,
            decimals: c.decimals,
            minConfirmations: c.minConfirmations,
          })),
          products,
        });
        return;
      }

      if (method === "POST" && pathname === "/store/orders") {
        const body = await readJsonBody(req);
        const product = STORE_PRODUCTS.find((p) => p.id === body.productId);
        if (!product) {
          sendJson(res, 400, { error: "Unknown productId" });
          return;
        }
        const chainKey = String(body.chain || "bsc").toLowerCase().trim();
        const chain = CHAINS[chainKey];
        if (!chain) {
          sendJson(res, 400, { error: `Unsupported chain: ${chainKey}` });
          return;
        }
        const zipPath = path.join(distDir, product.zipFile);
        if (!fs.existsSync(zipPath)) {
          sendJson(res, 503, { error: "Product archive not packaged yet." });
          return;
        }
        const amt = computeOrderAmount(product.priceUsd, chain.decimals);
        const order = await store.createOrder({
          productId: product.id,
          chain: chain.key,
          tokenSymbol: chain.symbol,
          tokenAddress: chain.token,
          decimals: chain.decimals,
          baseAmountUsd: product.priceUsd,
          expectedAmountRaw: amt.raw,
          expectedAmountDisplay: amt.display,
          payTo,
        });
        sendJson(res, 201, { order });
        return;
      }

      const orderMatch = pathname.match(/^\/store\/orders\/(ord_[0-9a-f]+)$/);
      if (method === "GET" && orderMatch) {
        const order = await store.getOrder(orderMatch[1]);
        if (!order) {
          sendJson(res, 404, { error: "Order not found" });
          return;
        }
        sendJson(res, 200, { order });
        return;
      }

      const verifyMatch = pathname.match(/^\/store\/orders\/(ord_[0-9a-f]+)\/verify$/);
      if (method === "POST" && verifyMatch) {
        const order = await store.getOrder(verifyMatch[1]);
        if (!order) {
          sendJson(res, 404, { error: "Order not found" });
          return;
        }
        if (order.status === "paid") {
          sendJson(res, 200, {
            paid: true,
            order,
            downloadUrl: `${effectiveBase}/store/download/${order.downloadToken}`,
          });
          return;
        }
        const now = nowSec ? nowSec() : Math.floor(Date.now() / 1000);
        if (now > order.expiresAt) {
          sendJson(res, 410, { error: "Order expired. Create a new order." });
          return;
        }
        const body = await readJsonBody(req);
        const verification = await verifyOnchainErc20Transfer({
          chainKey: order.chain,
          txHash: String(body.txHash || "").trim(),
          expectedAmountRaw: order.expectedAmountRaw,
          minTimestamp: order.createdAt - 60,
          payTo: order.payTo,
          orderId: order.orderId,
          store,
          rpcFn,
          minConfirmations,
        });
        if (!verification.valid) {
          sendJson(res, 402, { paid: false, error: verification.reason, details: verification });
          return;
        }
        const updated = await store.markOrderPaid(order.orderId, verification);
        if (!updated) {
          const latest = await store.getOrder(order.orderId);
          sendJson(res, 200, {
            paid: true,
            order: latest,
            downloadUrl: `${effectiveBase}/store/download/${latest.downloadToken}`,
          });
          return;
        }
        sendJson(res, 200, {
          paid: true,
          order: updated,
          downloadUrl: `${effectiveBase}/store/download/${updated.downloadToken}`,
        });
        return;
      }

      const dlMatch = pathname.match(/^\/store\/download\/(dl_[0-9a-f]+)$/);
      if (method === "GET" && dlMatch) {
        const access = await store.consumeDownloadToken(dlMatch[1]);
        if (!access.ok) {
          sendJson(res, 403, { error: access.reason });
          return;
        }
        const product = STORE_PRODUCTS.find((p) => p.id === access.entry.productId);
        const zipPath = product ? path.join(distDir, product.zipFile) : "";
        if (!product || !fs.existsSync(zipPath)) {
          sendJson(res, 404, { error: "Product archive unavailable" });
          return;
        }
        const stat = fs.statSync(zipPath);
        res.writeHead(200, {
          "Content-Type": "application/zip",
          "Content-Length": stat.size,
          "Content-Disposition": `attachment; filename="${product.zipFile}"`,
          "Cache-Control": "no-store",
        });
        fs.createReadStream(zipPath).pipe(res);
        return;
      }

      const routeKey = `${method} ${pathname}`;
      if (PAID_ROUTES[routeKey]) {
        const routeConfig = PAID_ROUTES[routeKey];
        const executeFn = async () => {
          if (routeKey === "GET /v1/evm/wallet-intel") {
            const address = reqUrl.searchParams.get("address") || "";
            return inspectEvmWallet(address, { rpcFn });
          }
          if (routeKey === "GET /v1/evm/contract-scan") {
            const chain = reqUrl.searchParams.get("chain") || "base";
            const address = reqUrl.searchParams.get("address") || "";
            return scanEvmContract({ chain, address, rpcFn });
          }
          if (routeKey === "POST /v1/evm/eip712-audit") {
            const body = await readJsonBody(req);
            return auditEip712TypedData(body, { rpcFn });
          }
          if (routeKey === "GET /v1/evm/eip712-audit") {
            const payloadParam = reqUrl.searchParams.get("payload") || "";
            if (payloadParam) {
              let parsed;
              try {
                const decoded = Buffer.from(payloadParam, "base64url").toString("utf8");
                parsed = JSON.parse(decoded);
              } catch {
                throw new Error("Invalid base64url JSON in ?payload=");
              }
              return auditEip712TypedData(parsed, { rpcFn });
            }
            const sample = reqUrl.searchParams.get("sample") || "permit";
            if (sample !== "permit") {
              throw new Error("Invalid sample; use ?sample=permit or pass base64url JSON via ?payload=");
            }
            return auditEip712TypedData(SAMPLE_PHISHING_PERMIT, { rpcFn });
          }
          if (routeKey === "GET /v1/evm/gas-oracle") {
            const chainsParam = reqUrl.searchParams.get("chains") || "";
            const chains = chainsParam ? chainsParam.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
            return getEvmGasOracle({ chains, rpcFn, fetchFn });
          }
          if (routeKey === "GET /v1/evm/tx-intel") {
            const chain = reqUrl.searchParams.get("chain") || "base";
            const tx = reqUrl.searchParams.get("tx") || "";
            return inspectEvmTx({ chain, tx, rpcFn });
          }
          if (routeKey === "GET /v1/security/domain-audit") {
            const domain = reqUrl.searchParams.get("domain") || "";
            return domainAuditFn(domain);
          }
          if (routeKey === "GET /v1/web/seo-audit") {
            const url = reqUrl.searchParams.get("url") || "";
            return auditSeoAndAiReadiness(url, { fetchFn });
          }
          if (routeKey === "GET /v1/web/extract") {
            const url = reqUrl.searchParams.get("url") || "";
            return webExtractFn(url, { fetchFn });
          }
          const body = await readJsonBody(req);
          return webExtractFn(body.url || "", { fetchFn });
        };

        const payment = await handleX402Payment({
          req,
          routeKey,
          routeConfig,
          resourceUrl: `${effectiveBase}${req.url || routeConfig.path}`,
          payTo,
          store,
          executeFn,
          fetchFn,
          rpcFn,
          facilitatorsByChain,
          nowSec,
        });
        if (!payment.paid) {
          sendJson(res, payment.status, payment.body, payment.headers);
          return;
        }
        sendJson(res, 200, { payment: payment.receipt, result: payment.data }, payment.headers);
        return;
      }

      sendJson(res, 404, { error: "Not found", docs: `${effectiveBase}/llms.txt` });
    } catch (err) {
      const status = /Invalid|Unknown|Unsupported|Blocked|too large|Only http/i.test(err.message) ? 400 : 500;
      sendJson(res, status, { error: err.message || "Internal server error" });
    }
  });

  return { server, store };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const { server, store } = createAppServer();
  const host = process.env.K_SERVICE ? "0.0.0.0" : "127.0.0.1";
  server.listen(PORT, host, () => {
    console.log(`ChainPulse x402 API listening on http://localhost:${PORT} (store=${store.mode}, payTo=${PAY_TO})`);
  });
}
