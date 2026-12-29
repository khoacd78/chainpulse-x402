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
import { inspectEvmWallet } from "./services/evmIntel.mjs";
import { extractWebContent } from "./services/webExtract.mjs";
import { createStore } from "./store.mjs";
import { buildPaymentRequirements, handleX402Payment } from "./x402.mjs";

const MAX_JSON_BODY = 64 * 1024;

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
  return `# ChainPulse x402 API & Crypto Digital Storefront

> Pay-per-call EVM intelligence, smart contract static security scanning, domain/TLS auditing, and SSRF-hardened web extraction for AI agents. Settled in USDC (Base, Polygon, Arbitrum via x402 v2/v1) or direct BEP20 USDT (BNB Smart Chain).

- Base URL: ${baseUrl}
- Pay-To Wallet (receive-only): ${payTo}
- Protocol: x402 v2 (\`PAYMENT-REQUIRED\`, \`PAYMENT-SIGNATURE\`, \`PAYMENT-RESPONSE\`) + v1 compat + \`X-ONCHAIN-TX\` direct proof
- Machine Discovery:
  - ${baseUrl}/.well-known/x402
  - ${baseUrl}/.well-known/x402.json
  - ${baseUrl}/.well-known/mcp.json
  - ${baseUrl}/.well-known/agent.json
  - ${baseUrl}/openapi.json
  - ${baseUrl}/mcp.json

## Paid Endpoints (Verify -> Execute -> Settle: errors are never charged)
- \`GET ${baseUrl}/v1/evm/wallet-intel?address=0x...\` — $0.01 USDC/USDT per call
- \`GET ${baseUrl}/v1/evm/contract-scan?chain=base&address=0x...\` — $0.02 USDC/USDT per call
- \`GET ${baseUrl}/v1/security/domain-audit?domain=example.com\` — $0.01 USDC/USDT per call
- \`POST ${baseUrl}/v1/web/extract\` (\`{"url":"https://example.com"}\`) — $0.005 USDC/USDT per call

## Free Preview Endpoints (Bounded Demos)
- \`GET ${baseUrl}/v1/demo/wallet-intel\`
- \`GET ${baseUrl}/v1/demo/contract-scan\`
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
      description: "Pay-per-call EVM, smart contract security, domain audit, and web extraction APIs for AI agents.",
      payTo,
      website: baseUrl,
      docs: `${baseUrl}/llms.txt`,
      openapi: `${baseUrl}/openapi.json`,
      mcp: `${baseUrl}/.well-known/mcp.json`,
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
      version: "1.0.0",
      description: "Dual-rail x402 v2/v1 USDC (Base/Polygon/Arbitrum) and direct BEP20 USDT (BSC) micro-APIs. Verify -> Execute -> Settle: callers are never charged on errors.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/health": { get: { summary: "Service health check", responses: { 200: { description: "OK" } } } },
      "/v1/evm/wallet-intel": {
        get: {
          summary: "Multi-chain EVM wallet inspector ($0.01)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/evm/wallet-intel"].priceUsd),
          parameters: [{ name: "address", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Wallet report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/evm/contract-scan": {
        get: {
          summary: "EVM smart contract static security scanner ($0.02)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/evm/contract-scan"].priceUsd),
          parameters: [
            { name: "chain", in: "query", required: false, schema: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] } },
            { name: "address", in: "query", required: true, schema: { type: "string" } },
          ],
          responses: { 200: { description: "Contract scan report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/security/domain-audit": {
        get: {
          summary: "Domain DNS/SPF/DMARC/TLS/HTTPS header audit ($0.01)",
          "x-payment-info": xPay(PAID_ROUTES["GET /v1/security/domain-audit"].priceUsd),
          parameters: [{ name: "domain", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Domain audit report" }, 402: { description: "x402 Payment Required" } },
        },
      },
      "/v1/web/extract": {
        post: {
          summary: "SSRF-hardened webpage to Markdown extractor ($0.005)",
          "x-payment-info": xPay(PAID_ROUTES["POST /v1/web/extract"].priceUsd),
          requestBody: {
            required: true,
            content: { "application/json": { schema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] } } },
          },
          responses: { 200: { description: "Extracted Markdown and metadata" }, 402: { description: "x402 Payment Required" } },
        },
      },
    },
  };
}

function buildMcpSchema(baseUrl) {
  return {
    name: "chainpulse-x402",
    version: "1.0.0",
    transport: "http-x402",
    discovery: `${baseUrl}/.well-known/x402.json`,
    tools: [
      {
        name: "evm_wallet_intel",
        description: "Inspect an EVM address across BSC, Base, Polygon, and Arbitrum ($0.01 via x402).",
        endpoint: `GET ${baseUrl}/v1/evm/wallet-intel`,
        inputSchema: { type: "object", properties: { address: { type: "string" } }, required: ["address"] },
      },
      {
        name: "evm_contract_scan",
        description: "Scan an EVM smart contract for proxy slots, opcodes, and token control selectors ($0.02 via x402).",
        endpoint: `GET ${baseUrl}/v1/evm/contract-scan`,
        inputSchema: {
          type: "object",
          properties: { chain: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] }, address: { type: "string" } },
          required: ["address"],
        },
      },
      {
        name: "domain_security_audit",
        description: "Audit a public domain for DNS, SPF, DMARC, TLS expiry, and security headers ($0.01 via x402).",
        endpoint: `GET ${baseUrl}/v1/security/domain-audit`,
        inputSchema: { type: "object", properties: { domain: { type: "string" } }, required: ["domain"] },
      },
      {
        name: "web_extract_markdown",
        description: "Extract clean Markdown and metadata from a public URL with SSRF protection ($0.005 via x402).",
        endpoint: `POST ${baseUrl}/v1/web/extract`,
        inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] },
      },
    ],
  };
}

function buildAgentCard(baseUrl, payTo) {
  return {
    protocolVersion: "1.0",
    name: "ChainPulse x402",
    description: "Pay-per-call EVM wallet intelligence, smart contract static security scanning, domain/TLS auditing, and SSRF-hardened web extraction settled in USDC (Base/Polygon/Arbitrum) or BEP20 USDT (BSC).",
    url: baseUrl,
    version: "1.0.0",
    provider: { organization: "ChainPulse", url: baseUrl },
    documentationUrl: `${baseUrl}/llms.txt`,
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
    payments: {
      protocol: "x402",
      version: 2,
      payTo,
      networks: [CHAINS.base.caip2, CHAINS.polygon.caip2, CHAINS.arbitrum.caip2, CHAINS.bsc.caip2],
      priceRangeUsd: "$0.005-$0.02",
    },
    skills: [
      { id: "evm-wallet-intel", name: "Multi-Chain EVM Wallet Intel", description: "Native + USDT/USDC balances, tx counts, and EOA/contract checks across BSC, Base, Polygon, Arbitrum ($0.01).", tags: ["evm", "crypto", "wallet", "x402"] },
      { id: "evm-contract-scan", name: "EVM Contract Security Scan", description: "PUSH-aware bytecode opcode scan, proxy detection (EIP-1967, ZeppelinOS, EIP-1167), and ERC-20 selector risk score ($0.02).", tags: ["security", "smart-contract", "evm", "x402"] },
      { id: "domain-security-audit", name: "Domain DNS/TLS/Header Audit", description: "DNS, SPF, DMARC, TLS cert expiry, and HTTPS security header audit with A-F grade ($0.01).", tags: ["security", "dns", "tls", "x402"] },
      { id: "web-extract-markdown", name: "SSRF-Hardened Web Extractor", description: "Clean HTML-to-Markdown, OpenGraph, JSON-LD, headings, and links extraction ($0.005).", tags: ["scraping", "markdown", "web", "x402"] },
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

      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, {
          ok: true,
          service: "chainpulse-x402-api",
          version: "1.0.0",
          payTo,
          chains: Object.keys(CHAINS),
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
          if (routeKey === "GET /v1/security/domain-audit") {
            const domain = reqUrl.searchParams.get("domain") || "";
            return domainAuditFn(domain);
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
