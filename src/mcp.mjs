import { PAID_ROUTES } from "./config.mjs";
import { buildPaymentRequirements } from "./x402.mjs";

const MCP_PROTOCOL_VERSION = "2025-11-25";

export function buildMcpTools(baseUrl) {
  return [
    {
      name: "chainpulse_demo_wallet_intel",
      title: "Demo: EVM Wallet Intel (Free)",
      description: "Free live preview inspecting the ChainPulse receive wallet across BSC, Base, Polygon, and Arbitrum.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
    {
      name: "chainpulse_demo_contract_scan",
      title: "Demo: EVM Contract Scan (Free)",
      description: "Free live preview scanning the official Base USDC FiatTokenProxy smart contract.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
    {
      name: "chainpulse_demo_gas_oracle",
      title: "Demo: Multi-Chain EVM Gas Oracle (Free)",
      description: "Free live gas price snapshot across BSC, Base, Polygon, and Arbitrum.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
    {
      name: "chainpulse_demo_eip712_audit",
      title: "Demo: EIP-712 Phishing Signature Audit (Free)",
      description: "Free preview auditing a synthetic unlimited Base USDC Permit phishing signature.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
    {
      name: "evm_wallet_intel",
      title: "EVM Wallet Intel ($0.005 x402)",
      description: "Inspect any EVM address across BSC, Base, Polygon, and Arbitrum (native, USDT/USDC balances, tx counts, contract check). Paid via x402 ($0.005 USDC on Base/Polygon/Arbitrum or BEP20 USDT on BSC).",
      inputSchema: {
        type: "object",
        properties: { address: { type: "string", description: "0x-prefixed EVM address" } },
        required: ["address"],
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/evm/wallet-intel"].priceUsd, protocol: "x402", endpoint: `GET ${baseUrl}/v1/evm/wallet-intel` } },
    },
    {
      name: "evm_contract_scan",
      title: "EVM Contract Security Scan ($0.01 x402)",
      description: "PUSH-aware EVM bytecode scanner, proxy detector (EIP-1967, ZeppelinOS, EIP-1167), ERC-20 control selector flags, and 0-100 risk score. Paid via x402 ($0.01).",
      inputSchema: {
        type: "object",
        properties: {
          chain: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"], default: "base" },
          address: { type: "string", description: "0x-prefixed contract address" },
        },
        required: ["address"],
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/evm/contract-scan"].priceUsd, protocol: "x402", endpoint: `GET ${baseUrl}/v1/evm/contract-scan` } },
    },
    {
      name: "evm_eip712_audit",
      title: "EIP-712 Signature Phishing Audit ($0.005 x402)",
      description: "Audit EIP-712 typed-data signatures (Permit, Permit2, Seaport, EIP-3009) for unlimited allowances, replay bugs, long deadlines, and live on-chain EOA spender checks. Paid via x402 ($0.005).",
      inputSchema: {
        type: "object",
        properties: {
          payload: { type: "string", description: "Base64url-encoded EIP-712 typed-data JSON (or omit to inspect sample)" },
          sample: { type: "string", enum: ["permit"], description: "Optional synthetic sample" },
        },
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/evm/eip712-audit"].priceUsd, protocol: "x402", endpoint: `POST ${baseUrl}/v1/evm/eip712-audit` } },
    },
    {
      name: "evm_gas_oracle",
      title: "Multi-Chain EVM Gas Oracle ($0.002 x402)",
      description: "Live EIP-1559/legacy gas prices and USD fee estimates across BSC, Base, Polygon, and Arbitrum with cheapest-chain recommendation. Paid via x402 ($0.002).",
      inputSchema: {
        type: "object",
        properties: { chains: { type: "string", description: "Comma-separated chain keys: bsc,base,polygon,arbitrum" } },
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/evm/gas-oracle"].priceUsd, protocol: "x402", endpoint: `GET ${baseUrl}/v1/evm/gas-oracle` } },
    },
    {
      name: "evm_tx_intel",
      title: "EVM Transaction & ERC-20 Event Decoder ($0.005 x402)",
      description: "Decode any EVM tx receipt with confirmations, gas fee paid, and ERC-20 Transfer/Approval events. Paid via x402 ($0.005).",
      inputSchema: {
        type: "object",
        properties: {
          chain: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"], default: "base" },
          tx: { type: "string", description: "0x-prefixed 64-hex transaction hash" },
        },
        required: ["tx"],
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/evm/tx-intel"].priceUsd, protocol: "x402", endpoint: `GET ${baseUrl}/v1/evm/tx-intel` } },
    },
    {
      name: "domain_security_audit",
      title: "Domain DNS/TLS/Header Audit ($0.005 x402)",
      description: "Audit a public domain for DNS, SPF, DMARC, TLS cert expiry, and HTTPS security headers (0-100 score & A-F grade). Paid via x402 ($0.005).",
      inputSchema: {
        type: "object",
        properties: { domain: { type: "string", description: "Public domain name, e.g. example.com" } },
        required: ["domain"],
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/security/domain-audit"].priceUsd, protocol: "x402", endpoint: `GET ${baseUrl}/v1/security/domain-audit` } },
    },
    {
      name: "web_extract_markdown",
      title: "Webpage to Markdown Extractor ($0.002 x402)",
      description: "SSRF-hardened webpage to clean Markdown, OpenGraph, JSON-LD, headings, and links extractor. Paid via x402 ($0.002).",
      inputSchema: {
        type: "object",
        properties: { url: { type: "string", description: "Public http/https URL" } },
        required: ["url"],
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/web/extract"].priceUsd, protocol: "x402", endpoint: `GET ${baseUrl}/v1/web/extract` } },
    },
    {
      name: "web_seo_audit",
      title: "SEO & AI-Readiness (llms.txt) Audit ($0.002 x402)",
      description: "Audit a public URL for HTTPS, title, meta description, canonical, H1, OpenGraph, JSON-LD, robots.txt, sitemap.xml, and llms.txt. Paid via x402 ($0.002).",
      inputSchema: {
        type: "object",
        properties: { url: { type: "string", description: "Public http/https URL" } },
        required: ["url"],
        additionalProperties: false,
      },
      _meta: { pricing: { usd: PAID_ROUTES["GET /v1/web/seo-audit"].priceUsd, protocol: "x402", endpoint: `GET ${baseUrl}/v1/web/seo-audit` } },
    },
  ];
}

const PAID_TOOL_MAP = {
  evm_wallet_intel: {
    routeKey: "GET /v1/evm/wallet-intel",
    buildUrl: (base, args) => `${base}/v1/evm/wallet-intel?address=${encodeURIComponent(args.address || "0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4")}`,
  },
  evm_contract_scan: {
    routeKey: "GET /v1/evm/contract-scan",
    buildUrl: (base, args) => `${base}/v1/evm/contract-scan?chain=${encodeURIComponent(args.chain || "base")}&address=${encodeURIComponent(args.address || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")}`,
  },
  evm_eip712_audit: {
    routeKey: "GET /v1/evm/eip712-audit",
    buildUrl: (base, args) => `${base}/v1/evm/eip712-audit?${args.payload ? `payload=${encodeURIComponent(args.payload)}` : `sample=${encodeURIComponent(args.sample || "permit")}`}`,
  },
  evm_gas_oracle: {
    routeKey: "GET /v1/evm/gas-oracle",
    buildUrl: (base, args) => `${base}/v1/evm/gas-oracle${args.chains ? `?chains=${encodeURIComponent(args.chains)}` : ""}`,
  },
  evm_tx_intel: {
    routeKey: "GET /v1/evm/tx-intel",
    buildUrl: (base, args) => `${base}/v1/evm/tx-intel?chain=${encodeURIComponent(args.chain || "base")}&tx=${encodeURIComponent(args.tx || "")}`,
  },
  domain_security_audit: {
    routeKey: "GET /v1/security/domain-audit",
    buildUrl: (base, args) => `${base}/v1/security/domain-audit?domain=${encodeURIComponent(args.domain || "example.com")}`,
  },
  web_extract_markdown: {
    routeKey: "GET /v1/web/extract",
    buildUrl: (base, args) => `${base}/v1/web/extract?url=${encodeURIComponent(args.url || "https://example.com")}`,
  },
  web_seo_audit: {
    routeKey: "GET /v1/web/seo-audit",
    buildUrl: (base, args) => `${base}/v1/web/seo-audit?url=${encodeURIComponent(args.url || "https://example.com")}`,
  },
};

export async function handleMcpJsonRpc({
  rpcReq,
  baseUrl,
  payTo,
  demoHandlers,
}) {
  if (!rpcReq || typeof rpcReq !== "object" || rpcReq.jsonrpc !== "2.0" || !rpcReq.method) {
    return {
      status: 400,
      body: { jsonrpc: "2.0", id: rpcReq?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." } },
    };
  }

  const { id, method, params = {} } = rpcReq;

  // Notifications have no id and expect 202/no body
  if (method.startsWith("notifications/")) {
    return { status: 202, body: null };
  }

  if (method === "initialize") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: { listChanged: false } },
          serverInfo: {
            name: "chainpulse-x402",
            version: "1.2.0",
            websiteUrl: baseUrl,
          },
          instructions: "ChainPulse provides 4 free live demo tools and 8 x402 pay-per-call EVM/security/web tools ($0.002-$0.01 USDC on Base/Polygon/Arbitrum or BEP20 USDT on BSC). Calling a paid tool returns the exact HTTP x402 payment requirements for settlement by an x402-aware wallet.",
        },
      },
    };
  }

  if (method === "ping") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
  }

  if (method === "tools/list") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: { tools: buildMcpTools(baseUrl) },
      },
    };
  }

  if (method === "tools/call") {
    const name = String(params.name || "");
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};

    if (demoHandlers[name]) {
      const data = await demoHandlers[name]();
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
            structuredContent: data,
            isError: false,
          },
        },
      };
    }

    const paidSpec = PAID_TOOL_MAP[name];
    if (paidSpec) {
      const routeConfig = PAID_ROUTES[paidSpec.routeKey];
      const resourceUrl = paidSpec.buildUrl(baseUrl, args);
      const x402 = buildPaymentRequirements({ routeConfig, resourceUrl, payTo });
      const payload = {
        paymentRequired: true,
        protocol: "x402",
        httpStatus: 402,
        priceUsd: routeConfig.priceUsd,
        method: "GET",
        url: resourceUrl,
        payTo,
        note: "This tool is settled via HTTP x402 (Verify -> Execute -> Settle; errors are never charged). Request the URL above with an x402-aware client (PAYMENT-SIGNATURE header) or direct BEP20 USDT proof (X-ONCHAIN-CHAIN: bsc + X-ONCHAIN-TX).",
        x402,
      };
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
            structuredContent: payload,
            isError: true,
          },
        },
      };
    }

    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: ${name}` },
      },
    };
  }

  return {
    status: 200,
    body: {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    },
  };
}
