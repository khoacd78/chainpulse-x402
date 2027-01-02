import crypto from "node:crypto";
import {
  CHAINS,
  FACILITATORS_BY_CHAIN,
  decimalToRawBigInt,
} from "./config.mjs";
import { rpcCall, verifyOnchainErc20Transfer } from "./evmRpc.mjs";

const ONCHAIN_FRESHNESS_SECONDS = 1800; // 30 min window for direct X-ONCHAIN-TX proof

function buildBazaarEntry(routeConfig) {
  const draft = "https://json-schema.org/draft/2020-12/schema";
  const makeGetSchema = (queryProps, requiredQuery = []) => ({
    $schema: draft,
    type: "object",
    properties: {
      input: {
        type: "object",
        properties: {
          type: { type: "string", const: "http" },
          method: { type: "string", enum: ["GET"] },
          queryParams: {
            type: "object",
            properties: queryProps,
            ...(requiredQuery.length ? { required: requiredQuery } : {}),
          },
        },
        required: ["type", "method"],
      },
      output: { type: "object" },
    },
    required: ["input"],
  });
  const makePostSchema = (bodyProps, requiredBody = []) => ({
    $schema: draft,
    type: "object",
    properties: {
      input: {
        type: "object",
        properties: {
          type: { type: "string", const: "http" },
          method: { type: "string", enum: ["POST"] },
          bodyType: { type: "string", enum: ["json"] },
          body: {
            type: "object",
            properties: bodyProps,
            ...(requiredBody.length ? { required: requiredBody } : {}),
          },
        },
        required: ["type", "method", "bodyType", "body"],
      },
      output: { type: "object" },
    },
    required: ["input"],
  });

  if (routeConfig.path === "/v1/evm/wallet-intel") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { address: "0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4" } },
        output: { type: "object", example: { checkedAt: "2027-01-02T00:00:00.000Z", address: "0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4", summary: { chainsChecked: 4, chainsOk: 4, totalStableUsdApprox: 0 } } },
      },
      schema: makeGetSchema({ address: { type: "string", description: "0x-prefixed EVM wallet address" } }, ["address"]),
    };
  }
  if (routeConfig.path === "/v1/evm/contract-scan") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } },
        output: { type: "object", example: { chain: "base", isContract: true, riskScore: 52, riskLevel: "medium", findings: [] } },
      },
      schema: makeGetSchema({
        chain: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] },
        address: { type: "string", description: "0x-prefixed contract address" },
      }, ["address"]),
    };
  }
  if (routeConfig.method === "GET" && routeConfig.path === "/v1/evm/eip712-audit") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { sample: "permit" } },
        output: { type: "object", example: { category: "erc2612_permit", primaryType: "Permit", riskScore: 81, verdict: "CRITICAL_DRAIN_RISK", findings: [] } },
      },
      schema: makeGetSchema({
        sample: { type: "string", enum: ["permit"], description: "Optional synthetic sample" },
        payload: { type: "string", description: "Base64url-encoded EIP-712 typed-data JSON" },
      }),
    };
  }
  if (routeConfig.method === "POST" && routeConfig.path === "/v1/evm/eip712-audit") {
    return {
      info: {
        input: {
          type: "http",
          method: "POST",
          bodyType: "json",
          body: {
            domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
            primaryType: "Permit",
            message: { spender: "0x0000000000000000000000000000000000000001", value: "1000000", deadline: "1900000000" },
          },
        },
        output: { type: "object", example: { category: "erc2612_permit", primaryType: "Permit", riskScore: 81, verdict: "CRITICAL_DRAIN_RISK", findings: [] } },
      },
      schema: makePostSchema({
        domain: { type: "object" },
        primaryType: { type: "string" },
        types: { type: "object" },
        message: { type: "object" },
      }, ["primaryType", "message"]),
    };
  }
  if (routeConfig.path === "/v1/security/domain-audit") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { domain: "example.com" } },
        output: { type: "object", example: { domain: "example.com", score: 76, grade: "C", dns: {}, tls: {}, http: {} } },
      },
      schema: makeGetSchema({ domain: { type: "string", description: "Public domain name" } }, ["domain"]),
    };
  }
  if (routeConfig.path === "/v1/evm/gas-oracle") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { chains: "bsc,base,polygon,arbitrum" } },
        output: { type: "object", example: { checkedAt: "2027-01-02T00:00:00.000Z", chains: [], cheapestForErc20Transfer: { chain: "base", erc20TransferUsd: 0.0005, gasPriceGwei: 0.01 } } },
      },
      schema: makeGetSchema({ chains: { type: "string", description: "Comma-separated chains" } }),
    };
  }
  if (routeConfig.path === "/v1/evm/tx-intel") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { chain: "base", tx: "0x0000000000000000000000000000000000000000000000000000000000000001" } },
        output: { type: "object", example: { chain: "base", found: true, status: "success", confirmations: 12, erc20Transfers: [], erc20Approvals: [] } },
      },
      schema: makeGetSchema({
        chain: { type: "string", enum: ["bsc", "base", "polygon", "arbitrum"] },
        tx: { type: "string", description: "0x-prefixed 64-hex transaction hash" },
      }, ["tx"]),
    };
  }
  if (routeConfig.path === "/v1/web/seo-audit") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { url: "https://example.com" } },
        output: { type: "object", example: { url: "https://example.com/", score: 65, grade: "D", recommendations: [] } },
      },
      schema: makeGetSchema({ url: { type: "string", description: "Public HTTP/HTTPS URL" } }, ["url"]),
    };
  }
  if (routeConfig.method === "GET" && routeConfig.path === "/v1/web/extract") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: { url: "https://example.com" } },
        output: { type: "object", example: { url: "https://example.com/", httpStatus: 200, metadata: {}, markdown: "# Example" } },
      },
      schema: makeGetSchema({ url: { type: "string", description: "Public HTTP/HTTPS URL" } }, ["url"]),
    };
  }
  return {
    info: {
      input: { type: "http", method: "POST", bodyType: "json", body: { url: "https://example.com" } },
      output: { type: "object", example: { url: "https://example.com/", httpStatus: 200, metadata: {}, markdown: "# Example" } },
    },
    schema: makePostSchema({ url: { type: "string", description: "Public HTTP/HTTPS URL" } }, ["url"]),
  };
}

export function buildPaymentRequirements({ routeConfig, resourceUrl, payTo }) {
  const accepts = [];

  for (const chainKey of ["base", "polygon", "arbitrum"]) {
    const chain = CHAINS[chainKey];
    const amountRaw = decimalToRawBigInt(routeConfig.priceUsd, chain.decimals).toString();
    accepts.push({
      scheme: "exact",
      network: chain.caip2,
      amount: amountRaw,
      asset: chain.token,
      payTo,
      maxTimeoutSeconds: 60,
      extra: {
        name: chain.assetName,
        version: chain.assetVersion,
      },
    });
  }

  const bsc = CHAINS.bsc;
  const bscAmountRaw = decimalToRawBigInt(routeConfig.priceUsd, bsc.decimals).toString();
  const bazaarEntry = buildBazaarEntry(routeConfig);

  return {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url: resourceUrl,
      description: routeConfig.description,
      mimeType: "application/json",
    },
    accepts,
    extensions: {
      onchainProof: {
        scheme: "onchain-proof",
        network: bsc.caip2,
        amount: bscAmountRaw,
        asset: bsc.token,
        payTo,
        maxTimeoutSeconds: ONCHAIN_FRESHNESS_SECONDS,
        name: bsc.assetName,
        symbol: bsc.symbol,
        chainName: bsc.name,
        headers: ["X-ONCHAIN-CHAIN: bsc", "X-ONCHAIN-TX: 0x..."],
        note: "Binance-Peg USDT lacks EIP-3009; send BEP20 USDT to payTo and retry with X-ONCHAIN-CHAIN & X-ONCHAIN-TX headers.",
      },
      bazaar: {
        info: bazaarEntry.info,
        schema: bazaarEntry.schema,
      },
    },
  };
}

function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

function decodeBase64Json(str) {
  const raw = Buffer.from(String(str), "base64").toString("utf8");
  return JSON.parse(raw);
}

function findChainByNetwork(network) {
  const norm = String(network || "").toLowerCase().trim();
  for (const chain of Object.values(CHAINS)) {
    if (chain.caip2.toLowerCase() === norm || chain.key === norm) {
      return chain;
    }
  }
  return null;
}

async function postJson(url, body, fetchFn, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "ChainPulseX402/1.0" },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    const text = await res.text();
    let json = {};
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      json = { raw: text };
    }
    return { ok: res.ok, status: res.status, data: json };
  } finally {
    clearTimeout(timer);
  }
}

export async function handleX402Payment({
  req,
  routeKey,
  routeConfig,
  resourceUrl,
  payTo,
  store,
  executeFn = null,
  fetchFn = globalThis.fetch,
  rpcFn = rpcCall,
  facilitatorsByChain = FACILITATORS_BY_CHAIN,
  nowSec = () => Math.floor(Date.now() / 1000),
}) {
  const requirementsPayload = buildPaymentRequirements({ routeConfig, resourceUrl, payTo });
  const encodedChallenge = encodeBase64Json(requirementsPayload);

  // Rail 2: Direct on-chain proof (supports BSC BEP20 USDT as well as Base/Polygon/Arbitrum USDC)
  const onchainTx = req.headers["x-onchain-tx"];
  const onchainChain = req.headers["x-onchain-chain"];
  if (onchainTx) {
    const ck = String(onchainChain || "bsc").toLowerCase().trim();
    const chain = CHAINS[ck];
    if (!chain) {
      return {
        paid: false,
        status: 402,
        headers: { "PAYMENT-REQUIRED": encodedChallenge },
        body: { ...requirementsPayload, error: `Unsupported X-ONCHAIN-CHAIN: ${ck}` },
      };
    }
    const expectedRaw = decimalToRawBigInt(routeConfig.priceUsd, chain.decimals);
    const verification = await verifyOnchainErc20Transfer({
      chainKey: ck,
      txHash: String(onchainTx).trim(),
      expectedAmountRaw: expectedRaw,
      minTimestamp: nowSec() - ONCHAIN_FRESHNESS_SECONDS,
      payTo,
      orderId: `api:${routeKey}`,
      store,
      rpcFn,
    });

    if (!verification.valid) {
      if (store) await store.recordMetric("paidApiFailedSettlements", 1);
      return {
        paid: false,
        status: 402,
        headers: { "PAYMENT-REQUIRED": encodedChallenge },
        body: { ...requirementsPayload, error: `On-chain payment rejected: ${verification.reason}` },
      };
    }

    let data = undefined;
    if (executeFn) {
      data = await executeFn();
    }

    const receipt = {
      success: true,
      rail: "onchain-proof",
      network: chain.caip2,
      transaction: verification.txHash,
      payer: verification.payer,
      amount: verification.amountRaw.toString(),
      asset: chain.token,
    };
    const encodedResp = encodeBase64Json(receipt);
    if (store) {
      await store.recordMetric("paidApiCalls", 1);
      await store.recordReceipt({
        kind: "x402_onchain",
        route: routeKey,
        chain: ck,
        tokenSymbol: chain.symbol,
        amountRaw: verification.amountRaw.toString(),
        txHash: verification.txHash,
        payer: verification.payer,
      });
    }

    return {
      paid: true,
      data,
      receipt,
      headers: {
        "PAYMENT-RESPONSE": encodedResp,
        "X-PAYMENT-RESPONSE": encodedResp,
      },
    };
  }

  // Rail 1: x402 v2 (PAYMENT-SIGNATURE) or v1 (X-PAYMENT) facilitator settlement
  const sigHeader = req.headers["payment-signature"] || req.headers["x-payment"];
  if (!sigHeader) {
    if (store) await store.recordMetric("challengesIssued", 1);
    return {
      paid: false,
      status: 402,
      headers: { "PAYMENT-REQUIRED": encodedChallenge },
      body: requirementsPayload,
    };
  }

  const isV1 = !req.headers["payment-signature"] && Boolean(req.headers["x-payment"]);
  let paymentPayload;
  try {
    paymentPayload = decodeBase64Json(sigHeader);
  } catch {
    return {
      paid: false,
      status: 402,
      headers: { "PAYMENT-REQUIRED": encodedChallenge },
      body: { ...requirementsPayload, error: "Invalid base64 JSON in payment signature header" },
    };
  }

  const authHash = crypto.createHash("sha256").update(JSON.stringify(paymentPayload)).digest("hex");
  if (store && await store.isAuthUsed(authHash)) {
    return {
      paid: false,
      status: 402,
      headers: { "PAYMENT-REQUIRED": encodedChallenge },
      body: { ...requirementsPayload, error: "authorization_already_settled" },
    };
  }

  const claimedNet = paymentPayload?.accepted?.network || paymentPayload?.network || "eip155:8453";
  const chain = findChainByNetwork(claimedNet);
  if (!chain || !chain.supportsX402Exact) {
    return {
      paid: false,
      status: 402,
      headers: { "PAYMENT-REQUIRED": encodedChallenge },
      body: { ...requirementsPayload, error: `Unsupported x402 exact network: ${claimedNet}` },
    };
  }

  const matchedReq = requirementsPayload.accepts.find(
    (a) => a.scheme === "exact" && a.network === chain.caip2
  );
  if (!matchedReq) {
    return {
      paid: false,
      status: 402,
      headers: { "PAYMENT-REQUIRED": encodedChallenge },
      body: { ...requirementsPayload, error: `No matching payment offer for ${chain.caip2}` },
    };
  }

  const accepted = paymentPayload?.accepted;
  if (accepted) {
    if (accepted.payTo && accepted.payTo.toLowerCase() !== payTo.toLowerCase()) {
      return {
        paid: false,
        status: 402,
        headers: { "PAYMENT-REQUIRED": encodedChallenge },
        body: { ...requirementsPayload, error: "payTo_mismatch" },
      };
    }
    if (accepted.asset && accepted.asset.toLowerCase() !== chain.token.toLowerCase()) {
      return {
        paid: false,
        status: 402,
        headers: { "PAYMENT-REQUIRED": encodedChallenge },
        body: { ...requirementsPayload, error: "asset_mismatch" },
      };
    }
    if (accepted.amount && BigInt(accepted.amount) < BigInt(matchedReq.amount)) {
      return {
        paid: false,
        status: 402,
        headers: { "PAYMENT-REQUIRED": encodedChallenge },
        body: { ...requirementsPayload, error: "amount_too_low" },
      };
    }
  }

  const facilitators = facilitatorsByChain[chain.key] || [];
  const x402Version = isV1 ? 1 : Number(paymentPayload.x402Version || 2);
  const v1Requirements = {
    scheme: "exact",
    network: chain.key,
    maxAmountRequired: matchedReq.amount,
    resource: resourceUrl,
    description: routeConfig.description,
    mimeType: "application/json",
    payTo,
    maxTimeoutSeconds: 60,
    asset: chain.token,
    extra: {
      name: chain.assetName,
      version: chain.assetVersion,
    },
  };
  const facReqBody = {
    x402Version,
    paymentPayload,
    paymentRequirements: x402Version === 1 ? v1Requirements : matchedReq,
  };

  let lastReason = "no_facilitator_available";
  let cachedData = undefined;
  let executed = false;

  for (const facUrl of facilitators) {
    const base = facUrl.replace(/\/+$/, "");
    let verifyRes;
    try {
      verifyRes = await postJson(`${base}/verify`, facReqBody, fetchFn);
    } catch (err) {
      lastReason = `verify_network_error:${err.message}`;
      continue;
    }

    if (!verifyRes.ok) {
      lastReason = `verify_http_${verifyRes.status}`;
      continue;
    }
    if (!verifyRes.data?.isValid) {
      if (store) await store.recordMetric("paidApiFailedSettlements", 1);
      return {
        paid: false,
        status: 402,
        headers: { "PAYMENT-REQUIRED": encodedChallenge },
        body: {
          ...requirementsPayload,
          error: verifyRes.data?.invalidReason || "payment_verification_failed",
        },
      };
    }

    // Verify -> Execute -> Settle: never charge the caller if validation/upstream work fails
    if (executeFn && !executed) {
      try {
        cachedData = await executeFn();
        executed = true;
      } catch (execErr) {
        const errMsg = execErr?.message || "Execution failed";
        const isClientErr = /Invalid|Unknown|Unsupported|Blocked|too large|Only http|required/i.test(errMsg);
        return {
          paid: false,
          status: isClientErr ? 400 : 502,
          headers: {},
          body: { error: errMsg, charged: false },
        };
      }
    }

    // NEVER serve paid response on /verify alone — MUST settle on-chain first
    let settleRes;
    try {
      settleRes = await postJson(`${base}/settle`, facReqBody, fetchFn);
    } catch (err) {
      lastReason = `settle_network_error:${err.message}`;
      continue;
    }

    if (!settleRes.ok || !settleRes.data?.success || !settleRes.data?.transaction) {
      if (store) await store.recordMetric("paidApiFailedSettlements", 1);
      return {
        paid: false,
        status: 402,
        headers: { "PAYMENT-REQUIRED": encodedChallenge },
        body: {
          ...requirementsPayload,
          error: settleRes.data?.errorReason || `settlement_failed_http_${settleRes.status}`,
        },
      };
    }

    const receipt = {
      success: true,
      rail: "x402-exact",
      facilitator: base,
      network: settleRes.data.network || chain.caip2,
      transaction: settleRes.data.transaction,
      payer: settleRes.data.payer || "",
      amount: matchedReq.amount,
      asset: chain.token,
    };

    if (store) {
      const ok = await store.consumeAuth(authHash, {
        route: routeKey,
        chain: chain.key,
        transaction: receipt.transaction,
      });
      if (!ok) {
        return {
          paid: false,
          status: 402,
          headers: { "PAYMENT-REQUIRED": encodedChallenge },
          body: { ...requirementsPayload, error: "authorization_already_settled" },
        };
      }
      await store.recordMetric("paidApiCalls", 1);
      await store.recordReceipt({
        kind: "x402_facilitator",
        route: routeKey,
        chain: chain.key,
        tokenSymbol: chain.symbol,
        amountRaw: matchedReq.amount,
        txHash: receipt.transaction,
        payer: receipt.payer,
      });
    }

    const encodedResp = encodeBase64Json(receipt);
    return {
      paid: true,
      data: cachedData,
      receipt,
      headers: {
        "PAYMENT-RESPONSE": encodedResp,
        "X-PAYMENT-RESPONSE": encodedResp,
      },
    };
  }

  if (store) await store.recordMetric("paidApiFailedSettlements", 1);
  return {
    paid: false,
    status: 402,
    headers: { "PAYMENT-REQUIRED": encodedChallenge },
    body: { ...requirementsPayload, error: lastReason },
  };
}
