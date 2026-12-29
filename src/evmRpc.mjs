import { CHAINS, TRANSFER_TOPIC } from "./config.mjs";

const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;

export function isValidAddress(addr) {
  return typeof addr === "string" && ADDR_RE.test(addr);
}

export function isValidTxHash(hash) {
  return typeof hash === "string" && TX_HASH_RE.test(hash);
}

export function decodeTopicAddress(topic) {
  if (typeof topic !== "string" || !/^0x0{24}[0-9a-fA-F]{40}$/.test(topic)) {
    return null;
  }
  return `0x${topic.slice(-40).toLowerCase()}`;
}

export async function rpcCall(chainKey, method, params, timeoutMs = 8000) {
  const chain = CHAINS[chainKey];
  if (!chain) throw new Error(`Unsupported chain: ${chainKey}`);

  const payload = JSON.stringify({ jsonrpc: "2.0", method, params, id: 1 });
  let lastErr = null;
  for (const url of chain.rpcs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "ChainPulseAPI/1.0",
        },
        body: payload,
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
      const json = await res.json();
      if (json.error) throw new Error(`RPC error from ${url}: ${JSON.stringify(json.error)}`);
      return json.result;
    } catch (err) {
      lastErr = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error(`All RPCs failed for ${chainKey}.${method}: ${lastErr?.message || lastErr}`);
}

export async function verifyOnchainErc20Transfer({
  chainKey,
  txHash,
  expectedAmountRaw,
  minTimestamp,
  payTo,
  orderId,
  store,
  rpcFn = rpcCall,
  minConfirmations,
}) {
  const ck = String(chainKey || "").trim().toLowerCase();
  const chain = CHAINS[ck];
  if (!chain) return { valid: false, reason: `unsupported_chain:${ck}` };
  if (!isValidTxHash(txHash)) return { valid: false, reason: "invalid_tx_hash", chain: ck };
  if (!isValidAddress(payTo)) return { valid: false, reason: "invalid_pay_to", chain: ck };

  const expected = BigInt(expectedAmountRaw);
  if (expected <= 0n) return { valid: false, reason: "invalid_expected_amount", chain: ck };

  const txNorm = txHash.toLowerCase();
  const payToNorm = payTo.toLowerCase();
  const tokenNorm = chain.token.toLowerCase();
  const reqConfs = minConfirmations ?? chain.minConfirmations;

  if (store && await store.isTxUsed(ck, txNorm)) {
    return { valid: false, reason: "tx_already_used", chain: ck, txHash: txNorm };
  }

  let receipt;
  let latestHex;
  try {
    receipt = await rpcFn(ck, "eth_getTransactionReceipt", [txNorm]);
    if (!receipt) return { valid: false, reason: "tx_not_found_or_pending", chain: ck, txHash: txNorm };
    if (String(receipt.status || "").toLowerCase() !== "0x1") {
      return { valid: false, reason: "tx_reverted", chain: ck, txHash: txNorm };
    }
    latestHex = await rpcFn(ck, "eth_blockNumber", []);
  } catch (err) {
    return { valid: false, reason: `rpc_error:${err.message}`, chain: ck, txHash: txNorm };
  }

  const txBlock = BigInt(receipt.blockNumber);
  const latestBlock = BigInt(latestHex);
  const confirmations = Number(latestBlock - txBlock + 1n);
  if (confirmations < reqConfs) {
    return {
      valid: false,
      reason: `insufficient_confirmations:${confirmations}<${reqConfs}`,
      chain: ck,
      txHash: txNorm,
      confirmations,
      blockNumber: Number(txBlock),
    };
  }

  let block;
  try {
    block = await rpcFn(ck, "eth_getBlockByNumber", [receipt.blockNumber, false]);
  } catch (err) {
    return { valid: false, reason: `rpc_block_error:${err.message}`, chain: ck, txHash: txNorm };
  }
  if (!block || !block.timestamp) {
    return { valid: false, reason: "block_unavailable", chain: ck, txHash: txNorm };
  }
  const blockTimestamp = Number(BigInt(block.timestamp));
  if (blockTimestamp < Number(minTimestamp)) {
    return {
      valid: false,
      reason: `stale_tx_timestamp:${blockTimestamp}<${Number(minTimestamp)}`,
      chain: ck,
      txHash: txNorm,
      confirmations,
      blockNumber: Number(txBlock),
      blockTimestamp,
    };
  }

  let matchedAmount = 0n;
  let payer = "";
  for (const log of receipt.logs || []) {
    if (String(log.address || "").toLowerCase() !== tokenNorm) continue;
    const topics = log.topics || [];
    if (topics.length !== 3) continue;
    if (String(topics[0]).toLowerCase() !== TRANSFER_TOPIC) continue;
    const recipient = decodeTopicAddress(topics[2]);
    if (recipient !== payToNorm) continue;
    const data = String(log.data || "");
    if (!/^0x[0-9a-fA-F]{64}$/.test(data)) continue;
    const val = BigInt(data);
    if (val > 0n) {
      matchedAmount += val;
      if (!payer) payer = decodeTopicAddress(topics[1]) || "";
    }
  }

  if (matchedAmount <= 0n) {
    return {
      valid: false,
      reason: "matching_transfer_not_found",
      chain: ck,
      txHash: txNorm,
      recipient: payToNorm,
      token: tokenNorm,
      confirmations,
      blockNumber: Number(txBlock),
      blockTimestamp,
    };
  }

  if (matchedAmount < expected) {
    return {
      valid: false,
      reason: `underpaid:${matchedAmount.toString()}<${expected.toString()}`,
      chain: ck,
      txHash: txNorm,
      payer,
      recipient: payToNorm,
      token: tokenNorm,
      amountRaw: matchedAmount,
      confirmations,
      blockNumber: Number(txBlock),
      blockTimestamp,
    };
  }

  if (store) {
    const ok = await store.consumeTx(ck, txNorm, {
      orderId: String(orderId || "x402-onchain"),
      amountRaw: matchedAmount.toString(),
      payer,
      blockNumber: Number(txBlock),
      blockTimestamp,
    });
    if (!ok) return { valid: false, reason: "tx_already_used", chain: ck, txHash: txNorm };
  }

  return {
    valid: true,
    reason: "ok",
    chain: ck,
    txHash: txNorm,
    payer,
    recipient: payToNorm,
    token: tokenNorm,
    amountRaw: matchedAmount,
    confirmations,
    blockNumber: Number(txBlock),
    blockTimestamp,
  };
}
