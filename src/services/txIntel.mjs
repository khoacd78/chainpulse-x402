import { CHAINS, EXTRA_TOKENS, TRANSFER_TOPIC, formatRawBigInt } from "../config.mjs";
import { decodeTopicAddress, isValidTxHash, rpcCall } from "../evmRpc.mjs";

const APPROVAL_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";

function buildKnownTokenMap(chainKey) {
  const map = new Map();
  const primary = CHAINS[chainKey];
  if (primary) {
    map.set(primary.token.toLowerCase(), { symbol: primary.symbol, decimals: primary.decimals });
  }
  for (const tok of EXTRA_TOKENS[chainKey] || []) {
    map.set(tok.address.toLowerCase(), { symbol: tok.symbol, decimals: tok.decimals });
  }
  return map;
}

export async function inspectEvmTx({ chain = "base", tx = "", rpcFn = rpcCall } = {}) {
  const ck = String(chain || "base").trim().toLowerCase();
  const chainCfg = CHAINS[ck];
  if (!chainCfg) {
    throw new Error(`Unsupported chain: ${ck}. Use bsc, base, polygon, or arbitrum.`);
  }
  const txHash = String(tx || "").trim().toLowerCase();
  if (!isValidTxHash(txHash)) {
    throw new Error("Invalid tx hash. Expected 0x followed by 64 hex characters.");
  }

  const [receipt, txObj, latestHex] = await Promise.all([
    rpcFn(ck, "eth_getTransactionReceipt", [txHash]),
    rpcFn(ck, "eth_getTransactionByHash", [txHash]),
    rpcFn(ck, "eth_blockNumber", []),
  ]);

  if (!receipt && !txObj) {
    return {
      checkedAt: new Date().toISOString(),
      chain: ck,
      caip2: chainCfg.caip2,
      txHash,
      found: false,
      status: "not_found",
    };
  }

  if (!receipt) {
    return {
      checkedAt: new Date().toISOString(),
      chain: ck,
      caip2: chainCfg.caip2,
      txHash,
      found: true,
      status: "pending",
      from: txObj.from?.toLowerCase() || null,
      to: txObj.to?.toLowerCase() || null,
      nativeValue: formatRawBigInt(BigInt(txObj.value || "0x0"), 18, 6),
    };
  }

  const blockNumber = Number(BigInt(receipt.blockNumber));
  const latestBlock = Number(BigInt(latestHex));
  const confirmations = Math.max(0, latestBlock - blockNumber + 1);
  const block = await rpcFn(ck, "eth_getBlockByNumber", [receipt.blockNumber, false]).catch(() => null);
  const blockTimestamp = block?.timestamp ? Number(BigInt(block.timestamp)) : null;

  const gasUsed = BigInt(receipt.gasUsed || "0x0");
  const effGasPrice = BigInt(receipt.effectiveGasPrice || txObj?.gasPrice || "0x0");
  const feeWei = gasUsed * effGasPrice;
  const nativeValueWei = BigInt(txObj?.value || "0x0");

  const tokenMap = buildKnownTokenMap(ck);
  const transfers = [];
  const approvals = [];

  for (const log of receipt.logs || []) {
    const topics = log.topics || [];
    if (topics.length !== 3) continue;
    const t0 = String(topics[0] || "").toLowerCase();
    const tokenAddr = String(log.address || "").toLowerCase();
    const data = String(log.data || "0x0");
    if (!/^0x[0-9a-fA-F]{64}$/.test(data)) continue;
    const raw = BigInt(data);
    const meta = tokenMap.get(tokenAddr) || null;
    const formatted = meta ? formatRawBigInt(raw, meta.decimals, 6) : null;

    if (t0 === TRANSFER_TOPIC && transfers.length < 30) {
      transfers.push({
        token: tokenAddr,
        symbol: meta?.symbol || null,
        decimals: meta?.decimals ?? null,
        from: decodeTopicAddress(topics[1]),
        to: decodeTopicAddress(topics[2]),
        amountRaw: raw.toString(),
        amountFormatted: formatted,
      });
    } else if (t0 === APPROVAL_TOPIC && approvals.length < 15) {
      approvals.push({
        token: tokenAddr,
        symbol: meta?.symbol || null,
        decimals: meta?.decimals ?? null,
        owner: decodeTopicAddress(topics[1]),
        spender: decodeTopicAddress(topics[2]),
        amountRaw: raw.toString(),
        amountFormatted: formatted,
        isUnlimited: raw >= (1n << 255n),
      });
    }
  }

  return {
    checkedAt: new Date().toISOString(),
    chain: ck,
    name: chainCfg.name,
    caip2: chainCfg.caip2,
    txHash,
    found: true,
    status: String(receipt.status || "").toLowerCase() === "0x1" ? "success" : "reverted",
    blockNumber,
    blockTimestamp,
    blockIso: blockTimestamp ? new Date(blockTimestamp * 1000).toISOString() : null,
    confirmations,
    from: (receipt.from || txObj?.from || "").toLowerCase() || null,
    to: (receipt.to || txObj?.to || "").toLowerCase() || null,
    contractAddress: receipt.contractAddress ? receipt.contractAddress.toLowerCase() : null,
    nativeSymbol: chainCfg.nativeSymbol,
    nativeValue: formatRawBigInt(nativeValueWei, 18, 6),
    gasUsed: Number(gasUsed),
    effectiveGasPriceGwei: Number((Number(effGasPrice) / 1e9).toFixed(6)),
    gasFeeNative: formatRawBigInt(feeWei, 18, 8),
    logsCount: (receipt.logs || []).length,
    erc20Transfers: transfers,
    erc20Approvals: approvals,
  };
}
