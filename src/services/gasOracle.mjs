import { CHAINS, formatRawBigInt } from "../config.mjs";
import { rpcCall } from "../evmRpc.mjs";

const GAS_UNITS = {
  nativeTransfer: 21000n,
  erc20Transfer: 65000n,
  dexSwap: 150000n,
};

const PRICE_IDS = {
  bsc: "coingecko:binancecoin",
  base: "coingecko:ethereum",
  polygon: "coingecko:polygon-ecosystem-token",
  arbitrum: "coingecko:ethereum",
};

async function fetchSpotPricesUsd(fetchFn = globalThis.fetch) {
  const uniqueIds = [...new Set(Object.values(PRICE_IDS))].join(",");
  const url = `https://coins.llama.fi/prices/current/${uniqueIds}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetchFn(url, {
      method: "GET",
      headers: { "User-Agent": "ChainPulseGasOracle/1.1" },
      signal: controller.signal,
    });
    if (!res.ok) return {};
    const json = await res.json();
    const coins = json?.coins || {};
    const out = {};
    for (const [chainKey, id] of Object.entries(PRICE_IDS)) {
      const price = Number(coins[id]?.price);
      if (Number.isFinite(price) && price > 0) out[chainKey] = price;
    }
    return out;
  } catch {
    return {};
  } finally {
    clearTimeout(timer);
  }
}

export async function getEvmGasOracle({
  chains = ["bsc", "base", "polygon", "arbitrum"],
  rpcFn = rpcCall,
  fetchFn = globalThis.fetch,
} = {}) {
  const targets = chains
    .map((c) => String(c || "").trim().toLowerCase())
    .filter((c) => Boolean(CHAINS[c]));
  if (targets.length === 0) {
    throw new Error("Invalid chains parameter. Supported: bsc, base, polygon, arbitrum.");
  }

  const [spotPrices, rawChains] = await Promise.all([
    fetchSpotPricesUsd(fetchFn),
    Promise.all(
      targets.map(async (chainKey) => {
        const chain = CHAINS[chainKey];
        try {
          const [gasPriceHex, blockHex, priorityHex] = await Promise.all([
            rpcFn(chainKey, "eth_gasPrice", []),
            rpcFn(chainKey, "eth_blockNumber", []),
            rpcFn(chainKey, "eth_maxPriorityFeePerGas", []).catch(() => null),
          ]);
          return {
            chainKey,
            chain,
            ok: true,
            blockNumber: Number(BigInt(blockHex)),
            gasPriceWei: BigInt(gasPriceHex),
            priorityWei: priorityHex ? BigInt(priorityHex) : null,
          };
        } catch (err) {
          return { chainKey, chain, ok: false, error: err.message };
        }
      })
    ),
  ]);

  const chainResults = rawChains.map((item) => {
    if (!item.ok) {
      return {
        chain: item.chainKey,
        name: item.chain.name,
        caip2: item.chain.caip2,
        ok: false,
        error: item.error,
      };
    }
    const { chainKey, chain, blockNumber, gasPriceWei, priorityWei } = item;
    const gasPriceGwei = Number(gasPriceWei) / 1e9;
    const spotUsd = spotPrices[chainKey] ?? null;
    const estimate = (units) => {
      const wei = gasPriceWei * units;
      const nativeStr = formatRawBigInt(wei, 18, 8);
      const nativeNum = Number(wei) / 1e18;
      return {
        gasUnits: Number(units),
        native: nativeStr,
        usd: spotUsd !== null ? Number((nativeNum * spotUsd).toFixed(6)) : null,
      };
    };
    return {
      chain: chainKey,
      name: chain.name,
      caip2: chain.caip2,
      nativeSymbol: chain.nativeSymbol,
      ok: true,
      blockNumber,
      gasPriceWei: gasPriceWei.toString(),
      gasPriceGwei: Number(gasPriceGwei.toFixed(6)),
      maxPriorityFeeGwei: priorityWei !== null ? Number((Number(priorityWei) / 1e9).toFixed(6)) : null,
      nativePriceUsd: spotUsd,
      estimatedCost: {
        nativeTransfer: estimate(GAS_UNITS.nativeTransfer),
        erc20Transfer: estimate(GAS_UNITS.erc20Transfer),
        dexSwap: estimate(GAS_UNITS.dexSwap),
      },
    };
  });

  const ranked = chainResults
    .filter((r) => r.ok && r.estimatedCost?.erc20Transfer?.usd !== null)
    .sort((a, b) => a.estimatedCost.erc20Transfer.usd - b.estimatedCost.erc20Transfer.usd);

  return {
    checkedAt: new Date().toISOString(),
    chains: chainResults,
    cheapestForErc20Transfer: ranked[0]
      ? {
          chain: ranked[0].chain,
          name: ranked[0].name,
          erc20TransferUsd: ranked[0].estimatedCost.erc20Transfer.usd,
          gasPriceGwei: ranked[0].gasPriceGwei,
        }
      : null,
  };
}
