import { CHAINS, EXTRA_TOKENS, formatRawBigInt } from "../config.mjs";
import { isValidAddress, rpcCall } from "../evmRpc.mjs";

const BALANCE_OF_SELECTOR = "0x70a08231";

function encodeBalanceOf(address) {
  return BALANCE_OF_SELECTOR + address.toLowerCase().replace("0x", "").padStart(64, "0");
}

function parseHexBigInt(val) {
  if (!val || val === "0x") return 0n;
  return BigInt(val);
}

export async function inspectEvmWallet(address, { rpcFn = rpcCall } = {}) {
  if (!isValidAddress(address)) {
    throw new Error("Invalid EVM address. Expected 0x followed by 40 hex characters.");
  }
  const addrNorm = address.toLowerCase();
  const chainKeys = ["bsc", "base", "polygon", "arbitrum"];

  const results = await Promise.all(
    chainKeys.map(async (ck) => {
      const chain = CHAINS[ck];
      const tokens = [
        { symbol: chain.symbol, address: chain.token, decimals: chain.decimals },
        ...(EXTRA_TOKENS[ck] || []),
      ];

      try {
        const [nativeBalHex, txCountHex, codeHex, ...tokenHexes] = await Promise.all([
          rpcFn(ck, "eth_getBalance", [addrNorm, "latest"]),
          rpcFn(ck, "eth_getTransactionCount", [addrNorm, "latest"]),
          rpcFn(ck, "eth_getCode", [addrNorm, "latest"]),
          ...tokens.map((t) =>
            rpcFn(ck, "eth_call", [{ to: t.address, data: encodeBalanceOf(addrNorm) }, "latest"])
          ),
        ]);

        const nativeRaw = parseHexBigInt(nativeBalHex);
        const txCount = Number(parseHexBigInt(txCountHex));
        const isContract = Boolean(codeHex && codeHex !== "0x" && codeHex.length > 2);

        const tokenBalances = tokens.map((t, i) => {
          const raw = parseHexBigInt(tokenHexes[i]);
          return {
            symbol: t.symbol,
            contract: t.address,
            decimals: t.decimals,
            balanceRaw: raw.toString(),
            balance: formatRawBigInt(raw, t.decimals, 6),
          };
        });

        const stableTotalApprox = tokenBalances
          .filter((t) => t.symbol === "USDT" || t.symbol === "USDC")
          .reduce((acc, t) => acc + Number(t.balance), 0);

        return {
          chain: ck,
          name: chain.name,
          caip2: chain.caip2,
          status: "ok",
          accountType: isContract ? "contract" : "eoa",
          txCount,
          native: {
            symbol: chain.nativeSymbol,
            balanceRaw: nativeRaw.toString(),
            balance: formatRawBigInt(nativeRaw, 18, 6),
          },
          tokens: tokenBalances,
          stableUsdApprox: Number(stableTotalApprox.toFixed(6)),
        };
      } catch (err) {
        return {
          chain: ck,
          name: chain.name,
          caip2: chain.caip2,
          status: "error",
          error: err.message,
        };
      }
    })
  );

  const okChains = results.filter((r) => r.status === "ok");
  const totalTxCount = okChains.reduce((acc, r) => acc + r.txCount, 0);
  const totalStableUsdApprox = Number(
    okChains.reduce((acc, r) => acc + r.stableUsdApprox, 0).toFixed(6)
  );
  const isContractAnywhere = okChains.some((r) => r.accountType === "contract");

  return {
    checkedAt: new Date().toISOString(),
    address,
    summary: {
      chainsChecked: results.length,
      chainsOk: okChains.length,
      activeChains: okChains.filter((r) => r.txCount > 0 || r.stableUsdApprox > 0 || Number(r.native.balance) > 0).length,
      totalOutgoingTxCount: totalTxCount,
      totalStableUsdApprox,
      isContractOnAnyChain: isContractAnywhere,
    },
    chains: results,
  };
}
