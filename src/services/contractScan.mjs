import { CHAINS } from "../config.mjs";
import { isValidAddress, rpcCall } from "../evmRpc.mjs";

const EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
// ZeppelinOS / Circle FiatTokenProxy (USDC) slots
const ZOS_IMPL_SLOT = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const ZOS_ADMIN_SLOT = "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";

const OPCODE_RISKS = {
  0x32: { name: "ORIGIN", severity: "medium", weight: 8, note: "Reads tx.origin (phishing/proxy auth risk if used for access control)." },
  0xf2: { name: "CALLCODE", severity: "high", weight: 18, note: "Deprecated CALLCODE opcode." },
  0xf4: { name: "DELEGATECALL", severity: "medium", weight: 10, note: "Uses delegatecall (normal for proxies; risky if target is untrusted)." },
  0xf5: { name: "CREATE2", severity: "info", weight: 2, note: "Can deploy deterministic contracts." },
  0xff: { name: "SELFDESTRUCT", severity: "high", weight: 25, note: "Contains SELFDESTRUCT opcode (legacy destroy/metamorphic risk)." },
};

const KNOWN_SELECTORS = [
  { selector: "40c10f19", label: "mint(address,uint256)", severity: "medium", weight: 10, note: "Mint function selector present." },
  { selector: "8456cb59", label: "pause()", severity: "info", weight: 4, note: "Pause function selector present." },
  { selector: "f2fde38b", label: "transferOwnership(address)", severity: "info", weight: 2, note: "Ownable ownership transfer selector present." },
  { selector: "715018a6", label: "renounceOwnership()", severity: "info", weight: 0, note: "Ownable renounce selector present." },
  { selector: "44337ea1", label: "blacklist(address)", severity: "medium", weight: 10, note: "Blacklist selector detected." },
  { selector: "e47d6060", label: "isBlacklisted(address)", severity: "info", weight: 3, note: "Blacklist check selector detected." },
  { selector: "8da5cb5b", label: "owner()", severity: "info", weight: 1, note: "Exposes owner() getter." },
  { selector: "c0246668", label: "excludeFromFees(address,bool)", severity: "medium", weight: 8, note: "Tax/fee exclusion selector detected." },
  { selector: "69fe0e2d", label: "setFee(uint256)", severity: "medium", weight: 10, note: "Dynamic fee setter selector detected." },
  { selector: "3659cfe6", label: "upgradeTo(address)", severity: "info", weight: 5, note: "UUPS/Proxy upgradeTo selector present." },
];

/**
 * PUSH1 (0x60) .. PUSH32 (0x7f)-aware EVM bytecode scanner.
 * Skips immediate data bytes after PUSH opcodes so random constants never trigger
 * false-positive SELFDESTRUCT (0xff) or DELEGATECALL (0xf4) matches.
 */
export function scanBytecodeOpcodes(bytecodeHex) {
  const clean = String(bytecodeHex || "").toLowerCase().replace(/^0x/, "");
  if (!clean || clean.length % 2 !== 0) {
    return { byteLength: 0, opcodeCounts: {}, selectorsFound: [] };
  }
  const bytes = Buffer.from(clean, "hex");
  const counts = {};
  const push4Values = new Set();

  for (let i = 0; i < bytes.length; i += 1) {
    const op = bytes[i];
    if (op >= 0x60 && op <= 0x7f) {
      const pushLen = op - 0x5f;
      if (pushLen === 4 && i + 4 < bytes.length) {
        push4Values.add(bytes.subarray(i + 1, i + 5).toString("hex"));
      }
      i += pushLen; // Skip immediate data bytes
      continue;
    }
    if (OPCODE_RISKS[op]) {
      const name = OPCODE_RISKS[op].name;
      counts[name] = (counts[name] || 0) + 1;
    }
  }

  const selectorsFound = KNOWN_SELECTORS.filter((s) => push4Values.has(s.selector));
  return { byteLength: bytes.length, opcodeCounts: counts, selectorsFound };
}

function decodeSlotAddress(slotHex) {
  if (!slotHex || typeof slotHex !== "string") return null;
  const clean = slotHex.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const addrPart = clean.slice(24);
  if (/^0+$/.test(addrPart)) return null;
  return `0x${addrPart}`;
}

function detectEip1167(bytecodeHex) {
  const clean = String(bytecodeHex || "").toLowerCase().replace(/^0x/, "");
  const m = clean.match(/^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/);
  return m ? `0x${m[1]}` : null;
}

function decodeAbiString(hex) {
  if (!hex || hex === "0x" || hex.length < 66) return null;
  const buf = Buffer.from(hex.replace(/^0x/, ""), "hex");
  if (buf.length === 32) {
    // bytes32 legacy string (e.g., MKR)
    return buf.toString("utf8").replace(/\0/g, "").trim() || null;
  }
  if (buf.length >= 64) {
    const offset = Number(BigInt(`0x${buf.subarray(0, 32).toString("hex")}`));
    if (offset + 32 <= buf.length) {
      const len = Number(BigInt(`0x${buf.subarray(offset, offset + 32).toString("hex")}`));
      if (len >= 0 && len < 256 && offset + 32 + len <= buf.length) {
        return buf.subarray(offset + 32, offset + 32 + len).toString("utf8").trim() || null;
      }
    }
  }
  return null;
}

async function tryCall(rpcFn, chainKey, to, data) {
  try {
    return await rpcFn(chainKey, "eth_call", [{ to, data }, "latest"]);
  } catch {
    return null;
  }
}

export async function scanEvmContract({ chain = "base", address, rpcFn = rpcCall }) {
  const ck = String(chain || "base").toLowerCase().trim();
  if (!CHAINS[ck]) {
    throw new Error(`Unsupported chain: ${ck}. Allowed: ${Object.keys(CHAINS).join(", ")}`);
  }
  if (!isValidAddress(address)) {
    throw new Error("Invalid EVM contract address.");
  }

  const [bytecode, implSlotHex, adminSlotHex, zosImplHex, zosAdminHex, nameHex, symbolHex, decHex, supplyHex] = await Promise.all([
    rpcFn(ck, "eth_getCode", [address, "latest"]),
    rpcFn(ck, "eth_getStorageAt", [address, EIP1967_IMPL_SLOT, "latest"]).catch(() => null),
    rpcFn(ck, "eth_getStorageAt", [address, EIP1967_ADMIN_SLOT, "latest"]).catch(() => null),
    rpcFn(ck, "eth_getStorageAt", [address, ZOS_IMPL_SLOT, "latest"]).catch(() => null),
    rpcFn(ck, "eth_getStorageAt", [address, ZOS_ADMIN_SLOT, "latest"]).catch(() => null),
    tryCall(rpcFn, ck, address, "0x06fdde03"), // name()
    tryCall(rpcFn, ck, address, "0x95d89b41"), // symbol()
    tryCall(rpcFn, ck, address, "0x313ce567"), // decimals()
    tryCall(rpcFn, ck, address, "0x18160ddd"), // totalSupply()
  ]);

  if (!bytecode || bytecode === "0x") {
    return {
      checkedAt: new Date().toISOString(),
      chain: ck,
      address,
      isContract: false,
      riskScore: 0,
      riskLevel: "none",
      note: "Address is an EOA (no runtime bytecode deployed).",
    };
  }

  const scan = scanBytecodeOpcodes(bytecode);
  const eip1967Impl = decodeSlotAddress(implSlotHex);
  const eip1967Admin = decodeSlotAddress(adminSlotHex);
  const zosImpl = decodeSlotAddress(zosImplHex);
  const zosAdmin = decodeSlotAddress(zosAdminHex);
  const eip1167Impl = detectEip1167(bytecode);
  const proxyImpl = eip1967Impl || zosImpl || eip1167Impl;
  const proxyType = eip1967Impl ? "eip1967" : zosImpl ? "zos" : eip1167Impl ? "eip1167" : null;
  const proxyAdmin = eip1967Impl ? eip1967Admin : zosImpl ? zosAdmin : null;

  let implScan = null;
  if (proxyImpl) {
    try {
      const implCode = await rpcFn(ck, "eth_getCode", [proxyImpl, "latest"]);
      if (implCode && implCode !== "0x") {
        implScan = { address: proxyImpl, ...scanBytecodeOpcodes(implCode) };
      }
    } catch {
      implScan = { address: proxyImpl, error: "failed_to_fetch_impl_bytecode" };
    }
  }

  const findings = [];
  let score = 0;

  if (proxyImpl) {
    score += 12;
    const proxyTitle = proxyType === "eip1967"
      ? "EIP-1967 Upgradeable Proxy Detected"
      : proxyType === "zos"
        ? "ZeppelinOS Upgradeable Proxy Detected"
        : "EIP-1167 Minimal Proxy Detected";
    findings.push({
      id: "PROXY_UPGRADEABLE",
      severity: "info",
      title: proxyTitle,
      detail: `Delegates execution to implementation ${proxyImpl}${proxyAdmin ? ` (admin: ${proxyAdmin})` : ""}.`,
    });
  }

  const combinedOpcodes = { ...scan.opcodeCounts };
  if (implScan?.opcodeCounts) {
    for (const [k, v] of Object.entries(implScan.opcodeCounts)) {
      combinedOpcodes[k] = (combinedOpcodes[k] || 0) + v;
    }
  }

  for (const meta of Object.values(OPCODE_RISKS)) {
    if (combinedOpcodes[meta.name]) {
      score += meta.weight;
      findings.push({
        id: `OPCODE_${meta.name}`,
        severity: meta.severity,
        title: `Opcode ${meta.name} (${combinedOpcodes[meta.name]}x)`,
        detail: meta.note,
      });
    }
  }

  const seenSelectors = new Set();
  for (const sel of [...scan.selectorsFound, ...(implScan?.selectorsFound || [])]) {
    if (seenSelectors.has(sel.selector)) continue;
    seenSelectors.add(sel.selector);
    score += sel.weight;
    findings.push({
      id: `SELECTOR_${sel.selector.toUpperCase()}`,
      severity: sel.severity,
      title: `Function Selector ${sel.label} (0x${sel.selector})`,
      detail: sel.note,
    });
  }

  const riskScore = Math.min(100, score);
  const riskLevel = riskScore >= 55 ? "high" : riskScore >= 25 ? "medium" : riskScore > 0 ? "low" : "minimal";

  const decimals = decHex && decHex !== "0x" && decHex.length >= 66 ? Number(BigInt(decHex)) : null;
  const totalSupplyRaw = supplyHex && supplyHex !== "0x" && supplyHex.length >= 66 ? BigInt(supplyHex).toString() : null;
  const erc20 = {
    name: decodeAbiString(nameHex),
    symbol: decodeAbiString(symbolHex),
    decimals: decimals !== null && decimals <= 36 ? decimals : null,
    totalSupplyRaw,
  };

  return {
    checkedAt: new Date().toISOString(),
    chain: ck,
    chainName: CHAINS[ck].name,
    address,
    isContract: true,
    bytecodeBytes: scan.byteLength,
    proxy: proxyImpl
      ? {
          type: proxyType,
          implementation: proxyImpl,
          admin: proxyAdmin,
          implBytecodeBytes: implScan?.byteLength ?? null,
        }
      : null,
    erc20Metadata: (erc20.name || erc20.symbol || erc20.totalSupplyRaw) ? erc20 : null,
    riskScore,
    riskLevel,
    findings,
    disclaimer: "Automated static heuristic scan only — not a formal smart contract security audit.",
  };
}
