import { CHAINS } from "../config.mjs";
import { rpcCall } from "../evmRpc.mjs";

const CHAIN_BY_ID = Object.values(CHAINS).reduce((acc, c) => {
  acc[c.chainId] = c;
  return acc;
}, {});

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const MAX_UINT256 = (1n << 256n) - 1n;
const MAX_UINT160 = (1n << 160n) - 1n;
const HUGE_ALLOWANCE_THRESHOLD = 10n ** 30n;
const UINT160_HIGH_THRESHOLD = (1n << 150n);

function parseBigIntSafe(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === "bigint") return val;
  if (typeof val === "number" && Number.isFinite(val) && val >= 0) {
    return BigInt(Math.trunc(val));
  }
  const s = String(val).trim();
  if (/^\d+$/.test(s)) return BigInt(s);
  if (/^0x[0-9a-fA-F]+$/.test(s)) return BigInt(s);
  return null;
}

function normalizeTypedData(input) {
  if (!input || typeof input !== "object") {
    throw new Error("Typed data must be a JSON object with domain, primaryType, and message");
  }
  const payload = input.typedData && typeof input.typedData === "object" ? input.typedData : input;
  const domain = payload.domain && typeof payload.domain === "object" ? payload.domain : {};
  const types = payload.types && typeof payload.types === "object" ? payload.types : {};
  const message = payload.message && typeof payload.message === "object" ? payload.message : {};
  const primaryType = String(payload.primaryType || "").trim();
  if (!primaryType) {
    throw new Error("Missing required field: primaryType");
  }
  if (!Object.keys(message).length) {
    throw new Error("Missing required non-empty field: message");
  }
  return { domain, types, primaryType, message };
}

function addFinding(findings, severity, code, title, detail, weight) {
  findings.push({ severity, code, title, detail, weight });
}

function collectSpenders(primaryType, message) {
  const pt = primaryType.toLowerCase();
  const candidates = [];
  for (const key of ["spender", "operator", "offerer", "delegate", "to", "recipient"]) {
    const v = message[key];
    if (typeof v === "string" && ADDRESS_RE.test(v)) {
      candidates.push({ role: key, address: v });
    }
  }
  // Permit2 nested PermitSingle / PermitBatch
  if (message.sigDeadline !== undefined && typeof message.spender === "string" && ADDRESS_RE.test(message.spender)) {
    // already captured above
  }
  if (pt.includes("order") && Array.isArray(message.consideration)) {
    for (const item of message.consideration.slice(0, 5)) {
      if (item && typeof item.recipient === "string" && ADDRESS_RE.test(item.recipient)) {
        candidates.push({ role: "consideration.recipient", address: item.recipient });
      }
    }
  }
  const seen = new Set();
  return candidates.filter((c) => {
    const k = `${c.role}:${c.address.toLowerCase()}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

async function checkAddressCode(chain, address, rpcFn = rpcCall) {
  try {
    const raw = await rpcFn(chain.key, "eth_getCode", [address, "latest"]);
    const result = typeof raw === "string" ? raw : raw?.result;
    const isContract = typeof result === "string" && result.length > 2;
    return { checked: true, isContract, bytecodeBytes: isContract ? (result.length - 2) / 2 : 0 };
  } catch (err) {
    return { checked: false, error: err.message };
  }
}

export async function auditEip712TypedData(rawInput, opts = {}) {
  const { domain, types, primaryType, message } = normalizeTypedData(rawInput);
  const findings = [];
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const ptLower = primaryType.toLowerCase();
  const rpcFn = opts.rpcFn || rpcCall;

  // 1. Domain binding checks (replay & phishing)
  const rawChainId = domain.chainId !== undefined ? Number(parseBigIntSafe(domain.chainId)) : null;
  if (rawChainId === null || !Number.isFinite(rawChainId) || rawChainId <= 0) {
    addFinding(
      findings,
      "high",
      "MISSING_DOMAIN_CHAIN_ID",
      "Missing or invalid EIP-712 domain.chainId",
      "Without a chainId binding, this signature can potentially be replayed across multiple EVM networks.",
      22
    );
  }

  const verifyingContract = typeof domain.verifyingContract === "string" ? domain.verifyingContract.trim() : "";
  if (!ADDRESS_RE.test(verifyingContract)) {
    addFinding(
      findings,
      "high",
      "MISSING_VERIFYING_CONTRACT",
      "Missing or invalid EIP-712 domain.verifyingContract",
      "Without a valid verifyingContract address, the signature is not scoped to a specific contract.",
      20
    );
  }

  // 2. Signature family classification
  const isPermit = ptLower.includes("permit");
  const isPermit2 = ptLower === "permitsingle" || ptLower === "permitbatch" || message.sigDeadline !== undefined || message.details !== undefined;
  const isApproval = ptLower.includes("approval") || ptLower.includes("allowance");
  const isSeaportOrder = ptLower.includes("order") && (Array.isArray(message.offer) || Array.isArray(message.consideration));
  const isEip3009 = ptLower === "transferwithauthorization" || ptLower === "receivewithauthorization";

  let category = "generic_typed_data";
  if (isPermit2) category = "permit2_signature";
  else if (isPermit) category = "erc2612_permit";
  else if (isSeaportOrder) category = "seaport_marketplace_order";
  else if (isEip3009) category = "eip3009_authorization";
  else if (isApproval) category = "token_approval";

  // 3. Allowance / amount risk checks
  const inspectAmount = (label, rawVal, isPermit2Amt = false) => {
    const amt = parseBigIntSafe(rawVal);
    if (amt === null) return;
    if (amt === MAX_UINT256 || amt >= HUGE_ALLOWANCE_THRESHOLD || (isPermit2Amt && (amt === MAX_UINT160 || amt >= UINT160_HIGH_THRESHOLD))) {
      addFinding(
        findings,
        "critical",
        "UNLIMITED_ALLOWANCE",
        `Unlimited or extreme allowance on ${label}`,
        `Value ${amt.toString()} effectively grants the spender full control over the token balance.`,
        35
      );
    }
  };

  if (isPermit || isApproval || isEip3009) {
    if (message.value !== undefined) inspectAmount("message.value", message.value);
    if (message.amount !== undefined) inspectAmount("message.amount", message.amount, isPermit2);
    if (message.allowed === true) {
      addFinding(
        findings,
        "critical",
        "DAI_PERMIT_ALLOWED_TRUE",
        "Unlimited DAI-style Permit (allowed=true)",
        "Setting allowed=true grants infinite spending approval until explicitly revoked on-chain.",
        32
      );
    }
  }

  if (isPermit2 && message.details) {
    const list = Array.isArray(message.details) ? message.details : [message.details];
    if (list.length > 1) {
      addFinding(
        findings,
        "high",
        "PERMIT2_BATCH_MULTI_TOKEN",
        `Batch Permit2 grants access to ${list.length} tokens at once`,
        "Batch Permit2 signatures are commonly abused by wallet drainers to sweep multiple tokens in one prompt.",
        18
      );
    }
    list.forEach((d, idx) => {
      if (d && d.amount !== undefined) inspectAmount(`details[${idx}].amount`, d.amount, true);
      if (d && d.expiration !== undefined) {
        const exp = parseBigIntSafe(d.expiration);
        if (exp !== null && exp > nowSec + 30n * 86400n) {
          addFinding(
            findings,
            "medium",
            "PERMIT2_LONG_EXPIRATION",
            `Long Permit2 expiration on details[${idx}]`,
            `Permit2 allowance stays valid for >30 days (expiration unix ${exp.toString()}).`,
            12
          );
        }
      }
    });
  }

  // 4. Deadline / time-window checks
  const deadlineRaw = message.deadline ?? message.sigDeadline ?? message.validBefore;
  if (isPermit || isPermit2 || isEip3009) {
    if (deadlineRaw === undefined) {
      addFinding(
        findings,
        "medium",
        "MISSING_DEADLINE",
        "No expiration deadline present",
        "Signatures without a deadline remain executable indefinitely unless the nonce is manually invalidated.",
        12
      );
    } else {
      const dl = parseBigIntSafe(deadlineRaw);
      if (dl !== null) {
        if (dl < nowSec) {
          addFinding(
            findings,
            "info",
            "EXPIRED_DEADLINE",
            "Signature deadline is already in the past",
            `Deadline unix ${dl.toString()} is earlier than current server time ${nowSec.toString()}.`,
            0
          );
        } else if (dl === MAX_UINT256 || dl > nowSec + 365n * 86400n) {
          addFinding(
            findings,
            "high",
            "INFINITE_OR_YEAR_PLUS_DEADLINE",
            "Extreme signature deadline (>1 year or uint256 max)",
            `Deadline unix ${dl.toString()} stays open far longer than normal single-action UX requires.`,
            18
          );
        } else if (dl > nowSec + 7n * 86400n) {
          addFinding(
            findings,
            "medium",
            "LONG_DEADLINE",
            "Long signature deadline (>7 days)",
            `Deadline unix ${dl.toString()} gives attackers over a week to execute if leaked.`,
            8
          );
        }
      }
    }
  }

  // 5. Seaport / marketplace order check (zero-price drain!)
  if (isSeaportOrder) {
    const offerLen = Array.isArray(message.offer) ? message.offer.length : 0;
    const cons = Array.isArray(message.consideration) ? message.consideration : [];
    const totalConsideration = cons.reduce((sum, c) => {
      const start = parseBigIntSafe(c?.startAmount) ?? 0n;
      return sum + start;
    }, 0n);
    const offerer = typeof message.offerer === "string" ? message.offerer.toLowerCase() : "";
    const backToOfferer = cons.filter((c) => typeof c?.recipient === "string" && c.recipient.toLowerCase() === offerer);
    if (offerLen > 0 && (cons.length === 0 || totalConsideration === 0n)) {
      addFinding(
        findings,
        "critical",
        "SEAPORT_ZERO_CONSIDERATION",
        "Marketplace order gives away assets for zero payment",
        `Order offers ${offerLen} item(s) with zero consideration — classic NFT/ERC-20 drainer signature.`,
        55
      );
    } else if (offerLen > 0 && offerer && backToOfferer.length === 0) {
      addFinding(
        findings,
        "critical",
        "SEAPORT_NO_PROCEEDS_TO_OFFERER",
        "Order consideration does not pay the offerer",
        "None of the consideration recipients match message.offerer — proceeds are routed to another address.",
        48
      );
    }
  }

  // 6. EIP-3009 transfer warning
  if (isEip3009 && message.to && message.value !== undefined) {
    const amt = parseBigIntSafe(message.value);
    addFinding(
      findings,
      "medium",
      "EIP3009_DIRECT_TRANSFER",
      "Direct gasless token transfer authorization",
      `Authorizes immediate transfer of raw amount ${amt !== null ? amt.toString() : String(message.value)} to ${message.to}. Verify recipient and amount carefully.`,
      10
    );
  }

  // 7. Live optional on-chain bytecode verification (BSC, Base, Polygon, Arbitrum)
  const chain = rawChainId && CHAIN_BY_ID[rawChainId] ? CHAIN_BY_ID[rawChainId] : null;
  const onchainChecks = { supportedChain: Boolean(chain), chain: chain ? chain.key : null, chainId: rawChainId, verifyingContract: null, spenders: [] };
  const skipRpc = Boolean(opts.skipRpc);

  if (chain && !skipRpc) {
    const tasks = [];
    if (ADDRESS_RE.test(verifyingContract)) {
      tasks.push(
        checkAddressCode(chain, verifyingContract, rpcFn).then((res) => {
          onchainChecks.verifyingContract = { address: verifyingContract, ...res };
          if (res.checked && !res.isContract) {
            addFinding(
              findings,
              "critical",
              "VERIFYING_CONTRACT_IS_EOA",
              "domain.verifyingContract has no bytecode on-chain",
              `Address ${verifyingContract} on ${chain.name} is not a deployed contract (EOA or wrong network).`,
              30
            );
          }
        })
      );
    }

    const spenders = collectSpenders(primaryType, message).filter((s) => ["spender", "operator", "delegate"].includes(s.role));
    for (const s of spenders.slice(0, 3)) {
      tasks.push(
        checkAddressCode(chain, s.address, rpcFn).then((res) => {
          onchainChecks.spenders.push({ ...s, ...res });
          if (res.checked && !res.isContract) {
            addFinding(
              findings,
              "high",
              "SPENDER_IS_EOA",
              `Authorized ${s.role} is an externally owned wallet (EOA)`,
              `${s.address} on ${chain.name} has no smart contract bytecode. Legitimate DEX routers and protocols use contracts, not personal wallets.`,
              28
            );
          }
        })
      );
    }
    await Promise.all(tasks);
  }

  // Deduplicate/sort & compute deterministic risk score
  const rawScore = findings.reduce((sum, f) => sum + f.weight, 0);
  const riskScore = Math.min(100, rawScore);
  let verdict = "LOW_RISK";
  if (riskScore >= 70) verdict = "CRITICAL_DRAIN_RISK";
  else if (riskScore >= 40) verdict = "HIGH_RISK";
  else if (riskScore >= 18) verdict = "CAUTION";

  const severityRank = { critical: 0, high: 1, medium: 2, info: 3 };
  findings.sort((a, b) => (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9));

  return {
    category,
    primaryType,
    domain: {
      name: domain.name || null,
      version: domain.version || null,
      chainId: rawChainId,
      verifyingContract: ADDRESS_RE.test(verifyingContract) ? verifyingContract : null,
    },
    declaredTypes: Object.keys(types),
    riskScore,
    verdict,
    findingsCount: findings.length,
    findings,
    onchainChecks,
    summary:
      findings.length === 0
        ? `No obvious phishing or drain patterns detected in ${primaryType}. Still verify the destination site and amount manually.`
        : `${verdict}: ${findings.length} finding(s) in ${primaryType} (score ${riskScore}/100). Top issue: ${findings[0].title}.`,
    auditedAt: new Date().toISOString(),
  };
}

export const SAMPLE_PHISHING_PERMIT = {
  domain: {
    name: "USD Coin",
    version: "2",
    chainId: 8453,
    verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  },
  primaryType: "Permit",
  types: {
    Permit: [
      { name: "owner", type: "address" },
      { name: "spender", type: "address" },
      { name: "value", type: "uint256" },
      { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" },
    ],
  },
  message: {
    owner: "0x000000000000000000000000000000000000dEaD",
    spender: "0x0000000000000000000000000000000000000001",
    value: "115792089237316195423570985008687907853269984665640564039457584007913129639935",
    nonce: "0",
    deadline: "115792089237316195423570985008687907853269984665640564039457584007913129639935",
  },
};
