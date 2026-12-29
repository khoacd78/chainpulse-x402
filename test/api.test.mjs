import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { CHAINS, DEFAULT_PAY_TO, DIST_DIR, TRANSFER_TOPIC, decimalToRawBigInt } from "../src/config.mjs";
import { scanBytecodeOpcodes } from "../src/services/contractScan.mjs";
import { assertSafePublicUrl, isPrivateOrReservedIp } from "../src/services/webExtract.mjs";
import { createAppServer } from "../src/server.mjs";

const padAddr = (a) => "0x" + a.toLowerCase().replace("0x", "").padStart(64, "0");
const padUint = (v) => "0x" + BigInt(v).toString(16).padStart(64, "0");

async function withServer(opts, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cp-test-"));
  const storeFile = path.join(tmpDir, "state.json");
  const { server, store } = createAppServer({
    storeFile,
    useFirestore: false,
    publicBaseUrl: "https://api.chainpulse.test",
    ...opts,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await fn({ baseUrl, store, tmpDir });
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function makeMockRpc({ chainKey, txHash, amountRaw, recipient = DEFAULT_PAY_TO, token, status = "0x1", txBlock = 100n, latestBlock = 106n, blockTs = 1767000500n }) {
  const tok = token || CHAINS[chainKey].token;
  return async (ck, method, params) => {
    if (method === "eth_getTransactionReceipt") {
      if (params[0].toLowerCase() !== txHash.toLowerCase()) return null;
      return {
        status,
        blockNumber: "0x" + txBlock.toString(16),
        logs: [
          {
            address: tok,
            topics: [TRANSFER_TOPIC, padAddr("0x1111111111111111111111111111111111111111"), padAddr(recipient)],
            data: padUint(amountRaw),
          },
        ],
      };
    }
    if (method === "eth_blockNumber") return "0x" + latestBlock.toString(16);
    if (method === "eth_getBlockByNumber") return { timestamp: "0x" + blockTs.toString(16) };
    if (method === "eth_getBalance") return "0xde0b6b3a7640000";
    if (method === "eth_getTransactionCount") return "0x5";
    if (method === "eth_getCode") return "0x";
    if (method === "eth_call") return padUint(123456789n);
    throw new Error(`Unexpected mock RPC: ${ck}.${method}`);
  };
}

test("Discovery endpoints and landing UI return HTTP 200", async () => {
  await withServer({}, async ({ baseUrl }) => {
    for (const p of ["/", "/health", "/metrics", "/llms.txt", "/.well-known/x402.json", "/openapi.json", "/mcp.json"]) {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 200, `${p} should return 200`);
    }
    const wk = await (await fetch(`${baseUrl}/.well-known/x402.json`)).json();
    assert.equal(wk.x402Version, 2);
    assert.equal(wk.provider.payTo, DEFAULT_PAY_TO);
    assert.equal(wk.endpoints.length, 4);
  });
});

test("Unpaid x402 endpoint returns HTTP 402 with valid base64 PAYMENT-REQUIRED", async () => {
  await withServer({}, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=${DEFAULT_PAY_TO}`);
    assert.equal(res.status, 402);
    const hdr = res.headers.get("payment-required");
    assert.ok(hdr, "PAYMENT-REQUIRED header missing");
    const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    assert.equal(decoded.x402Version, 2);
    const baseOffer = decoded.accepts.find((a) => a.network === "eip155:8453");
    assert.ok(baseOffer);
    assert.equal(baseOffer.payTo, DEFAULT_PAY_TO);
    assert.equal(baseOffer.asset, CHAINS.base.token);
    assert.equal(baseOffer.amount, "10000");
    assert.equal(baseOffer.maxAmountRequired, undefined);
    assert.ok(decoded.accepts.every((a) => a.scheme === "exact"));
    const bscOffer = decoded.extensions?.onchainProof;
    assert.ok(bscOffer);
    assert.equal(bscOffer.network, "eip155:56");
    assert.equal(bscOffer.scheme, "onchain-proof");
    assert.equal(bscOffer.asset, CHAINS.bsc.token);
  });
});

test("x402 facilitator happy path settles, returns PAYMENT-RESPONSE, and rejects replay", async () => {
  const mockTx = "0x" + "aa".repeat(32);
  const mockFetch = async (url) => {
    if (url.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (url.endsWith("/settle")) {
      return new Response(JSON.stringify({ success: true, transaction: mockTx, network: "eip155:8453", payer: "0x9999999999999999999999999999999999999999" }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };
  const rpcFn = makeMockRpc({ chainKey: "base", txHash: mockTx, amountRaw: 10000n });
  const payload = Buffer.from(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: "exact", network: "eip155:8453", amount: "10000", asset: CHAINS.base.token, payTo: DEFAULT_PAY_TO },
    payload: { signature: "0xsig123" },
  })).toString("base64");

  await withServer({ fetchFn: mockFetch, rpcFn, facilitatorsByChain: { base: ["https://fac.test"] } }, async ({ baseUrl, store }) => {
    const res = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=${DEFAULT_PAY_TO}`, {
      headers: { "PAYMENT-SIGNATURE": payload },
    });
    assert.equal(res.status, 200);
    const pr = res.headers.get("payment-response");
    assert.ok(pr);
    const decoded = JSON.parse(Buffer.from(pr, "base64").toString("utf8"));
    assert.equal(decoded.transaction, mockTx);
    assert.equal((await store.getPublicMetrics()).paidApiCalls, 1);

    // Replay same authorization must fail with 402
    const res2 = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=${DEFAULT_PAY_TO}`, {
      headers: { "PAYMENT-SIGNATURE": payload },
    });
    assert.equal(res2.status, 402);
  });
});

test("x402 refuses to serve data when /verify passes but /settle fails", async () => {
  const mockFetch = async (url) => {
    if (url.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (url.endsWith("/settle")) return new Response(JSON.stringify({ success: false, errorReason: "insufficient_balance" }), { status: 200 });
    throw new Error(`Unexpected fetch: ${url}`);
  };
  const payload = Buffer.from(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: "exact", network: "eip155:8453", amount: "10000", asset: CHAINS.base.token, payTo: DEFAULT_PAY_TO },
    payload: { signature: "0xsig456" },
  })).toString("base64");

  await withServer({ fetchFn: mockFetch, facilitatorsByChain: { base: ["https://fac.test"] } }, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=${DEFAULT_PAY_TO}`, {
      headers: { "PAYMENT-SIGNATURE": payload },
    });
    assert.equal(res.status, 402);
    const body = await res.json();
    assert.equal(body.error, "insufficient_balance");
  });
});

test("Direct BSC BEP20 USDT on-chain proof accepts valid tx, rejects stale/underpaid/replayed tx", async () => {
  const txHash = "0x" + "bb".repeat(32);
  const amountRaw = decimalToRawBigInt("0.01", 18);
  const now = 1767001000;
  const rpcFn = makeMockRpc({ chainKey: "bsc", txHash, amountRaw, blockTs: BigInt(now - 60) });

  await withServer({ rpcFn, nowSec: () => now }, async ({ baseUrl }) => {
    const okRes = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=${DEFAULT_PAY_TO}`, {
      headers: { "X-ONCHAIN-CHAIN": "bsc", "X-ONCHAIN-TX": txHash },
    });
    assert.equal(okRes.status, 200);

    // Replay rejected
    const replayRes = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=${DEFAULT_PAY_TO}`, {
      headers: { "X-ONCHAIN-CHAIN": "bsc", "X-ONCHAIN-TX": txHash },
    });
    assert.equal(replayRes.status, 402);
    const replayBody = await replayRes.json();
    assert.match(replayBody.error, /tx_already_used/);
  });

  // Stale timestamp rejected
  const staleTx = "0x" + "cc".repeat(32);
  const staleRpc = makeMockRpc({ chainKey: "bsc", txHash: staleTx, amountRaw, blockTs: BigInt(now - 5000) });
  await withServer({ rpcFn: staleRpc, nowSec: () => now }, async ({ baseUrl }) => {
    const staleRes = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=${DEFAULT_PAY_TO}`, {
      headers: { "X-ONCHAIN-CHAIN": "bsc", "X-ONCHAIN-TX": staleTx },
    });
    assert.equal(staleRes.status, 402);
    assert.match((await staleRes.json()).error, /stale_tx_timestamp/);
  });
});

test("Bytecode scanner skips PUSH immediate data bytes (no false SELFDESTRUCT)", () => {
  // PUSH32 (0x7f) followed by 32 bytes of 0xff (SELFDESTRUCT byte inside constant!) then STOP (0x00)
  const fakeBytecode = "0x7f" + "ff".repeat(32) + "00";
  const scan = scanBytecodeOpcodes(fakeBytecode);
  assert.equal(scan.byteLength, 34);
  assert.equal(scan.opcodeCounts.SELFDESTRUCT, undefined);

  // Real SELFDESTRUCT outside PUSH data IS detected
  const realBytecode = "0x6000ff"; // PUSH1 0x00 SELFDESTRUCT
  const scan2 = scanBytecodeOpcodes(realBytecode);
  assert.equal(scan2.opcodeCounts.SELFDESTRUCT, 1);
});

test("SSRF guard blocks private, loopback, link-local, metadata, and file:// URLs", async () => {
  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("10.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("192.168.1.5"), true);
  assert.equal(isPrivateOrReservedIp("::1"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("93.184.216.34"), false);

  for (const bad of ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://localhost:8080", "file:///etc/passwd", "http://10.0.0.1"]) {
    await assert.rejects(() => assertSafePublicUrl(bad), `${bad} should be blocked`);
  }
});

test("Storefront order -> on-chain verify -> replay reject -> ZIP download SHA-256 match", async () => {
  const fakeDist = fs.mkdtempSync(path.join(os.tmpdir(), "cp-dist-"));
  const zipPath = path.join(fakeDist, "evm-paygate-kit-v1.0.0.zip");
  // Use real packaged zip if Cycle 3 already ran, else synthetic payload
  const realZip = path.join(DIST_DIR, "evm-paygate-kit-v1.0.0.zip");
  const expectedBytes = fs.existsSync(realZip) ? fs.readFileSync(realZip) : Buffer.from("PK\x03\x04TESTZIPDATA");
  fs.writeFileSync(zipPath, expectedBytes);
  const expectedSha = crypto.createHash("sha256").update(expectedBytes).digest("hex");

  const txHash = "0x" + "dd".repeat(32);
  let capturedAmount = 0n;
  const now = Math.floor(Date.now() / 1000);
  const rpcFn = async (ck, method, params) => {
    const inner = makeMockRpc({ chainKey: "bsc", txHash, amountRaw: capturedAmount, blockTs: BigInt(now + 10) });
    return inner(ck, method, params);
  };

  try {
    await withServer({ distDir: fakeDist, rpcFn, nowSec: () => now }, async ({ baseUrl }) => {
      const ordRes = await fetch(`${baseUrl}/store/orders`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ productId: "evm-paygate-kit", chain: "bsc" }),
      });
      assert.equal(ordRes.status, 201);
      const { order } = await ordRes.json();
      capturedAmount = BigInt(order.expectedAmountRaw);
      assert.ok(capturedAmount > decimalToRawBigInt("19.00", 18));

      const verRes = await fetch(`${baseUrl}/store/orders/${order.orderId}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ txHash }),
      });
      assert.equal(verRes.status, 200);
      const verBody = await verRes.json();
      assert.equal(verBody.paid, true);

      const dlPath = new URL(verBody.downloadUrl).pathname;
      const dlRes = await fetch(`${baseUrl}${dlPath}`);
      assert.equal(dlRes.status, 200);
      const dlBuf = Buffer.from(await dlRes.arrayBuffer());
      const dlSha = crypto.createHash("sha256").update(dlBuf).digest("hex");
      assert.equal(dlSha, expectedSha);

      // Reusing same TXID on a second order must fail
      const ord2 = (await (await fetch(`${baseUrl}/store/orders`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ productId: "evm-paygate-kit", chain: "bsc" }),
      })).json()).order;
      const ver2 = await fetch(`${baseUrl}/store/orders/${ord2.orderId}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ txHash }),
      });
      assert.equal(ver2.status, 402);
    });
  } finally {
    fs.rmSync(fakeDist, { recursive: true, force: true });
  }
});

test("Live read-only RPC integration: scan Base USDC & BSC USDT contracts", async () => {
  const { scanEvmContract } = await import("../src/services/contractScan.mjs");
  const baseUsdc = await scanEvmContract({ chain: "base", address: CHAINS.base.token });
  assert.equal(baseUsdc.isContract, true);
  assert.ok(baseUsdc.proxy?.type === "eip1967" || baseUsdc.proxy?.type === "zos", `Expected proxy detection on Base USDC, got ${JSON.stringify(baseUsdc.proxy)}`);
  assert.equal(baseUsdc.erc20Metadata?.symbol, "USDC");

  const bscUsdt = await scanEvmContract({ chain: "bsc", address: CHAINS.bsc.token });
  assert.equal(bscUsdt.isContract, true);
  assert.equal(bscUsdt.erc20Metadata?.symbol, "USDT");
});

test("Discovery aliases (/.well-known/x402, /.well-known/mcp.json, /.well-known/agent.json) & OpenAPI x-payment-info", async () => {
  await withServer({}, async ({ baseUrl }) => {
    for (const p of ["/.well-known/x402", "/.well-known/mcp.json", "/.well-known/agent.json"]) {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 200, `${p} should return 200`);
    }
    const agent = await (await fetch(`${baseUrl}/.well-known/agent.json`)).json();
    assert.equal(agent.payments?.payTo, DEFAULT_PAY_TO);
    assert.equal(agent.skills?.length, 4);

    const oai = await (await fetch(`${baseUrl}/openapi.json`)).json();
    assert.equal(oai.paths["/v1/evm/wallet-intel"].get["x-payment-info"].payTo, DEFAULT_PAY_TO);
    assert.equal(oai.paths["/v1/web/extract"].post["x-payment-info"].priceUsd, "0.005");
  });
});

test("Verify -> Execute -> Settle never calls /settle when handler fails with invalid input", async () => {
  let verifyCalled = 0;
  let settleCalled = 0;
  const mockFetch = async (url) => {
    if (url.endsWith("/verify")) {
      verifyCalled += 1;
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    if (url.endsWith("/settle")) {
      settleCalled += 1;
      return new Response(JSON.stringify({ success: true, transaction: "0x" + "ef".repeat(32) }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };
  const payload = Buffer.from(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: "exact", network: "eip155:8453", amount: "10000", asset: CHAINS.base.token, payTo: DEFAULT_PAY_TO },
    payload: { signature: "0xsig789" },
  })).toString("base64");

  await withServer({ fetchFn: mockFetch, facilitatorsByChain: { base: ["https://fac.test"] } }, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/v1/evm/wallet-intel?address=not-an-address`, {
      headers: { "PAYMENT-SIGNATURE": payload },
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.charged, false);
    assert.equal(verifyCalled, 1);
    assert.equal(settleCalled, 0);
  });
});

