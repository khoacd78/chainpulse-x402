const base = (process.env.SMOKE_URL || "http://127.0.0.1:8787").replace(/\/+$/, "");

async function check(name, url, expectedStatus, fn) {
  const res = await fetch(url);
  if (res.status !== expectedStatus) {
    throw new Error(`${name}: expected HTTP ${expectedStatus}, got ${res.status}`);
  }
  if (fn) await fn(res);
  console.log(`PASS ${name} (HTTP ${res.status})`);
}

await check("health", `${base}/health`, 200, async (r) => {
  const j = await r.json();
  if (!j.ok) throw new Error("health not ok");
});
await check("landing", `${base}/`, 200);
await check("llms.txt", `${base}/llms.txt`, 200);
await check("x402.json", `${base}/.well-known/x402.json`, 200);
await check("openapi.json", `${base}/openapi.json`, 200);
await check("mcp.json", `${base}/mcp.json`, 200);
await check("store/products", `${base}/store/products`, 200);
await check("x402 challenge", `${base}/v1/evm/wallet-intel?address=0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4`, 402, async (r) => {
  const hdr = r.headers.get("payment-required");
  if (!hdr) throw new Error("Missing PAYMENT-REQUIRED header");
  const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
  if (decoded.x402Version !== 2) throw new Error("Expected x402Version=2");
});
await check("demo contract-scan", `${base}/v1/demo/contract-scan`, 200);
console.log("ALL SMOKE CHECKS PASSED");
