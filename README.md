# ChainPulse x402 API (v1.2.0)

Pay-per-call **x402 v2 / v1** EVM intelligence, gas fee oracle, transaction decoder, smart contract static security scanning, domain/TLS auditing, SEO/AI-readiness checks, and SSRF-hardened web extraction API + **Remote MCP Server** for AI agents — with **zero API keys**, **0% platform fees**, and **non-charging failure semantics** (`Verify → Execute → Settle`).

- **Live API & Storefront:** https://chainpulse-x402-rbxmgjuzqq-de.a.run.app
- **Remote MCP Server (Streamable HTTP):** `https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/mcp`
- **SEO & AI-Readiness Score:** **`100 / 100` (Grade A)**
- **Market402 Spec Compliance:** **`11 / 11` (`spec_compliant`)**
- **Accepted Payments:** Native **USDC** via x402 (`Base`, `Polygon`, `Arbitrum One`) + direct on-chain proof rail (`BNB Smart Chain USDT BEP20`)
- **Receive Address (`PAY_TO`):** `0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4`

## Verified Live Directory Listings

- **x402scan:** https://www.x402scan.com/server/15f58eac-57c8-4b0c-9755-409725a41323
- **HIVE402 (`hive402.scriptmasterlabs.com`):** Verified live (0% fee, direct settlement)
- **Agent402 (`agent402.tools`):** Listed live (`routable: true`, `health: 1`)
- **x402dash (`api.x402dash.com`):** Verified live
- **Market402 (`market402.com`):** Queued (`11/11 spec_compliant`)
- **402 Index (`402index.io`):** Registered (pending review)
- **PayAPI Market (`payapi.market`):** Submitted (pending review)

---

## Paid x402 Endpoints (7 Tools)

| Method | Endpoint | Price (USD) | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/evm/wallet-intel?address=0x...` | `$0.01` | Multi-chain EVM wallet inspector across BSC, Base, Polygon, and Arbitrum (native, USDT/USDC balances, tx counts, EOA/contract check). |
| `GET` | `/v1/evm/contract-scan?chain=base&address=0x...` | `$0.02` | PUSH-aware EVM bytecode static security scanner (EIP-1967, ZeppelinOS `FiatTokenProxy`, EIP-1167 proxy detection, ERC-20 control selector heuristics, 0–100 risk score). |
| `GET` | `/v1/evm/gas-oracle?chains=bsc,base,polygon,arbitrum` | `$0.005` | Live EIP-1559/legacy gas prices & USD fee estimates (native transfer, ERC-20 transfer, DEX swap) with cheapest-chain recommendation. |
| `GET` | `/v1/evm/tx-intel?chain=base&tx=0x...` | `$0.01` | Live EVM transaction receipt decoder returning status, confirmations, gas fee paid, and decoded ERC-20 `Transfer` & `Approval` events. |
| `GET` | `/v1/security/domain-audit?domain=example.com` | `$0.01` | Live DNS, SPF, DMARC, TLS certificate expiry/SANs, and HTTPS security header audit with weighted 0–100 score and A–F grade. |
| `GET / POST` | `/v1/web/extract?url=https://example.com` | `$0.005` | SSRF-hardened webpage to clean Markdown & structured metadata extractor (title, description, OpenGraph, JSON-LD, headings, links) built for AI agents. |
| `GET` | `/v1/web/seo-audit?url=https://example.com` | `$0.005` | Live SEO & AI-readiness auditor checking HTTPS, title, meta description, canonical, H1, OpenGraph, JSON-LD, `robots.txt`, `sitemap.xml`, and `llms.txt` (0–100 score). |

### Free Demo Endpoints (No Payment Required)

- `GET /v1/demo/wallet-intel`
- `GET /v1/demo/contract-scan`
- `GET /v1/demo/gas-oracle`
- `GET /v1/demo/domain-audit`

### Remote MCP Server (`POST /mcp`)

Supports MCP `2025-11-25` Streamable HTTP JSON-RPC (`initialize`, `ping`, `tools/list`, `tools/call`):
- **3 Free Live Demo Tools:** `chainpulse_demo_wallet_intel`, `chainpulse_demo_contract_scan`, `chainpulse_demo_gas_oracle`
- **7 Paid x402 Tools:** `evm_wallet_intel`, `evm_contract_scan`, `evm_gas_oracle`, `evm_tx_intel`, `domain_security_audit`, `web_extract_markdown`, `web_seo_audit` (returns exact HTTP 402 x402 v2 payment handoff)
- **Official MCP Registry manifest:** [`server.json`](./server.json) (`io.github.khoacd78/chainpulse-x402`)

### Verify → Execute → Settle Guarantee

Paid routes verify the payment authorization first, execute the request handler second, and **only call facilitator `/settle` after execution succeeds**. Invalid inputs (`400`) or upstream errors (`502`) return `charged: false` — callers are never billed for failed calls.

---

## Agent & Protocol Discovery

| File | URL |
| --- | --- |
| `llms.txt` | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/llms.txt |
| x402 Discovery | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/.well-known/x402 |
| Agent Card | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/.well-known/agent.json |
| AI Catalog | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/.well-known/ai-catalog.json |
| MCP Manifest | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/.well-known/mcp.json |
| OpenAPI 3.1 (`x-payment-info`) | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/openapi.json |
| `robots.txt` / `sitemap.xml` | `/robots.txt` · `/sitemap.xml` |

Supported keyless x402 facilitator failover chain: `facilitator.payai.network` → `x402.dexter.cash` → `facilitator.ultravioletadao.xyz` (plus `x402.polygon.technology` on Polygon).

---

## Quick `curl` Examples

```bash
# Inspect live x402 v2 payment challenge (HTTP 402 + PAYMENT-REQUIRED header)
curl -i "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/v1/evm/gas-oracle?chains=bsc,base,polygon,arbitrum"

# List MCP tools over Streamable HTTP
curl -s -X POST "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# Free live multi-chain gas oracle demo
curl -s "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/v1/demo/gas-oracle"
```

---

## Run Locally

Requires **Node.js 22+**.

```bash
cp .env.example .env
npm install
npm test
npm start
```

> **Persistence note:** `firebase-admin` is optional at runtime. Without a `firebase-applet-config.json` file, `src/store.mjs` automatically uses local atomic JSON persistence (`DATA_DIR/state.json`) with zero external database setup.

---

## Commercial Digital Kits

Pre-packaged toolkits are available on the live storefront (https://chainpulse-x402-rbxmgjuzqq-de.a.run.app), payable directly on-chain in **BEP20 USDT** or **Base / Polygon / Arbitrum USDC** with instant verified download:

1. **MCP + x402 Launch Kit v1.0.0** — **`$9.00`** (best starter!)
   - Drop-in Node.js 22 x402 v2 + Streamable HTTP Remote MCP (`/mcp`) template, standalone `x402_quality_audit.py` grader (`100/100`), 5-directory submitter CLI, and Official MCP Registry `server.json` template.
2. **DeFi & EVM Security Ops Pack v1.0.0** — **`$15.00`**
3. **EVM PayGate & x402 Starter Kit v1.0.0** — **`$19.00`**
4. **Complete ChainPulse Builder Bundle (All 3 Kits)** — **`$29.00`** *(save `$14` vs `$43` separately)*

---

## License

MIT


## v1.2.0 Update
- Added **`POST / GET /v1/evm/eip712-audit`** (`$0.005` via x402) + free `/v1/demo/eip712-audit` & MCP tools (`evm_eip712_audit`, `chainpulse_demo_eip712_audit`) for pre-sign Permit / Permit2 / Seaport / EIP-3009 phishing & drain risk auditing with live on-chain bytecode EOA spender checks.
- Competitive repricing: `$0.002` (`gas-oracle`, `web/extract`, `seo-audit`), `$0.005` (`wallet-intel`, `eip712-audit`, `tx-intel`, `domain-audit`), `$0.01` (`contract-scan`).
