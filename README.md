# ChainPulse x402 API

Pay-per-call **x402 v2 / v1** EVM wallet intelligence, smart contract security scanning, domain/TLS auditing, and SSRF-hardened web extraction API for AI agents — with **zero API keys**, **0% platform fees**, and **non-charging failure semantics** (`Verify → Execute → Settle`).

- **Live API & Storefront:** https://chainpulse-x402-rbxmgjuzqq-de.a.run.app
- **Verified x402scan Listing (4/4 Resources):** https://www.x402scan.com/server/15f58eac-57c8-4b0c-9755-409725a41323
- **Accepted Payments:** Native **USDC** via x402 (`Base`, `Polygon`, `Arbitrum One`) + direct on-chain proof rail (`BNB Smart Chain USDT BEP20`)
- **Receive Address (`PAY_TO`):** `0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4`

---

## Paid x402 Endpoints

| Method | Endpoint | Price (USD) | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/evm/wallet-intel?address=0x...` | `$0.01` | Multi-chain EVM wallet inspector across BSC, Base, Polygon, and Arbitrum (native, USDT/USDC balances, tx counts, EOA/contract check). |
| `GET` | `/v1/evm/contract-scan?chain=base&address=0x...` | `$0.02` | PUSH-aware EVM bytecode static security scanner (EIP-1967, ZeppelinOS `FiatTokenProxy`, EIP-1167 proxy detection, ERC-20 control selector heuristics, 0–100 risk score). |
| `GET` | `/v1/security/domain-audit?domain=example.com` | `$0.01` | Live DNS, SPF, DMARC, TLS certificate expiry/SANs, and HTTPS security header audit with weighted 0–100 score and A–F grade. |
| `POST` | `/v1/web/extract` (`{"url":"https://..."}`) | `$0.005` | SSRF-hardened webpage to clean Markdown & structured metadata extractor (title, description, OpenGraph, JSON-LD, headings, links) built for AI agents. |

### Free Demo Endpoints (No Payment Required)

- `GET /v1/demo/wallet-intel`
- `GET /v1/demo/contract-scan`
- `GET /v1/demo/domain-audit`

### Verify → Execute → Settle Guarantee

Paid routes verify the payment authorization first, execute the request handler second, and **only call facilitator `/settle` after execution succeeds**. Invalid inputs (`400`) or upstream errors (`502`) return `charged: false` — callers are never billed for failed calls.

---

## Agent & Protocol Discovery

| File | URL |
| --- | --- |
| `llms.txt` | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/llms.txt |
| x402 Discovery | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/.well-known/x402 |
| Agent Card | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/.well-known/agent.json |
| MCP Manifest | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/.well-known/mcp.json |
| OpenAPI 3.1 (`x-payment-info`) | https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/openapi.json |

Supported keyless x402 facilitator failover chain: `facilitator.payai.network` → `x402.dexter.cash` → `facilitator.ultravioletadao.xyz` (plus `x402.polygon.technology` on Polygon).

---

## Quick `curl` Examples

```bash
# Inspect live x402 v2 payment challenge (HTTP 402 + PAYMENT-REQUIRED header)
curl -i "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/v1/evm/wallet-intel?address=0x5Bf0462170DC71b134a975510E41B230E5Cbb3F4"

# Run free demo endpoints
curl -s "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/v1/demo/wallet-intel"
curl -s "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/v1/demo/contract-scan"
curl -s "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/v1/demo/domain-audit"

# Live health and public metrics
curl -s "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/health"
curl -s "https://chainpulse-x402-rbxmgjuzqq-de.a.run.app/metrics"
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

Deployment manifests for **Render** (`render.yaml`), **Railway** (`railway.json`), and **Fly.io** (`fly.toml`) are included.

---

## Commercial Digital Kits

Pre-packaged toolkits are available on the live storefront (https://chainpulse-x402-rbxmgjuzqq-de.a.run.app), payable directly on-chain in **BEP20 USDT** or **Base / Polygon / Arbitrum USDC** with instant verified download:

1. **EVM PayGate & x402 Starter Kit v1.0.0** — **`$19.00`**
   - Zero-dependency Node.js 22 & Python 3.12 ERC-20 transfer verification + x402 middleware libraries, runnable checkout server, embeddable dark-mode widget, and Docker/Render blueprints.
2. **DeFi & EVM Security Ops Pack v1.0.0** — **`$15.00`**
   - Standalone Python 3.12 EVM audit CLI (Markdown/JSON/CSV), multi-chain treasury threshold watcher with Discord/Telegram/Slack webhook payloads, due diligence checklist, n8n workflow JSON, and GitHub Action monitor template.

---

## License

MIT
