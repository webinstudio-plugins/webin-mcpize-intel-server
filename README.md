# Webin Studio Intelligence MCP Server (`webin-mcpize-intel-server` v2.10.0)

[![CI](https://github.com/webinstudio-plugins/webin-mcpize-intel-server/actions/workflows/ci.yml/badge.svg)](https://github.com/webinstudio-plugins/webin-mcpize-intel-server/actions/workflows/ci.yml)
[![MCP Protocol](https://img.shields.io/badge/MCP-Streamable%20HTTP%202025--11--25-blue)](https://modelcontextprotocol.io/)
[![Version](https://img.shields.io/badge/version-2.10.0-emerald)](server.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**28 Grade-A, zero-API-key MCP tools** (2 free + 26 paid) powering **48 real-time intelligence, SEC EDGAR 13F QoQ diff & Form 4 C-suite buys, SecurityHeaders.com drop-in & 20-URL CI batch, Cloud/AI/SaaS outage radar & LLM failover, atomic `<2ms` LLM guardrail, schema-driven structured web extraction, DeFi/onchain, OSV vulnerability, and B2B market research capabilities** — built for **MCPize** dual-rail monetization on Google Cloud Run.

Published by **Webin Studio** (`웹인스튜디오`, Business Reg. `145-65-00656`).

---

## Multi-Rail Pricing & Starter Kits (`v2.10.0`)

| Rail | Plans / Pricing | Ideal For | Link |
| :--- | :--- | :--- | :--- |
| **MCPize Stripe Subscriptions** | **Free `$0`** (`50 req/mo`) · **Pro `$9/mo`** · **Team `$29/mo`** · **Scale `$79/mo`** | Claude Desktop, Cursor, VS Code, Windsurf & team seats | [MCPize Storefront](https://mcpize.com/mcp/webin-intelligence-security-suite) |
| **Base Mainnet USDC (`x402`)** | **`$0.01–$0.04` USDC/call** on Base (`eip155:8453`), zero accounts or keys | Autonomous AI agents paying per call (`0xBCb931F98F736BDa1896644D34Be817CDDE63887`) | [x402 Gateway](https://webinstudio-x402-mcp-gateway.thenthenthen.workers.dev/) |
| **Polar `$19/mo` REST Pro API Key** | **`$19/mo`** flat card subscription (`X-Webin-Api-Key: WEBIN_API_...`) across all 13 gateways / 122 REST APIs | Backend microservices, CI pipelines & high-throughput REST callers | [Polar Pro Checkout](https://buy.polar.sh/polar_cl_97McTbxJFyqKeW2kDPBGeaOxA2OtVDEKLjIZ00KV52K) |
| **1-Click Integration Templates** | Open-source MIT starter kits (Claude, Cursor, VS Code, LangGraph, CrewAI, OpenAI Agents SDK) | Copy-paste setup in `<60 seconds` | [`webin-mcp-starter-kits`](https://github.com/webinstudio-plugins/webin-mcp-starter-kits) |

- **Zero Double-Charging:** Billing is enforced exclusively at the MCPize Gateway before forwarding `POST /mcp` (`tools/call`) to this server. All 28 tools execute directly inside Node 20+ using keyless local guardrails, our `#6` SEC EDGAR / `#15` Web ASM / `#17` Cloud Status Edge Gateways, and public upstream APIs (`$0/mo` external key overhead).
- **Try Free First:** `list_gateway_capabilities` and `webin_free_sample` are **FREE** (omitted from `pricing.tools` in `mcpize.yaml`) so anyone can inspect the full 48-capability schema catalog and live dataset samples before spending a cent.

---

## What's New in `v2.10.0` (`#6` SEC EDGAR v1.1.0 & `#15` SecurityHeaders.com Drop-In v1.1.0)

1. **`sec_13f_qoq_diff` (`$0.025 USDC` or Subscription):** CUSIP-deduplicated Form 13F-HR quarter-over-quarter institutional portfolio diff backed by Cloudflare D1 snapshot caching (`newPositions`, `exitedPositions`, `increasedPositions`, `decreasedPositions`, `sharesDelta`, `pctChange`, `valueDeltaUsd`) for Berkshire Hathaway (`0001067983`), 30+ legendary hedge fund managers, or any 10-digit SEC CIK.
2. **`sec_form4_insider_buys` (`$0.02 USDC` or Subscription):** Zero-noise C-suite & Director open-market Form 4 stock purchases strictly filtered to `transactionCode=P >= $250,000 USD` (D1-cached + live XML parsing).
3. **`security_headers_compat` (`$0.01 USDC` or Subscription):** April 2026 SecurityHeaders.com sunset drop-in replacement grading all 6 canonical headers + leak checks (`A+`–`F`) with copy-paste Nginx, Cloudflare Workers, Vercel (`vercel.json`), and Next.js (`next.config.js`) fixes.
4. **`security_headers_batch` (`$0.025 USDC` or Subscription):** CI/CD batch HTTP security headers grader auditing up to 20 URLs in parallel with configurable `minGrade` (`ciPassed`).

---

## What's New in `v2.9.0` (`#17` Cloud/AI/SaaS Outage Radar & AI Failover)

1. **`webin_ai_llm_failover_check` (Real-Time AI & LLM Failover Router):** Probes OpenAI, Anthropic, Cloudflare, GitHub, Stripe, Vercel, and Supabase live status feeds via our `#17` Cloud Status Edge Gateway and returns a deterministic `routingVerdict` (`ALL_PRIMARY_HEALTHY` | `FAILOVER_RECOMMENDED` | `MULTI_VENDOR_DEGRADED`), `recommendedLlmProvider` (`anthropic` or `openai`), `fallbackLlmProvider`, degraded vendor summaries, and machine-actionable failover advice.
2. **`webin_cloud_stack_health` (Custom Multi-Vendor Stack Health & Blast Radius):** Evaluates any custom comma-separated stack of 1–10 vendors (across 20 tier-1 Cloud/AI/DevOps/Payment/Database providers) in one call, returning `availabilityScore` (`0–100`), `blastRadiusTier` (`GREEN` | `AMBER` | `RED`), active incidents, and ready-to-send Slack & PagerDuty alert summaries.
3. **`webin_global_internet_outages` (Georgia Tech IODA v2 + 20-Vendor Live Incidents):** Combines official Georgia Tech IODA API v2 BGP/darknet/probing global internet outage alerts (`globalStabilityTier`, affected countries & ASNs, drop percentages) with our live 20-vendor Cloud/AI/SaaS active incidents feed sorted by severity.

---

## All 24 Grade-A MCP Tools (44 Capabilities)

### Free Discovery & Live Previews (2 Tools — `$0.00`)

| Tool | Latency | Description |
| :--- | :--- | :--- |
| `list_gateway_capabilities` | `<1ms` | Structured discovery catalog of all 24 MCP tools, 44 capabilities, pricing, and JSON input schemas. |
| `webin_free_sample` | Live / Cached | Capped live sample preview across all 44 dataset slugs (`ai-llm-failover`, `cloud-stack-health`, `global-internet-outages`, `guardrail-batch`, `structured-web-extract`, `osv-vuln-lookup`, etc.). |

### Flagship `v2.9.0` Cloud/AI Outage Radar & LLM Failover (3 Tools — `$0.01 USDC` or Subscription)

| Tool | Latency | Description |
| :--- | :--- | :--- |
| `webin_ai_llm_failover_check` | Live API | Live OpenAI, Anthropic, Cloudflare, GitHub, Stripe, Vercel & Supabase health with instant `recommendedLlmProvider` failover routing. |
| `webin_cloud_stack_health` | Live API | Custom 1–10 vendor Cloud/AI/SaaS stack health score (`0–100`), `GREEN`/`AMBER`/`RED` blast radius, active incidents & Slack/PagerDuty alert summaries. |
| `webin_global_internet_outages` | Live API | Georgia Tech IODA API v2 BGP/ASN global internet disruption radar + 20-vendor live Cloud/AI/SaaS active incidents feed. |

### Flagship `v2.8.0` High-Demand Guardrail & Web Extract Tools (2 Tools — `$0.01 USDC` or Subscription)

| Tool | Latency | Description |
| :--- | :--- | :--- |
| `webin_llm_guardrail_batch` | `<2ms` | Atomic LLM firewall: Prompt Injection + Unicode Tag Block decoder + 38+ secrets/PII redactor + inline URL SSRF/phishing guard + optional SQL read-only lint in one call. |
| `webin_structured_web_extract` | Live HTTP | SSRF-guarded schema-driven webpage JSON extractor: typed HTML tables, detected prices, JSON-LD, OpenGraph, emails/socials, semantic or `css:` requested fields & Markdown excerpt. |

### Edge Security & LLM Guardrails (6 Tools — `$0.01 USDC` or Subscription)

| Tool | Latency | Description |
| :--- | :--- | :--- |
| `prompt_injection_unicode_firewall` | `<1ms` | Detects prompt overrides, Trojan Source BiDi controls, and decodes invisible Unicode Tag Block smuggling (`U+E0000–U+E007F`). |
| `url_phishing_ssrf_safety_check` | `<1ms` | Static SSRF, private/metadata IPv4/IPv6, octal/hex IP obfuscation, IDN homograph, and phishing URL check. |
| `llm_json_repair_and_validate` | `<1ms` | Strips fences/prose/comments, repairs trailing commas/single quotes/Python literals/unclosed brackets, and validates `requiredKeys`. |
| `pii_secret_redactor` | `<1ms` | Detects & redacts 38+ API keys/secrets (OpenAI, Anthropic, AWS, GitHub, Stripe, PEM, JWT), Luhn cards, emails, phones, SSN & KR-RRN. |
| `sql_and_jwt_security_guard` | `<1ms` | Dual-mode guard: Text-to-SQL read-only safety linter (`mode="sql"`) and offline JWT vulnerability auditor (`mode="jwt"`). |
| `mcp_and_regex_security_audit` | `<1ms` | 3-mode auditor: `mcp.json`/`AGENTS.md` security & token cost (`mcp_config`), ReDoS AST analysis (`regex_redos`), and manifest audit (`dependencies`). |

### Live Web, DevOps & Supply-Chain Audits (4 Tools — `$0.01 USDC` or Subscription)

| Tool | Latency | Description |
| :--- | :--- | :--- |
| `url_to_clean_markdown` | Live HTTP | SSRF-safe webpage fetch converting public URLs to clean agent-ready Markdown with metadata & deduplicated links. |
| `domain_dns_email_security_audit` | Live DoH | Cloudflare DoH DNS (A/AAAA/MX/SPF/DMARC/CAA/DNSSEC) + live HTTPS security headers with 0–100 score. |
| `github_repo_due_diligence` | Live API | Live GitHub repo stars, forks, license, latest release, activity signals, and supply-chain notes. |
| `package_osv_risk_brief` | Live API | Google OSV.dev CVE/GHSA lookup + npm/PyPI registry enrichment with minimum safe fixed version. |

### Multi-Mode Live Intelligence Routers (4 Tools — `$0.01 USDC` or Subscription)

| Tool | Modes Included |
| :--- | :--- |
| `realtime_market_onchain_intel` | `token_risk` (DexScreener + GoPlus), `evm_gas` (Base/ETH/ARB RPC), `funding_pulse` (Hyperliquid + OKX), `crypto_news` (RSS + sentiment), `fx_stablecoin` (160+ FX + DefiLlama pegs) |
| `live_web_verify_and_lookup` | `email_verify` (RFC 5322 + DoH MX/SPF/DMARC), `weather_alerts` (Open-Meteo + NWS), `domain_rdap` (IANA RDAP WHOIS), `sec_ofac` (SEC EDGAR EFTS + OFAC indicators) |
| `webin_defi_prediction_intel` | `prediction_odds` (Polymarket + Kalshi v2 + Manifold cross-platform arb), `defi_yield` (DefiLlama yields & TVL), `solana_wallet` (Solana Mainnet RPC), `ens_basename` (.eth & .base.eth L2), `evm_tx_decode` (Base/ETH/ARB tx & ERC-20 logs) |
| `webin_research_osv_infra_intel` | `web_batch_extract` (parallel 1–5 URLs), `tech_research` (HN + arXiv + Wikipedia), `osv_vuln` (Google OSV CVEs), `ip_asn_intel` (RIPEstat + ipwho.is ASN/bogon/cloud), `github_releases` (release cadence & breaking changes) |

### Premium B2B & Market Intelligence (3 Tools — `$0.02–$0.04 USDC` or Subscription)

| Tool | Price (x402) | Description |
| :--- | :--- | :--- |
| `ai_model_mcp_security_intel` | `$0.02` | 450+ live OpenRouter LLM $/1M token prices, Official MCP Registry telemetry, HuggingFace trending models & ecosystem OSV advisories. |
| `saas_pricing_changelog_monitor` | `$0.03` | Structured SaaS pricing tiers, monthly/annual unit prices, feature matrices, changelogs & SHA-256 drift diffing. |
| `kr_corporate_public_signals` | `$0.04` | Bilingual (EN/KO) South Korea KRX/KOSCOM disclosures, 4-year financials, valuation ratios, 2,700+ KRX directory & KOSPI/KOSDAQ/OpenDART signals. |

---

## Endpoints

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/health` | `GET` | Cloud Run / MCPize health check (`{ status: "ok", service: "webin-mcpize-intel-server", version: "2.9.0", tools: 24 }`) |
| `/mcp` | `POST` | MCP Streamable HTTP JSON-RPC 2.0 (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, batch) |
| `/mcp` | `GET` | Server discovery JSON (or SSE stream when `Accept: text/event-stream`) |
| `/mcp` | `DELETE` | Graceful `Mcp-Session-Id` session cleanup |
| `/` | `GET` | Service metadata & dual-rail billing overview |

---

## Quick Start (Local Development)

```bash
npm ci
npm run build
npm start
```

The server listens on `http://0.0.0.0:${PORT:-8080}`.

### Run Tests & Pre-Deploy Validation

```bash
npm test
npx -y mcpize doctor --manifest
npx -y mcpize doctor --dockerfile
```

### Deploy to MCPize

```bash
npx -y mcpize login
npx -y mcpize deploy
```

---

## Architecture Highlights

- **Single runtime dependency (`cheerio`)** — ultra-fast cold starts on Google Cloud Run (`node:22-alpine`, non-root `USER node`).
- **Bounded in-memory LRU/TTL cache** (`src/engine/ttl_cache.js`) — speeds up repeat queries without Redis or Cloudflare Workers globals.
- **Stateless-safe MCP Streamable HTTP** — supports `Mcp-Session-Id` tracking AND direct stateless `tools/list` / `tools/call` across Cloud Run autoscaling instances.
- **Strict SSRF protection** — blocks loopback, RFC1918 private networks, link-local/cloud metadata (`169.254.169.254`), and unsafe URL schemes across all outbound web fetchers.

---

## Publisher & Support

- **Publisher:** Webin Studio (`웹인스튜디오`, `145-65-00656`)
- **MCPize Storefront:** https://mcpize.com/mcp/webin-intelligence-security-suite
- **1-Click Starter Kits:** https://github.com/webinstudio-plugins/webin-mcp-starter-kits
- **Homepage:** https://webinstudio-plugins.github.io/webin-studio-products/
- **Support:** support@webinstudio.co.kr
- **Base Mainnet USDC Payout Wallet (EIP-55):** `0xBCb931F98F736BDa1896644D34Be817CDDE63887`
