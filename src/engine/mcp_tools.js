import { monitorSaasTargets } from './actors/saas_pricing.js';
import { collectKoreaCorporateSignals } from './actors/kr_corporate.js';
import { collectAiModelMcpSecurityIntel } from './actors/ai_mcp_intel.js';
import {
  analyzeGithubRepoDueDiligence,
  auditDomainDnsEmailSecurity,
  checkUrlPhishingSsrfSafety,
  convertUrlToCleanMarkdown,
  generatePackageOsvRiskBrief,
  repairAndValidateLlmJson,
  scanPromptInjectionUnicode,
} from './utilities.js';
import {
  auditDependencyManifest,
  auditJwtToken,
  auditMcpConfig,
  auditRegexRedos,
  lintSqlSafety,
  redactPiiAndSecrets,
} from './analyzers_v24.js';
import {
  analyzeTokenRiskVerdict,
  getCryptoFundingPulse,
  getCryptoNewsDigest,
  getEvmWalletGasIntel,
  getFxStablecoinRates,
  getWeatherAlerts,
  lookupDomainWhoisRdap,
  screenSecOfacCompliance,
  verifyEmailDeliverability,
} from './realtime_v25.js';
import {
  analyzeIpAsnThreatIntel,
  decodeEvmTxReceipt,
  extractWebBatch,
  getDefiYieldTvl,
  getGithubReleasePulse,
  getPredictionMarketOdds,
  getSolanaWalletIntel,
  lookupOsvVulnerabilities,
  resolveEnsBasename,
  searchTechResearch,
} from './intel_v26.js';
import {
  extractStructuredWeb,
  runGuardrailBatch,
} from './painkillers_v28.js';
import {
  DEFAULT_CLOUD_STACK_VENDORS,
  SUPPORTED_CLOUD_VENDORS,
  SUPPORTED_INCIDENT_CATEGORIES,
  SUPPORTED_IODA_ENTITY_TYPES,
  checkAiLlmFailover,
  checkCloudStackHealth,
  checkGlobalInternetOutages,
} from './cloud_status_v29.js';
import {
  VALID_SECURITY_GRADES,
  checkSecurityHeadersBatch,
  checkSecurityHeadersCompat,
  getSec13FQoqDiff,
  getSecForm4InsiderBuys,
} from './sec_asm_v210.js';
import {
  PREVIEW_DATASET_MAP,
  executeFreePreview,
  normalizePreviewDataset,
} from './preview.js';
import {
  CAPABILITY_CATALOG,
  HOMEPAGE_URL,
  MCPIZE_PAID_TOOLS,
  PUBLISHER_FULL,
  PUBLISHER_NAME,
  REPO_URL,
  SERVER_NAME,
  SERVER_VERSION,
  SUPPORT_EMAIL,
  getMcpizeBillingInfo,
} from './pricing_catalog.js';

export const MCP_PROTOCOL_VERSION = '2025-11-25';
export const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
]);

export const FREE_PREVIEW_MCP_TOOL = 'webin_free_sample';
export const CATALOG_CAPABILITIES_MCP_TOOL = 'list_gateway_capabilities';

export const MCP_SERVER_INSTRUCTIONS = [
  `Webin Studio Intelligence MCP Server (${SERVER_NAME} v${SERVER_VERSION}) exposes 28 Grade-A read-only MCP tools (2 FREE + 26 paid) covering 48 real-time intelligence, SEC EDGAR 13F QoQ diff & Form 4 C-suite buys, SecurityHeaders.com drop-in & 20-URL CI batch, Cloud/AI outage radar & LLM failover, atomic LLM guardrail, structured web extraction, DeFi/onchain, verification, and B2B research capabilities — zero external API keys required.`,
  '1) FREE TOOLS: Call `list_gateway_capabilities` for the full 48-capability catalog, MCPize dual-rail pricing (Stripe Free $0 / Pro $9 / Team $29 / Scale $79 + Base Mainnet USDC x402), and input schemas. Call `webin_free_sample` to inspect a capped live preview of any of the 48 datasets before invoking paid tools.',
  '2) v2.10.0 SEC EDGAR & SECURITYHEADERS.COM DROP-IN TOOLS ($0.01-$0.025 USDC or subscription): `sec_13f_qoq_diff` (CUSIP-deduped Form 13F-HR QoQ institutional diff, D1-cached), `sec_form4_insider_buys` (high-signal C-suite Form 4 Code P open-market buys >= $250k, D1-cached), `security_headers_compat` (April 2026 SecurityHeaders.com sunset drop-in + Nginx/CF/Vercel/Next.js fixes), and `security_headers_batch` (20-URL parallel CI/CD headers gate).',
  '3) v2.9.0 CLOUD/AI OUTAGE RADAR & LLM FAILOVER TOOLS ($0.01 USDC or subscription): `webin_ai_llm_failover_check` (live OpenAI, Anthropic, Cloudflare, GitHub, Stripe, Vercel & Supabase health with instant `recommendedLlmProvider` failover routing), `webin_cloud_stack_health` (custom 1-10 vendor stack availability score 0-100, GREEN/AMBER/RED blast radius & Slack/PagerDuty alert summaries across tier-1 providers), and `webin_global_internet_outages` (Georgia Tech IODA API v2 BGP/ASN global internet disruption radar + live vendor incidents feed).',
  '4) v2.8.0 FLAGSHIP GUARDRAIL & WEB EXTRACT TOOLS ($0.01 USDC or subscription): `webin_llm_guardrail_batch` (<2ms atomic firewall combining prompt injection, Unicode Tag Block decoding, 38+ secrets/PII redaction, inline URL SSRF/phishing, and SQL read-only lint in one call) and `webin_structured_web_extract` (SSRF-safe schema-driven webpage JSON extractor returning typed HTML tables, prices, JSON-LD, OpenGraph, contacts, semantic/CSS fields & clean Markdown).',
  '5) EDGE SECURITY GUARDRAILS (<1ms local CPU, zero outbound network, $0.01 USDC or included in subscription): `prompt_injection_unicode_firewall`, `url_phishing_ssrf_safety_check`, `llm_json_repair_and_validate`, `pii_secret_redactor`, `sql_and_jwt_security_guard` (mode="sql"|"jwt"), and `mcp_and_regex_security_audit` (mode="mcp_config"|"regex_redos"|"dependencies").',
  '6) LIVE WEB, DEVOPS & SECURITY AUDITS ($0.01 USDC or subscription): `url_to_clean_markdown`, `domain_dns_email_security_audit`, `github_repo_due_diligence`, and `package_osv_risk_brief`.',
  '7) MULTI-MODE LIVE INTELLIGENCE ROUTERS ($0.01 USDC or subscription): `realtime_market_onchain_intel` (token_risk, evm_gas, funding_pulse, crypto_news, fx_stablecoin), `live_web_verify_and_lookup` (email_verify, weather_alerts, domain_rdap, sec_ofac), `webin_defi_prediction_intel` (prediction_odds, defi_yield, solana_wallet, ens_basename, evm_tx_decode), and `webin_research_osv_infra_intel` (web_batch_extract, tech_research, osv_vuln, ip_asn_intel, github_releases).',
  '8) PREMIUM B2B & MARKET INTELLIGENCE ($0.02-$0.04 USDC or subscription): `ai_model_mcp_security_intel` ($0.02), `saas_pricing_changelog_monitor` ($0.03), and `kr_corporate_public_signals` ($0.04).',
].join('\n');

const ALL_PREVIEW_DATASETS = [
  'sec-13f-qoq-diff',
  'sec-form4-insider-buys',
  'security-headers-compat',
  'security-headers-batch',
  'ai-llm-failover',
  'cloud-stack-health',
  'global-internet-outages',
  'guardrail-batch',
  'structured-web-extract',
  'web-batch-extract',
  'prediction-market-odds',
  'defi-yield-tvl',
  'solana-wallet-intel',
  'tech-research-search',
  'osv-vuln-lookup',
  'ip-asn-threat-intel',
  'ens-basename-resolve',
  'evm-tx-receipt-decode',
  'github-release-pulse',
  'token-risk-verdict',
  'email-verify',
  'evm-wallet-gas-intel',
  'crypto-funding-pulse',
  'crypto-news-digest',
  'weather-alerts',
  'fx-stablecoin-rates',
  'domain-whois-rdap',
  'sec-ofac-compliance',
  'prompt-injection-scan',
  'pii-secret-redact',
  'sql-safety-lint',
  'jwt-inspect-audit',
  'url-safety-check',
  'mcp-config-audit',
  'regex-redos-audit',
  'dependency-manifest-audit',
  'json-repair-validate',
  'cron-schedule-explain',
  'markdown-table-to-json',
  'url-to-markdown',
  'robots-llms-audit',
  'http-headers-audit',
  'github-repo-intel',
  'domain-security-audit',
  'package-risk-brief',
  'ai-mcp-intel',
  'saas-pricing',
  'kr-corporate-signals',
];

export function getMcpToolDefinitions() {
  return [
    {
      name: CATALOG_CAPABILITIES_MCP_TOOL,
      description:
        'Returns a FREE structured discovery catalog of all 28 MCP tools and 48 underlying intelligence capabilities, MCPize dual-rail pricing (Stripe Free $0 / Pro $9 / Team $29 / Scale $79 + Base Mainnet USDC x402), latency tiers, and input schemas. Call first to discover tools or filter by category or maxPriceUsd.',
      annotations: {
        title: 'List Capabilities, Pricing & Schemas (Free)',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          category: {
            type: 'string',
            enum: ['all', 'onchain-market', 'data-enrichment', 'security', 'agent-utility', 'intelligence'],
            default: 'all',
            description: 'Optional capability category filter: "all" (default), "onchain-market", "data-enrichment", "security", "agent-utility", or "intelligence".',
          },
          maxPriceUsd: {
            type: 'number',
            minimum: 0,
            description: 'Optional maximum per-call price filter in USD (e.g. 0.01 to list only <= $0.01 tools).',
          },
          includeSchemas: {
            type: 'boolean',
            default: true,
            description: 'Include full JSON inputSchema definitions for each MCP tool (default: true).',
          },
        },
      },
    },
    {
      name: FREE_PREVIEW_MCP_TOOL,
      description:
        'Returns a FREE capped live preview sample of one dataset across all 48 capabilities so users and autonomous agents can inspect real structured response shapes before invoking paid tools.',
      annotations: {
        title: 'Webin Studio Free Live Sample Preview',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          dataset: {
            type: 'string',
            enum: ALL_PREVIEW_DATASETS,
            default: 'token-risk-verdict',
            description: 'Dataset slug to preview live for free (default: "token-risk-verdict"). Supports all 48 Webin Studio dataset slugs.',
          },
        },
      },
    },
    {
      name: 'sec_13f_qoq_diff',
      description:
        'CUSIP-deduplicated SEC Form 13F-HR quarter-over-quarter institutional portfolio diff backed by Cloudflare D1 snapshot caching. Compares the 2 most recent official SEC 13F-HR filings for Berkshire Hathaway (0001067983), 30+ built-in legendary hedge fund managers, or any 10-digit SEC CIK, returning newPositions, exitedPositions, increasedPositions, decreasedPositions, sharesDelta, pctChange, and valueDeltaUsd.',
      annotations: {
        title: 'SEC 13F-HR QoQ Institutional Portfolio Diff (D1-Cached)',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          cik: {
            type: 'string',
            default: '0001067983',
            description: '10-digit SEC CIK (e.g. "0001067983" for Berkshire Hathaway) or built-in manager slug (berkshire, bridgewater, citadel, scion, pershing).',
          },
          manager: {
            type: 'string',
            description: 'Optional alias for cik (built-in manager slug or 10-digit SEC CIK).',
          },
          limit: {
            type: 'integer',
            minimum: 1,
            maximum: 200,
            default: 50,
            description: 'Maximum positions returned per QoQ diff bucket (1-200, default: 50).',
          },
        },
      },
    },
    {
      name: 'sec_form4_insider_buys',
      description:
        'High-signal C-suite & Director SEC Form 4 open-market stock purchase feed strictly filtered to transactionCode=P >= $250,000 USD (eliminating RSU grants, option exercises, tax withholdings, and 10b5-1 sales noise), backed by daily-refreshed Cloudflare D1 storage and live SEC EDGAR Form 4 XML parsing.',
      annotations: {
        title: 'SEC Form 4 C-Suite Open-Market Buys Feed (>= $250k)',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          minUsd: {
            type: 'number',
            minimum: 10000,
            default: 250000,
            description: 'Minimum open-market Code P purchase value in USD (default: 250000).',
          },
          ticker: {
            type: 'string',
            description: 'Optional US stock ticker filter (e.g. "INTC", "TFC", "CAT").',
          },
          days: {
            type: 'integer',
            minimum: 1,
            maximum: 730,
            default: 365,
            description: 'Lookback window in calendar days (1-730, default: 365).',
          },
          exclude10b51: {
            type: 'boolean',
            default: false,
            description: 'Exclude 10b5-1 trading plan buys when true (default: false).',
          },
          limit: {
            type: 'integer',
            minimum: 1,
            maximum: 100,
            default: 25,
            description: 'Maximum insider buy signals to return (1-100, default: 25).',
          },
        },
      },
    },
    {
      name: 'security_headers_compat',
      description:
        'Drop-in replacement for SecurityHeaders.com (sunsetting April 2026). Grades all 6 canonical headers (Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) plus bonus Server/X-Powered-By/COOP leak checks into A+..F grade, 0-100 score, pass/warn/fail breakdown, and copy-paste Nginx, Cloudflare Workers, Vercel (vercel.json), and Next.js (next.config.js) remediation snippets.',
      annotations: {
        title: 'SecurityHeaders.com Drop-In Grader & Framework Fixes',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          url: {
            type: 'string',
            default: 'https://stripe.com',
            description: 'Public HTTPS URL to grade across all 6 canonical SecurityHeaders.com headers + leak checks (e.g. "https://stripe.com").',
          },
          domain: {
            type: 'string',
            description: 'Optional bare public FQDN alias if url is omitted (e.g. "stripe.com").',
          },
        },
      },
    },
    {
      name: 'security_headers_batch',
      description:
        'CI/CD batch HTTP security headers grader auditing 1 to 20 public URLs in parallel against all 6 canonical SecurityHeaders.com headers + info-leak checks with configurable minGrade pass/fail gate (ciPassed) and per-URL A+..F grades.',
      annotations: {
        title: 'CI/CD Batch Security Headers Gate (Up to 20 URLs)',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          urls: {
            type: 'array',
            items: { type: 'string' },
            minItems: 1,
            maxItems: 20,
            default: ['https://stripe.com', 'https://github.com'],
            description: 'Array of 1 to 20 public URLs to audit in parallel for CI/CD gating.',
          },
          minGrade: {
            type: 'string',
            enum: VALID_SECURITY_GRADES,
            default: 'B',
            description: 'Minimum required grade for ciPassed=true (A+, A, B, C, D, E, F; default: "B").',
          },
        },
        required: ['urls'],
      },
    },
    {
      name: 'webin_ai_llm_failover_check',
      description:
        'Live AI & Cloud stack health and automated LLM failover router. Probes OpenAI, Anthropic, Cloudflare, GitHub, Stripe, Vercel, and Supabase via official real-time status feeds and returns deterministic routingVerdict (ALL_PRIMARY_HEALTHY | FAILOVER_RECOMMENDED | MULTI_VENDOR_DEGRADED), recommendedLlmProvider (anthropic or openai), fallbackLlmProvider, per-vendor incident summaries, and machine-actionable failover routingAdvice.',
      annotations: {
        title: 'AI & LLM Live Failover Health Check',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          preferred_llm: {
            type: 'string',
            enum: ['anthropic', 'openai'],
            default: 'anthropic',
            description: 'Tie-breaker LLM provider ("anthropic" or "openai", default: "anthropic") used only when both providers are equally healthy.',
          },
          includeStripe: {
            type: 'boolean',
            default: true,
            description: 'Include live Stripe payments status alongside OpenAI, Anthropic, Cloudflare, GitHub, Vercel, and Supabase (default: true).',
          },
        },
      },
    },
    {
      name: 'webin_cloud_stack_health',
      description:
        'Custom multi-vendor Cloud, AI & SaaS stack health and blast-radius monitor. Evaluates 1 to 10 chosen vendors (out of 20 supported tier-1 providers: OpenAI, Anthropic, Cloudflare, Vercel, GitHub, Stripe, Supabase, Sentry, npm, PyPI, Netlify, Linear, Twilio, Discord, Atlassian, DigitalOcean, MongoDB, Snowflake, Render, HashiCorp) in one call, returning availabilityScore (0-100), blastRadiusTier (GREEN | AMBER | RED), active incidents, affected vendors, and Slack/PagerDuty-ready alert summaries.',
      annotations: {
        title: 'Custom Cloud & SaaS Stack Health Score (0-100)',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          vendors: {
            type: 'string',
            default: DEFAULT_CLOUD_STACK_VENDORS,
            description: `Comma-separated list of 1-10 vendor slugs or aliases (default: "${DEFAULT_CLOUD_STACK_VENDORS}"). Supported (${SUPPORTED_CLOUD_VENDORS.length}): ${SUPPORTED_CLOUD_VENDORS.join(', ')}.`,
          },
        },
      },
    },
    {
      name: 'webin_global_internet_outages',
      description:
        'Georgia Tech IODA API v2 BGP/ASN/country global internet disruption radar paired with live 20-vendor Cloud/AI/SaaS active incidents feed. Returns globalStabilityTier (STABLE | ELEVATED | MAJOR_DISRUPTION), affected countries & ASNs, BGP/darknet/probing drop percentages, and severity-sorted cloud/AI vendor active incidents.',
      annotations: {
        title: 'Global Internet Outages (IODA v2) & 20-Vendor Incidents',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          hours: {
            type: 'integer',
            minimum: 1,
            maximum: 168,
            default: 24,
            description: 'Rolling lookback window in hours for Georgia Tech IODA v2 BGP/ASN alerts (1-168, default: 24).',
          },
          limit: {
            type: 'integer',
            minimum: 1,
            maximum: 50,
            default: 10,
            description: 'Maximum IODA outage alerts and vendor incidents to return (1-50, default: 10).',
          },
          entity_type: {
            type: 'string',
            enum: SUPPORTED_IODA_ENTITY_TYPES,
            default: 'all',
            description: 'Optional IODA entity type filter: "all", "country", "asn", or "region" (default: "all").',
          },
          category: {
            type: 'string',
            enum: SUPPORTED_INCIDENT_CATEGORIES,
            default: 'all',
            description: 'Cloud/SaaS vendor incident feed category filter: "all", "ai", "cloud", "devtools", "payments", or "databases" (default: "all").',
          },
          includeVendorIncidents: {
            type: 'boolean',
            default: true,
            description: 'Include live 20-vendor Cloud/AI/SaaS active incidents alongside Georgia Tech IODA v2 BGP/ASN outage alerts (default: true).',
          },
        },
      },
    },
    {
      name: 'webin_llm_guardrail_batch',
      description:
        'Unified <2ms deterministic atomic LLM guardrail firewall (zero outbound network calls). Scans untrusted prompts, agent messages, or tool outputs in a single pass for prompt injection & invisible Unicode Tag Block smuggling (U+E0000-U+E007F decoded), redacts 38+ API keys/secrets and PII (emails, phones, Luhn cards, SSN/KR-RRN), checks inline and explicit URLs for SSRF/cloud-metadata/phishing, and optionally validates SQL queries for read-only safety. Returns composite action (ALLOW|REDACT|BLOCK), blocked boolean, riskScore (0-100), grade, sanitizedText, findingsSummary, and per-domain check breakdowns.',
      annotations: {
        title: 'Atomic <2ms LLM Guardrail Firewall (Injection + PII + SSRF + SQL)',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          text: {
            type: 'string',
            maxLength: 204800,
            description: 'Untrusted LLM prompt, user message, or tool output to scan atomically for prompt injection, Unicode smuggling, PII & 38+ secrets, and inline URLs (up to 200 KB).',
          },
          sql: {
            type: 'string',
            maxLength: 102400,
            description: 'Optional SQL query to validate for read-only safety (blocking stacked queries, DDL/DML writes, tautologies) in the same atomic pass.',
          },
          urls: {
            type: 'array',
            items: { type: 'string' },
            maxItems: 10,
            description: 'Optional explicit list of up to 10 URLs to audit for SSRF/phishing alongside URLs automatically extracted from text.',
          },
          mode: {
            type: 'string',
            enum: ['all', 'secrets_only', 'pii_only'],
            default: 'all',
            description: 'PII/secret redaction scope: "all" (default), "secrets_only", or "pii_only".',
          },
          placeholderStyle: {
            type: 'string',
            enum: ['typed', 'masked'],
            default: 'typed',
            description: 'Redaction replacement format: "typed" (e.g. [REDACTED:OPENAI_API_KEY], default) or "masked".',
          },
          strict: {
            type: 'boolean',
            default: true,
            description: 'Enable strict firewall blocking (default: true).',
          },
          dialect: {
            type: 'string',
            enum: ['postgres', 'mysql', 'sqlite', 'ansi'],
            default: 'postgres',
            description: 'SQL dialect hint when sql is provided (default: "postgres").',
          },
          filename: {
            type: 'string',
            default: 'user-message.txt',
            description: 'Optional logical filename/source label for prompt-injection audit context.',
          },
          checkUrls: {
            type: 'boolean',
            default: true,
            description: 'Automatically extract and check inline URLs inside text & decoded Unicode payloads for SSRF/phishing (default: true).',
          },
        },
        required: ['text'],
      },
    },
    {
      name: 'webin_structured_web_extract',
      description:
        'SSRF-guarded schema-driven webpage JSON extractor with zero external LLM calls. Fetches any public HTTP/HTTPS webpage (strictly blocking private/loopback/RFC1918/cloud-metadata IPs and unsafe schemes before outbound I/O) and extracts structured JSON: metadata (title, description, canonical, OpenGraph/Twitter), JSON-LD blocks, detected prices with currency & billingPeriod, typed HTML tables, headings (h1-h6), contact emails & social profiles, deduplicated links, requested semantic fields or explicit CSS selectors ("css:.selector"), and a clean Markdown excerpt with token estimate.',
      annotations: {
        title: 'Schema-Driven Structured Webpage JSON Extractor (SSRF-Safe)',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          url: {
            type: 'string',
            format: 'uri',
            default: HOMEPAGE_URL,
            description: 'Public http:// or https:// URL to fetch and extract into deterministic structured JSON. Private IPs, localhost, and cloud metadata endpoints are strictly blocked.',
          },
          fields: {
            type: 'array',
            items: { type: 'string' },
            maxItems: 25,
            default: [],
            description: 'Optional semantic field names (e.g. ["title", "prices", "email", "github", "h1"]) or explicit CSS selectors ("css:.plan-title") to resolve into requestedFields.',
          },
          extractTables: {
            type: 'boolean',
            default: true,
            description: 'Extract HTML tables into typed JSON row objects (default: true).',
          },
          extractPrices: {
            type: 'boolean',
            default: true,
            description: 'Extract JSON-LD offers and visible currency prices with billing period detection (default: true).',
          },
          extractLinks: {
            type: 'boolean',
            default: true,
            description: 'Extract deduplicated content links resolved to absolute URLs (default: true).',
          },
          maxChars: {
            type: 'integer',
            minimum: 200,
            maximum: 20000,
            default: 4000,
            description: 'Maximum length of cleanMarkdownExcerpt to return (200-20000, default: 4000).',
          },
        },
        required: ['url'],
      },
    },
    {
      name: 'prompt_injection_unicode_firewall',
      description:
        'Scans untrusted prompts, AGENTS.md/.cursorrules files, or tool outputs (<1ms local CPU, zero outbound calls) for invisible Unicode BiDi overrides (Trojan Source), zero-width chars, and Unicode Tag Block smuggling (U+E0000-U+E007F, decoding hidden ASCII payloads), plus prompt injection overrides, shell exfiltration, masked secrets, and sandbox bypass flags. Returns risk_score (0-100), grade, safe_for_llm, decoded hidden_unicode_payloads, findings, and sanitized_text.',
      annotations: {
        title: 'Prompt Injection & Unicode Tag Firewall',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          text: {
            type: 'string',
            description: 'Untrusted prompt, Markdown/AGENTS.md rule file, or tool output text to inspect (up to 200 KB).',
          },
          filename: {
            type: 'string',
            default: 'AGENTS.md',
            description: 'Optional logical filename for audit context (e.g. "AGENTS.md", ".cursorrules", "CLAUDE.md", "tool-output.txt").',
          },
          strict: {
            type: 'boolean',
            default: true,
            description: 'Enable strict firewall mode (default: true). In strict mode, any finding marks safe_for_llm=false.',
          },
        },
        required: ['text'],
      },
    },
    {
      name: 'url_phishing_ssrf_safety_check',
      description:
        'Inspects an untrusted URL statically (<1ms local CPU, zero outbound network calls) for SSRF targets (private/loopback/link-local/cloud-metadata IPv4 & IPv6), octal/hex/decimal/shorthand IP obfuscation, dangerous schemes (javascript:, data:, file:, gopher:, dict:), userinfo "@" authority spoofing, Punycode/IDN mixed-script Unicode homograph confusables, exposed credential query params, and open redirects. Returns riskScore (0-100), verdict (SAFE|CAUTION|BLOCK), findings[], and normalized canonicalUrl.',
      annotations: {
        title: 'URL Phishing & SSRF Safety Check',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          url: {
            type: 'string',
            maxLength: 8192,
            description: 'Untrusted URL string to inspect statically for SSRF, IP obfuscation, dangerous schemes, phishing, IDN homographs, exposed credentials, and open redirects.',
          },
        },
        required: ['url'],
      },
    },
    {
      name: 'llm_json_repair_and_validate',
      description:
        'Deterministically extracts, repairs, and validates broken LLM JSON outputs (<1ms local CPU, zero external calls). Strips markdown fences and prose, removes // and /* */ comments without corrupting URLs inside strings, fixes trailing commas, single quotes, unquoted keys, Python True/False/None, balances unclosed braces/brackets, parses cleanly, and checks optional requiredKeys (including dot-paths). Returns repairedJson, parsed, fixesApplied[], missingRequiredKeys[], and valid.',
      annotations: {
        title: 'LLM JSON Repair & Schema Validator',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          raw: {
            type: 'string',
            maxLength: 204800,
            description: 'Raw or malformed JSON / LLM output text to extract, repair, and parse (up to 200 KB).',
          },
          requiredKeys: {
            type: 'array',
            items: { type: 'string' },
            default: [],
            description: 'Optional list of required top-level or dot-notation keys (e.g. ["status", "data.items"]) to validate against the parsed object.',
          },
        },
        required: ['raw'],
      },
    },
    {
      name: 'url_to_clean_markdown',
      description:
        'Fetch any public HTTP/HTTPS webpage with strict SSRF protection and extract clean, agent-ready Markdown (headings, paragraphs, lists, fenced code blocks, GFM tables — stripping scripts, styles, navs, footers, and ads) plus metadata (title, description, canonical, ogTitle, wordCount, estimatedTokens, jsonLdCount) and top deduplicated links.',
      annotations: {
        title: 'URL to Clean Agent-Ready Markdown',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          url: {
            type: 'string',
            format: 'uri',
            default: HOMEPAGE_URL,
            description: 'Public http:// or https:// URL to fetch and convert to clean Markdown. Private IPs, localhost, and internal hostnames are strictly blocked.',
          },
          includeLinks: {
            type: 'boolean',
            default: true,
            description: 'Whether to preserve inline Markdown hyperlinks resolved to absolute URLs (default: true).',
          },
          maxChars: {
            type: 'integer',
            default: 12000,
            minimum: 200,
            maximum: 50000,
            description: 'Maximum Markdown character length to return (200 to 50000, default: 12000).',
          },
        },
        required: ['url'],
      },
    },
    {
      name: 'github_repo_due_diligence',
      description:
        'Perform fast live due diligence on any public GitHub repository with strict owner/repo slug validation (zero SSRF). Fetches repository metadata and latest release to return compact agent-ready JSON including stars, forks, open_issues, language, SPDX license, archived status, pushed_at, latest_release, computed health_signals, and actionable security_notes.',
      annotations: {
        title: 'GitHub Repo Due Diligence & Health Intel',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          repo: {
            type: 'string',
            pattern: '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$',
            default: 'modelcontextprotocol/servers',
            description: 'Public GitHub repository in strict "owner/repo" format (e.g. "modelcontextprotocol/servers"). URLs and path traversal are strictly rejected.',
          },
        },
        required: ['repo'],
      },
    },
    {
      name: 'domain_dns_email_security_audit',
      description:
        'Audit any public domain via Cloudflare DNS-over-HTTPS (A, AAAA, MX, TXT, _dmarc, CAA, DNSSEC) and live HTTPS security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy). Validates SPF and DMARC enforcement, detects email providers (Google Workspace, Microsoft 365, Proton, Fastmail, etc.), and computes a deterministic 0-100 Email & Web Security Score with prioritized copy-paste remediation actions.',
      annotations: {
        title: 'Domain DNS, Email & Web Security Audit',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          domain: {
            type: 'string',
            default: 'cloudflare.com',
            description: 'Public domain name to audit (e.g. "cloudflare.com", "github.com"). URL prefixes are automatically stripped.',
          },
        },
      },
    },
    {
      name: 'package_osv_risk_brief',
      description:
        'Audits a single open-source package (and optional pinned version) via live OSV.dev vulnerability intelligence and npm/PyPI registry metadata. For macro AI model pricing and ecosystem-wide MCP advisories, use `ai_model_mcp_security_intel` instead. Returns exact CVE/GHSA advisories, severity breakdown, deprecation & maintenance signals, latest version, risk score, and minimum safe fixed version recommendation.',
      annotations: {
        title: 'Package OSV Vulnerability & Risk Brief',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          name: {
            type: 'string',
            default: 'express',
            description: 'Package name to audit (e.g. "lodash", "@modelcontextprotocol/sdk", "requests").',
          },
          ecosystem: {
            type: 'string',
            enum: ['npm', 'PyPI', 'Go', 'crates.io', 'Maven', 'NuGet', 'RubyGems', 'Packagist'],
            default: 'npm',
            description: 'Package ecosystem (default: "npm"). Live registry enrichment supports npm and PyPI; OSV.dev supports all listed ecosystems.',
          },
          version: {
            type: 'string',
            description: 'Optional exact package version to check (e.g. "4.17.20"). Omit to inspect all recorded advisories for the package.',
          },
        },
      },
    },
    {
      name: 'ai_model_mcp_security_intel',
      description:
        'Returns macro AI model pricing/release benchmarks and ecosystem-wide MCP security advisories. For single-package version CVE lookups, use `package_osv_risk_brief` instead. Aggregates 450+ live OpenRouter LLM $/1M token prices and context windows, Official MCP Registry listings, HuggingFace trending open-weight models, and ecosystem-level OSV.dev advisory summaries.',
      annotations: {
        title: 'AI Model Pricing & MCP/OSV Security Intel',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          providerFilter: {
            type: 'array',
            items: { type: 'string' },
            default: [],
            description: 'Optional list of AI provider prefixes to filter model pricing (e.g. ["openai", "anthropic", "google"]). Omit or pass [] for all providers.',
          },
          topModelsLimit: {
            type: 'integer',
            minimum: 1,
            maximum: 50,
            default: 15,
            description: 'Maximum number of ranked AI models to return per benchmark list (1-50, default: 15).',
          },
          includeMcpEcosystem: {
            type: 'boolean',
            default: true,
            description: 'Include Official MCP Registry servers, npm/PyPI MCP SDK download telemetry, and HuggingFace trending open-weight models (default: true).',
          },
          includeSecurityAudit: {
            type: 'boolean',
            default: true,
            description: 'Include ecosystem-wide OSV.dev advisory summary across major AI/MCP SDKs (default: true).',
          },
        },
      },
    },
    {
      name: 'saas_pricing_changelog_monitor',
      description:
        'Extract structured SaaS pricing tiers, monthly/annual unit prices, usage metrics, feature matrices, recent changelog entries, and JSON drift diffs from public SaaS URLs.',
      annotations: {
        title: 'SaaS Pricing & Changelog Drift Monitor',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          targets: {
            type: 'array',
            description: 'Array of { vendor, pricingUrl, changelogUrl? } objects to extract and diff.',
            items: {
              type: 'object',
              properties: {
                vendor: { type: 'string', description: 'Vendor display name (e.g. "Linear", "GitHub").' },
                pricingUrl: { type: 'string', description: 'Public HTTPS URL of the vendor pricing page.' },
                changelogUrl: { type: 'string', description: 'Optional public HTTPS URL of the vendor changelog or release notes.' },
              },
              required: ['pricingUrl'],
            },
          },
          maxChangelogEntries: { type: 'integer', default: 5, description: 'Maximum number of recent changelog items to return per vendor.' },
          previousSnapshots: { type: 'object', default: {}, description: 'Optional map of vendor name to previous snapshot for SHA-256 price/feature drift diffing.' },
        },
        required: ['targets'],
      },
    },
    {
      name: 'kr_corporate_public_signals',
      description:
        'Returns bilingual (English/Korean) South Korean public-company intelligence including KRX/KOSCOM regulatory disclosures, 4-year annual financials, valuation ratios, KRX listed-company directory search, and live KOSPI/KOSDAQ & FSS OpenDART market signals.',
      annotations: {
        title: 'South Korea KRX/DART Corporate & Market Signals',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          tickers: {
            type: 'array',
            items: { type: 'string', pattern: '^[0-9]{6}$' },
            default: ['005930', '000660'],
            description: '6-digit South Korean KRX stock tickers to profile (e.g. ["005930", "000660", "035420"] for Samsung Electronics, SK Hynix, NAVER; default: ["005930", "000660"]).',
          },
          includeMarketOverview: {
            type: 'boolean',
            default: true,
            description: 'Include live KOSPI/KOSDAQ index closes, market-cap leaders, FSS OpenDART filings RSS, and Korean tech trend signals (default: true).',
          },
          registryKeyword: {
            type: 'string',
            default: '',
            description: 'Optional Korean or English keyword to search the official 2,700+ KRX listed-companies directory (e.g. "삼성" or "Bio").',
          },
          disclosuresPerTicker: {
            type: 'integer',
            minimum: 1,
            maximum: 20,
            default: 5,
            description: 'Maximum recent KRX/KOSCOM regulatory disclosures to return per ticker (1-20, default: 5).',
          },
        },
      },
    },
    {
      name: 'pii_secret_redactor',
      description:
        'Detects and redacts 38+ API keys/credentials (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack, Google, PEM private keys, JWTs, DB URIs) plus Luhn-validated credit cards, emails, phone numbers, US SSNs, and Korean RRNs (<1ms local CPU, zero external calls). Returns redactedText, findingCount, masked findings[], and safeForLlm.',
      annotations: {
        title: 'PII & 38+ API Secret Redactor',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          text: {
            type: 'string',
            maxLength: 204800,
            description: 'Raw text, transcript, log, or prompt to scan and redact before sending to an LLM (up to 200 KB).',
          },
          mode: {
            type: 'string',
            enum: ['all', 'secrets_only', 'pii_only'],
            default: 'all',
            description: 'Redaction scope: "all" (secrets + PII, default), "secrets_only", or "pii_only".',
          },
          placeholderStyle: {
            type: 'string',
            enum: ['typed', 'masked'],
            default: 'typed',
            description: 'Replacement style: "typed" (e.g. [REDACTED:OPENAI_API_KEY], default) or "masked" (partial mask).',
          },
        },
        required: ['text'],
      },
    },
    {
      name: 'sql_and_jwt_security_guard',
      description:
        'Deterministic <1ms local-CPU security guard supporting two modes: mode="sql" audits Text-to-SQL queries for read-only safety (blocking stacked queries, DDL/DML writes, INTO OUTFILE, executable comments & tautologies); mode="jwt" decodes and audits JWTs offline (alg=none, empty signature, exp/nbf/iat clock checks, kid traversal/SQLi, jku/x5u SSRF & sensitive payload leaks).',
      annotations: {
        title: 'SQL Read-Only Guard & Offline JWT Auditor',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['sql', 'jwt'],
            default: 'sql',
            description: 'Audit mode: "sql" for Text-to-SQL read-only guard or "jwt" for offline JWT security audit.',
          },
          input: {
            type: 'string',
            maxLength: 102400,
            description: 'Raw SQL query string (when mode="sql") or raw JWT string (when mode="jwt").',
          },
          dialect: {
            type: 'string',
            enum: ['postgres', 'mysql', 'sqlite', 'ansi'],
            default: 'postgres',
            description: 'SQL dialect hint when mode="sql" (default: "postgres"). Ignored when mode="jwt".',
          },
        },
        required: ['mode', 'input'],
      },
    },
    {
      name: 'mcp_and_regex_security_audit',
      description:
        'Deterministic <1ms local-CPU static auditor supporting three modes: mode="mcp_config" audits mcp.json/AGENTS.md/.cursorrules for 38+ hardcoded secrets, Unicode Tag/BiDi backdoors, approval bypasses & monthly LLM token cost; mode="regex_redos" analyzes regex ASTs for exponential/polynomial ReDoS backtracking; mode="dependencies" audits package.json or requirements.txt for unpinned ranges, insecure git+http sources, risky lifecycle hooks, copyleft licenses & typosquatting.',
      annotations: {
        title: 'MCP Config, Regex ReDoS & Dependency Audit',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['mcp_config', 'regex_redos', 'dependencies'],
            default: 'mcp_config',
            description: 'Audit mode: "mcp_config", "regex_redos", or "dependencies".',
          },
          content: {
            type: 'string',
            maxLength: 204800,
            description: 'Raw mcp.json/AGENTS.md/.cursorrules text (mcp_config), regex pattern string (regex_redos), or package.json/requirements.txt content (dependencies).',
          },
          filename: {
            type: 'string',
            default: 'mcp.json',
            description: 'Optional logical filename or hint (e.g. "mcp.json", "AGENTS.md", "package.json", "requirements.txt", or regex flags like "gi").',
          },
        },
        required: ['mode', 'content'],
      },
    },
    {
      name: 'realtime_market_onchain_intel',
      description:
        'Unified real-time onchain & crypto market intelligence router supporting 5 live modes: mode="token_risk" (DexScreener + GoPlus Base/EVM/Solana honeypot & risk verdict), mode="evm_gas" (Base/Ethereum/Arbitrum batched JSON-RPC EIP-1559 gas & wallet balances/contract check), mode="funding_pulse" (Hyperliquid + OKX perp funding arb & Fear/Greed), mode="crypto_news" (CoinTelegraph/CoinDesk/Google News RSS + sentiment), and mode="fx_stablecoin" (160+ fiat FX + DefiLlama stablecoin peg health).',
      annotations: {
        title: 'Real-Time Onchain, Perp Funding, News & FX Intel',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['token_risk', 'evm_gas', 'funding_pulse', 'crypto_news', 'fx_stablecoin'],
            default: 'token_risk',
            description: 'Live intelligence mode: "token_risk", "evm_gas", "funding_pulse", "crypto_news", or "fx_stablecoin".',
          },
          query: {
            type: 'string',
            default: '',
            description: 'Primary query: 0x/Solana token address (token_risk), optional 0x wallet address (evm_gas), ticker symbol like "BTC" (funding_pulse), news keyword (crypto_news), or 3-letter FX base currency like "USD" (fx_stablecoin).',
          },
          chain: {
            type: 'string',
            default: 'base',
            description: 'Optional network or currency subset: chain ("base", "ethereum", "arbitrum", "bsc", "solana", "all") or comma-separated FX target symbols (e.g. "EUR,KRW,JPY").',
          },
        },
        required: ['mode'],
      },
    },
    {
      name: 'live_web_verify_and_lookup',
      description:
        'Unified live data-enrichment & compliance lookup router supporting 4 modes: mode="email_verify" (RFC 5322 + 320+ disposable blocklist + Cloudflare DoH MX/SPF/DMARC), mode="weather_alerts" (Open-Meteo 7-day forecast + NOAA/NWS severe weather alerts), mode="domain_rdap" (authoritative IANA/TLD RDAP WHOIS, registrar, domain age & DNSSEC), and mode="sec_ofac" (live SEC EDGAR EFTS filings & OFAC SDN compliance screening).',
      annotations: {
        title: 'Live Email, Weather, Domain RDAP & SEC/OFAC Lookup',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['email_verify', 'weather_alerts', 'domain_rdap', 'sec_ofac'],
            default: 'email_verify',
            description: 'Lookup mode: "email_verify", "weather_alerts", "domain_rdap", or "sec_ofac".',
          },
          query: {
            type: 'string',
            description: 'Target value: email address (email_verify), city name or "lat,lon" (weather_alerts), domain name (domain_rdap), or company/ticker/0x wallet (sec_ofac).',
          },
          options: {
            type: 'string',
            default: '',
            description: 'Optional modifier: SEC forms list (e.g. "10-K,8-K") for sec_ofac or forecast days ("1"-"7") for weather_alerts.',
          },
        },
        required: ['mode', 'query'],
      },
    },
    {
      name: 'webin_defi_prediction_intel',
      description:
        'Unified live DeFi, Prediction Markets & Multi-Chain Identity/Tx router supporting 5 modes: mode="prediction_odds" (Polymarket + Kalshi v2 + Manifold + Metaculus consensus odds), mode="defi_yield" (DefiLlama risk-filtered yields & protocol TVL), mode="solana_wallet" (Solana Mainnet SOL/USDC/SPL holdings & epoch health), mode="ens_basename" (.eth ENS, .base.eth Basename & Base L2 reverse lookup), and mode="evm_tx_decode" (Base/ETH/Arbitrum tx + receipt + ERC-20 log & 4-byte method decoder).',
      annotations: {
        title: 'DeFi Yields, Prediction Odds, Solana, ENS/Basename & Tx Decoder',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['prediction_odds', 'defi_yield', 'solana_wallet', 'ens_basename', 'evm_tx_decode'],
            default: 'prediction_odds',
            description: 'Live DeFi/onchain mode: "prediction_odds", "defi_yield", "solana_wallet", "ens_basename", or "evm_tx_decode".',
          },
          query: {
            type: 'string',
            default: '',
            description: 'Primary target: prediction query ("bitcoin"), DefiLlama protocol ("aave"), Solana base58 address, ENS/Basename or 0x address, or 0x 64-hex txHash.',
          },
          chain: {
            type: 'string',
            default: 'base',
            description: 'Network filter: "Base"/"Ethereum"/"Arbitrum"/"Solana" for defi_yield, or "base"/"ethereum"/"arbitrum" for evm_tx_decode.',
          },
          options: {
            type: 'string',
            default: '',
            description: 'Optional modifier: "stablecoin" for stablecoinOnly DeFi yields, or numeric limit (e.g. "10").',
          },
        },
        required: ['mode'],
      },
    },
    {
      name: 'webin_research_osv_infra_intel',
      description:
        'Unified live Web Extraction, Research, OSV Vulnerability & Infra router supporting 5 modes: mode="web_batch_extract" (SSRF-safe parallel extraction of 1-5 URLs to Markdown + JSON-LD), mode="tech_research" (Hacker News Algolia + arXiv + Wikipedia meta-search), mode="osv_vuln" (Google OSV CVE/GHSA severity & upgrade recommendation), mode="ip_asn_intel" (IPv4/IPv6 RIPEstat/ipwho.is ASN, RIR, geo, bogon & cloud hosting intel), and mode="github_releases" (GitHub releases REST + zero-rate-limit Atom cadence & breaking-change pulse).',
      annotations: {
        title: 'Batch Web Extract, Research Meta-Search, OSV, IP/ASN & Releases',
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['web_batch_extract', 'tech_research', 'osv_vuln', 'ip_asn_intel', 'github_releases'],
            default: 'tech_research',
            description: 'Live web/security/infra mode: "web_batch_extract", "tech_research", "osv_vuln", "ip_asn_intel", or "github_releases".',
          },
          query: {
            type: 'string',
            description: 'Primary target: comma-separated 1-5 URLs (web_batch_extract), topic query (tech_research), package name (osv_vuln), IPv4/IPv6 address (ip_asn_intel), or "owner/repo" (github_releases).',
          },
          ecosystem: {
            type: 'string',
            default: 'npm',
            description: 'Package ecosystem for osv_vuln ("npm", "PyPI", "Go", "crates.io", "Maven").',
          },
          options: {
            type: 'string',
            default: '',
            description: 'Optional modifier: exact version string for osv_vuln (e.g. "1.6.0") or numeric result/char limit.',
          },
        },
        required: ['mode', 'query'],
      },
    },
  ];
}

const VALID_TOOL_NAMES = new Set(getMcpToolDefinitions().map((t) => t.name));

export function isKnownMcpTool(toolName) {
  return VALID_TOOL_NAMES.has(toolName);
}

export function buildCapabilitiesCatalog({
  category = 'all',
  maxPriceUsd = null,
  includeSchemas = true,
} = {}) {
  const allDefs = getMcpToolDefinitions();
  const defByName = new Map(allDefs.map((d) => [d.name, d]));
  const catFilter = String(category || 'all').trim().toLowerCase();
  const hasPriceCap = maxPriceUsd !== null && maxPriceUsd !== undefined && Number.isFinite(Number(maxPriceUsd));
  const priceCap = hasPriceCap ? Number(maxPriceUsd) : null;
  const withSchemas = includeSchemas !== false && String(includeSchemas) !== 'false';

  const capabilities = Object.entries(CAPABILITY_CATALOG)
    .map(([id, info]) => {
      const def = defByName.get(info.mcpTool);
      const paidInfo = MCPIZE_PAID_TOOLS[info.mcpTool] || null;
      const entry = {
        capabilityId: id,
        datasetSlug: info.datasetSlug,
        mcpTool: info.mcpTool,
        mcpMode: info.mcpMode || null,
        category: info.category,
        edgeOnly: info.edgeOnly,
        latencyTier: info.latencyTier,
        priceUsdc: paidInfo ? paidInfo.priceUsdc : '0',
        priceUsd: paidInfo ? paidInfo.priceUsd : 0,
        description: info.description,
        exampleArguments: info.exampleInput,
      };
      if (withSchemas && def?.inputSchema) {
        entry.inputSchema = def.inputSchema;
      }
      return entry;
    })
    .filter((cap) => {
      if (catFilter && catFilter !== 'all' && cap.category !== catFilter) return false;
      if (priceCap !== null && cap.priceUsd > priceCap) return false;
      return true;
    });

  return {
    ok: true,
    free: true,
    service: SERVER_NAME,
    version: SERVER_VERSION,
    provider: PUBLISHER_FULL,
    homepage: HOMEPAGE_URL,
    repository: REPO_URL,
    support: SUPPORT_EMAIL,
    generatedAt: new Date().toISOString(),
    summary: {
      totalMcpTools: allDefs.length,
      freeMcpTools: 2,
      paidMcpTools: Object.keys(MCPIZE_PAID_TOOLS).length,
      underlyingCapabilitiesTotal: Object.keys(CAPABILITY_CATALOG).length,
      capabilitiesReturned: capabilities.length,
      priceRangeUsdc: { min: '0.01', max: '0.04' },
    },
    billing: getMcpizeBillingInfo(),
    freeTools: [
      {
        name: CATALOG_CAPABILITIES_MCP_TOOL,
        priceUsdc: '0',
        description: `Structured catalog of all ${allDefs.length} MCP tools and ${Object.keys(CAPABILITY_CATALOG).length} underlying capabilities.`,
      },
      {
        name: FREE_PREVIEW_MCP_TOOL,
        priceUsdc: '0',
        datasets: Object.keys(PREVIEW_DATASET_MAP),
        description: `Live capped sample previews across all ${Object.keys(PREVIEW_DATASET_MAP).length} datasets with zero payment required.`,
      },
    ],
    paidTools: Object.entries(MCPIZE_PAID_TOOLS).map(([name, meta]) => ({
      name,
      priceUsdc: meta.priceUsdc,
      priceUsd: meta.priceUsd,
      description: meta.description,
    })),
    capabilities,
  };
}

export async function executeMcpTool(toolName, args = {}) {
  switch (toolName) {
    case CATALOG_CAPABILITIES_MCP_TOOL:
      return buildCapabilitiesCatalog({
        category: args.category ?? 'all',
        maxPriceUsd: args.maxPriceUsd ?? null,
        includeSchemas: args.includeSchemas ?? true,
      });

    case FREE_PREVIEW_MCP_TOOL: {
      const normalizedDataset = normalizePreviewDataset(args.dataset);
      if (!normalizedDataset) {
        const err = new Error(
          `Invalid dataset "${args.dataset}". Expected one of: ${Object.keys(PREVIEW_DATASET_MAP).join(', ')}.`
        );
        err.statusCode = 400;
        err.code = 'INVALID_DATASET';
        throw err;
      }
      return await executeFreePreview(normalizedDataset, { env: {} });
    }

    case 'sec_13f_qoq_diff':
      return await getSec13FQoqDiff({
        cik: args.cik,
        manager: args.manager,
        limit: args.limit ?? 50,
      });

    case 'sec_form4_insider_buys':
      return await getSecForm4InsiderBuys({
        minUsd: args.minUsd ?? 250000,
        ticker: args.ticker ?? '',
        days: args.days ?? 365,
        exclude10b51: args.exclude10b51 ?? false,
        limit: args.limit ?? 25,
      });

    case 'security_headers_compat':
      return await checkSecurityHeadersCompat({
        url: args.url,
        domain: args.domain,
      });

    case 'security_headers_batch':
      return await checkSecurityHeadersBatch({
        urls: args.urls,
        minGrade: args.minGrade ?? 'B',
      });

    case 'webin_ai_llm_failover_check':
      return await checkAiLlmFailover({
        preferred_llm: args.preferred_llm ?? args.preferredLlm ?? 'anthropic',
        includeStripe: args.includeStripe ?? true,
      });

    case 'webin_cloud_stack_health':
      return await checkCloudStackHealth({
        vendors: args.vendors ?? DEFAULT_CLOUD_STACK_VENDORS,
      });

    case 'webin_global_internet_outages':
      return await checkGlobalInternetOutages({
        hours: args.hours ?? 24,
        limit: args.limit ?? 10,
        entity_type: args.entity_type ?? args.entityType ?? 'all',
        category: args.category ?? 'all',
        includeVendorIncidents: args.includeVendorIncidents ?? true,
      });

    case 'webin_llm_guardrail_batch':
      return runGuardrailBatch({
        text: args.text,
        sql: args.sql ?? null,
        urls: args.urls ?? null,
        mode: args.mode ?? 'all',
        placeholderStyle: args.placeholderStyle ?? 'typed',
        strict: args.strict ?? true,
        dialect: args.dialect ?? 'postgres',
        filename: args.filename ?? 'user-message.txt',
        checkUrls: args.checkUrls ?? true,
        source: 'post',
      });

    case 'webin_structured_web_extract':
      return await extractStructuredWeb({
        url: args.url,
        fields: args.fields ?? [],
        extractTables: args.extractTables ?? true,
        extractPrices: args.extractPrices ?? true,
        extractLinks: args.extractLinks ?? true,
        maxChars: args.maxChars ?? 4000,
      });

    case 'saas_pricing_changelog_monitor': {
      const targets = Array.isArray(args.targets) && args.targets.length > 0
        ? args.targets
        : [{ vendor: 'Linear', pricingUrl: 'https://linear.app/pricing', changelogUrl: 'https://linear.app/changelog' }];
      const items = await monitorSaasTargets({
        targets,
        maxChangelogEntries: args.maxChangelogEntries ?? 5,
        previousSnapshots: args.previousSnapshots || {},
      });
      return {
        tool: toolName,
        provider: PUBLISHER_NAME,
        generatedAt: new Date().toISOString(),
        vendorCount: items.length,
        items,
      };
    }

    case 'kr_corporate_public_signals': {
      const keyword = typeof args.registryKeyword === 'string' ? args.registryKeyword.trim() : '';
      const includeKrxRegistry = args.includeKrxRegistry !== undefined
        ? Boolean(args.includeKrxRegistry)
        : keyword.length > 0;
      const marketFlag = args.includeMarketOverview ?? true;
      return await collectKoreaCorporateSignals({
        tickers: Array.isArray(args.tickers) && args.tickers.length > 0 ? args.tickers : ['005930', '000660'],
        includeMarketOverview: marketFlag,
        marketLeadersLimit: args.marketLeadersLimit ?? 5,
        includeKrxRegistry,
        registryKeyword: keyword,
        registryLimit: args.registryLimit ?? 15,
        includeDartTodayRss: args.includeDartTodayRss ?? marketFlag,
        includeKrTechSignals: args.includeKrTechSignals ?? marketFlag,
        disclosuresPerTicker: args.disclosuresPerTicker ?? 5,
        newsPerTicker: args.newsPerTicker ?? 3,
      });
    }

    case 'ai_model_mcp_security_intel': {
      const includeMcpEcosystem = args.includeMcpEcosystem ?? true;
      return await collectAiModelMcpSecurityIntel({
        includeModelPricing: args.includeModelPricing ?? true,
        providerFilter: args.providerFilter || [],
        minContextLength: args.minContextLength ?? 0,
        maxPromptUsdPer1M: args.maxPromptUsdPer1M ?? null,
        topModelsLimit: args.topModelsLimit ?? 15,
        includeMcpEcosystem,
        mcpServersLimit: args.mcpServersLimit ?? 10,
        includeSecurityAudit: args.includeSecurityAudit ?? true,
        auditPackages: args.auditPackages,
        includeHuggingFaceTrending: args.includeHuggingFaceTrending ?? includeMcpEcosystem,
        huggingFaceLimit: args.huggingFaceLimit ?? 8,
      });
    }

    case 'url_to_clean_markdown':
      return await convertUrlToCleanMarkdown({
        url: args.url,
        includeLinks: args.includeLinks ?? true,
        maxChars: args.maxChars ?? 12000,
      });

    case 'domain_dns_email_security_audit':
      return await auditDomainDnsEmailSecurity({
        domain: args.domain,
      });

    case 'package_osv_risk_brief':
      return await generatePackageOsvRiskBrief({
        name: args.name,
        ecosystem: args.ecosystem ?? 'npm',
        version: args.version ?? null,
      });

    case 'prompt_injection_unicode_firewall':
      return scanPromptInjectionUnicode({
        text: args.text,
        filename: args.filename ?? 'AGENTS.md',
        strict: args.strict ?? true,
        source: 'post',
      });

    case 'github_repo_due_diligence':
      return await analyzeGithubRepoDueDiligence({
        repo: args.repo,
        env: {},
      });

    case 'url_phishing_ssrf_safety_check':
      return checkUrlPhishingSsrfSafety({
        url: args.url,
      });

    case 'llm_json_repair_and_validate':
      return repairAndValidateLlmJson({
        raw: args.raw,
        requiredKeys: args.requiredKeys,
        source: 'post',
      });

    case 'pii_secret_redactor':
      return redactPiiAndSecrets({
        text: args.text,
        mode: args.mode ?? 'all',
        placeholderStyle: args.placeholderStyle ?? 'typed',
        source: 'post',
      });

    case 'sql_and_jwt_security_guard': {
      const m = String(args.mode || 'sql').toLowerCase();
      if (m === 'jwt') {
        return auditJwtToken({ token: args.input ?? args.token ?? args.jwt });
      }
      if (m !== 'sql') {
        const err = new Error(`Invalid mode "${args.mode}". Expected "sql" or "jwt".`);
        err.statusCode = 400;
        err.code = 'INVALID_MODE';
        throw err;
      }
      return lintSqlSafety({
        sql: args.input ?? args.sql,
        dialect: args.dialect ?? 'postgres',
        source: 'post',
      });
    }

    case 'mcp_and_regex_security_audit': {
      const m = String(args.mode || 'mcp_config').toLowerCase();
      if (m === 'regex_redos') {
        const flagsHint = typeof args.filename === 'string' && /^[gimsuydv]+$/i.test(args.filename) ? args.filename : '';
        return auditRegexRedos({
          pattern: args.content ?? args.pattern,
          flags: args.flags ?? flagsHint,
          flavor: args.flavor ?? 'javascript',
        });
      }
      if (m === 'dependencies') {
        const fmt = /requirements\.txt/i.test(String(args.filename || ''))
          ? 'requirements.txt'
          : /package\.json/i.test(String(args.filename || ''))
            ? 'package.json'
            : (args.format ?? 'auto');
        return auditDependencyManifest({
          content: args.content ?? args.manifest,
          format: fmt,
          source: 'post',
        });
      }
      if (m !== 'mcp_config') {
        const err = new Error(`Invalid mode "${args.mode}". Expected "mcp_config", "regex_redos", or "dependencies".`);
        err.statusCode = 400;
        err.code = 'INVALID_MODE';
        throw err;
      }
      return auditMcpConfig({
        content: args.content ?? args.text,
        filename: args.filename ?? 'mcp.json',
        turnsPerDay: args.turnsPerDay ?? 50,
        source: 'post',
      });
    }

    case 'realtime_market_onchain_intel': {
      const m = String(args.mode || 'token_risk').toLowerCase();
      if (m === 'token_risk') {
        return await analyzeTokenRiskVerdict({
          tokenAddress: args.query || args.tokenAddress || '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
          chain: args.chain || 'base',
        });
      }
      if (m === 'evm_gas') {
        return await getEvmWalletGasIntel({
          chain: args.chain || 'base',
          address: args.query || args.address || null,
        });
      }
      if (m === 'funding_pulse') {
        return await getCryptoFundingPulse({
          symbol: args.query || args.symbol || null,
          limit: args.limit ?? 10,
        });
      }
      if (m === 'crypto_news') {
        return await getCryptoNewsDigest({
          query: args.query || '',
          limit: args.limit ?? 15,
        });
      }
      if (m === 'fx_stablecoin') {
        const baseCcy = args.query && /^[a-z]{3}$/i.test(args.query.trim()) ? args.query.trim().toUpperCase() : 'USD';
        const syms = args.chain && /^[a-z,\s]+$/i.test(args.chain) && !['base', 'ethereum', 'arbitrum', 'solana', 'bsc', 'all'].includes(args.chain.toLowerCase()) ? args.chain : null;
        return await getFxStablecoinRates({ base: baseCcy, symbols: syms, amount: 1 });
      }
      const err = new Error(`Invalid mode "${args.mode}". Expected "token_risk", "evm_gas", "funding_pulse", "crypto_news", or "fx_stablecoin".`);
      err.statusCode = 400;
      err.code = 'INVALID_MODE';
      throw err;
    }

    case 'live_web_verify_and_lookup': {
      const m = String(args.mode || 'email_verify').toLowerCase();
      const q = String(args.query || '').trim();
      if (m === 'email_verify') {
        return await verifyEmailDeliverability({ email: q });
      }
      if (m === 'weather_alerts') {
        const coordMatch = q.match(/^(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)$/);
        const days = args.options && /^\d+$/.test(String(args.options).trim()) ? Number(args.options) : 7;
        if (coordMatch) {
          return await getWeatherAlerts({ lat: Number(coordMatch[1]), lon: Number(coordMatch[2]), days });
        }
        return await getWeatherAlerts({ city: q, days });
      }
      if (m === 'domain_rdap') {
        return await lookupDomainWhoisRdap({ domain: q });
      }
      if (m === 'sec_ofac') {
        return await screenSecOfacCompliance({
          query: q,
          forms: args.options && String(args.options).trim() ? String(args.options).trim() : '10-K,10-Q,8-K',
          limit: 10,
        });
      }
      const err = new Error(`Invalid mode "${args.mode}". Expected "email_verify", "weather_alerts", "domain_rdap", or "sec_ofac".`);
      err.statusCode = 400;
      err.code = 'INVALID_MODE';
      throw err;
    }

    case 'webin_defi_prediction_intel': {
      const m = String(args.mode || 'prediction_odds').toLowerCase();
      const q = String(args.query || '').trim();
      const opt = String(args.options || '').trim();
      const numOpt = /^\d+$/.test(opt) ? Number(opt) : null;
      if (m === 'prediction_odds') {
        return await getPredictionMarketOdds({ query: q, limit: numOpt || 10 });
      }
      if (m === 'defi_yield') {
        const stableOnly = /stable/i.test(opt);
        return await getDefiYieldTvl({
          chain: args.chain || null,
          protocol: q || null,
          stablecoinOnly: stableOnly,
          limit: numOpt || 10,
        });
      }
      if (m === 'solana_wallet') {
        return await getSolanaWalletIntel({ address: q, limit: numOpt || 10 });
      }
      if (m === 'ens_basename') {
        return await resolveEnsBasename({ query: q });
      }
      if (m === 'evm_tx_decode') {
        return await decodeEvmTxReceipt({ txHash: q, chain: args.chain || 'base' });
      }
      const err = new Error(`Invalid mode "${args.mode}". Expected "prediction_odds", "defi_yield", "solana_wallet", "ens_basename", or "evm_tx_decode".`);
      err.statusCode = 400;
      err.code = 'INVALID_MODE';
      throw err;
    }

    case 'webin_research_osv_infra_intel': {
      const m = String(args.mode || 'tech_research').toLowerCase();
      const q = String(args.query || '').trim();
      const opt = String(args.options || '').trim();
      const numOpt = /^\d+$/.test(opt) ? Number(opt) : null;
      if (m === 'web_batch_extract') {
        return await extractWebBatch({ urls: q, maxCharsPerUrl: numOpt && numOpt >= 200 ? numOpt : 4000 });
      }
      if (m === 'tech_research') {
        return await searchTechResearch({ query: q, limit: numOpt || 5 });
      }
      if (m === 'osv_vuln') {
        return await lookupOsvVulnerabilities({
          ecosystem: args.ecosystem || 'npm',
          package: q,
          version: opt || null,
        });
      }
      if (m === 'ip_asn_intel') {
        return await analyzeIpAsnThreatIntel({ ip: q });
      }
      if (m === 'github_releases') {
        return await getGithubReleasePulse({ repo: q, limit: numOpt || 10, env: {} });
      }
      const err = new Error(`Invalid mode "${args.mode}". Expected "web_batch_extract", "tech_research", "osv_vuln", "ip_asn_intel", or "github_releases".`);
      err.statusCode = 400;
      err.code = 'INVALID_MODE';
      throw err;
    }

    default: {
      const err = new Error(`Unknown MCP tool: ${toolName}`);
      err.statusCode = 404;
      err.code = 'UNKNOWN_TOOL';
      throw err;
    }
  }
}
