import { monitorSaasTargets } from './actors/saas_pricing.js';
import { collectKoreaCorporateSignals } from './actors/kr_corporate.js';
import { collectAiModelMcpSecurityIntel } from './actors/ai_mcp_intel.js';
import {
  DEFAULT_BROKEN_LLM_JSON_SAMPLE,
  DEFAULT_GITHUB_PREVIEW_REPO,
  DEFAULT_TROJAN_SAMPLE,
  DEFAULT_UNSAFE_URL_SAMPLE,
  analyzeGithubRepoDueDiligence,
  auditDomainDnsEmailSecurity,
  checkUrlPhishingSsrfSafety,
  convertUrlToCleanMarkdown,
  generatePackageOsvRiskBrief,
  repairAndValidateLlmJson,
  scanPromptInjectionUnicode,
  validateGithubRepoSlug,
} from './utilities.js';
import {
  DEFAULT_CRON_SAMPLE,
  DEFAULT_MARKDOWN_TABLE_SAMPLE,
  DEFAULT_PII_REDACT_SAMPLE,
  DEFAULT_REDOS_PATTERN_SAMPLE,
  DEFAULT_UNSAFE_JWT_SAMPLE,
  DEFAULT_UNSAFE_MANIFEST_SAMPLE,
  DEFAULT_UNSAFE_MCP_CONFIG_SAMPLE,
  DEFAULT_UNSAFE_SQL_SAMPLE,
  auditDependencyManifest,
  auditHttpSecurityHeaders,
  auditJwtToken,
  auditMcpConfig,
  auditRegexRedos,
  auditRobotsAndLlms,
  explainCronSchedule,
  extractMarkdownTablesToJson,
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
  DEFAULT_GUARDRAIL_BATCH_SAMPLE,
  DEFAULT_GUARDRAIL_BATCH_SQL_SAMPLE,
  extractStructuredWeb,
  runGuardrailBatch,
} from './painkillers_v28.js';
import {
  checkAiLlmFailover,
  checkCloudStackHealth,
  checkGlobalInternetOutages,
} from './cloud_status_v29.js';
import {
  checkSecurityHeadersBatch,
  checkSecurityHeadersCompat,
  getSec13FQoqDiff,
  getSecForm4InsiderBuys,
} from './sec_asm_v210.js';
import {
  BASE_MAINNET_CAIP2,
  BASE_RECIPIENT_EIP55,
  BASE_USDC_CONTRACT,
  CAPABILITY_CATALOG,
  HOMEPAGE_URL,
  MCPIZE_PAID_TOOLS,
  REPO_URL,
  SUPPORT_EMAIL,
} from './pricing_catalog.js';

export const PREVIEW_CACHE_TTL_SECONDS = 300;

export const PREVIEW_DATASET_MAP = {
  'prompt-injection-scan': {
    dataset: 'prompt-injection-scan',
    toolName: 'prompt_injection_unicode_firewall',
    title: 'Prompt Injection & Unicode Tag Firewall (Free Live Preview)',
    previewPath: '/v1/preview/prompt-injection-scan',
  },
  'url-safety-check': {
    dataset: 'url-safety-check',
    toolName: 'url_phishing_ssrf_safety_check',
    title: 'URL Phishing & SSRF Safety Check (Free Live Preview)',
    previewPath: '/v1/preview/url-safety-check',
  },
  'json-repair-validate': {
    dataset: 'json-repair-validate',
    toolName: 'llm_json_repair_and_validate',
    title: 'LLM JSON Repair & Schema Validator (Free Live Preview)',
    previewPath: '/v1/preview/json-repair-validate',
  },
  'url-to-markdown': {
    dataset: 'url-to-markdown',
    toolName: 'url_to_clean_markdown',
    title: 'URL to Clean Agent-Ready Markdown (Free Live Preview)',
    previewPath: '/v1/preview/url-to-markdown',
  },
  'github-repo-intel': {
    dataset: 'github-repo-intel',
    toolName: 'github_repo_due_diligence',
    title: 'GitHub Repo Due Diligence & Health Intel (Free Live Preview)',
    previewPath: '/v1/preview/github-repo-intel',
  },
  'domain-security-audit': {
    dataset: 'domain-security-audit',
    toolName: 'domain_dns_email_security_audit',
    title: 'Domain DNS, Email & Web Security Audit (Free Live Preview)',
    previewPath: '/v1/preview/domain-security-audit',
  },
  'package-risk-brief': {
    dataset: 'package-risk-brief',
    toolName: 'package_osv_risk_brief',
    title: 'Package OSV Vulnerability & Maintenance Risk Brief (Free Live Preview)',
    previewPath: '/v1/preview/package-risk-brief',
  },
  'ai-mcp-intel': {
    dataset: 'ai-mcp-intel',
    toolName: 'ai_model_mcp_security_intel',
    title: 'AI Model Pricing & MCP Security CVE Intel (Free Live Preview)',
    previewPath: '/v1/preview/ai-mcp-intel',
  },
  'saas-pricing': {
    dataset: 'saas-pricing',
    toolName: 'saas_pricing_changelog_monitor',
    title: 'SaaS Pricing & Changelog Monitor (Free Live Preview)',
    previewPath: '/v1/preview/saas-pricing',
  },
  'kr-corporate-signals': {
    dataset: 'kr-corporate-signals',
    toolName: 'kr_corporate_public_signals',
    title: 'Korea Corporate Public Signals & KRX Snapshot (Free Live Preview)',
    previewPath: '/v1/preview/kr-corporate-signals',
  },
  'pii-secret-redact': {
    dataset: 'pii-secret-redact',
    toolName: 'pii_secret_redactor',
    title: 'PII & 38+ API Secret Redactor (Free Live Preview)',
    previewPath: '/v1/preview/pii-secret-redact',
  },
  'sql-safety-lint': {
    dataset: 'sql-safety-lint',
    toolName: 'sql_safety_lint',
    title: 'Read-Only SQL Safety Guard for Text-to-SQL (Free Live Preview)',
    previewPath: '/v1/preview/sql-safety-lint',
  },
  'cron-schedule-explain': {
    dataset: 'cron-schedule-explain',
    toolName: 'cron_schedule_explain',
    title: 'Cron Expression Validator & Next-10 UTC Explainer (Free Live Preview)',
    previewPath: '/v1/preview/cron-schedule-explain',
  },
  'jwt-inspect-audit': {
    dataset: 'jwt-inspect-audit',
    toolName: 'jwt_inspect_audit',
    title: 'Offline JWT Header/Payload Security Auditor (Free Live Preview)',
    previewPath: '/v1/preview/jwt-inspect-audit',
  },
  'markdown-table-to-json': {
    dataset: 'markdown-table-to-json',
    toolName: 'markdown_table_to_json',
    title: 'GFM Markdown Table & Code Block to Typed JSON (Free Live Preview)',
    previewPath: '/v1/preview/markdown-table-to-json',
  },
  'regex-redos-audit': {
    dataset: 'regex-redos-audit',
    toolName: 'regex_redos_audit',
    title: 'Static Regex ReDoS Backtracking Analyzer (Free Live Preview)',
    previewPath: '/v1/preview/regex-redos-audit',
  },
  'robots-llms-audit': {
    dataset: 'robots-llms-audit',
    toolName: 'robots_llms_audit',
    title: 'AI Crawler robots.txt, llms.txt & Sitemap Audit (Free Live Preview)',
    previewPath: '/v1/preview/robots-llms-audit',
  },
  'http-headers-audit': {
    dataset: 'http-headers-audit',
    toolName: 'http_headers_audit',
    title: 'HTTP/HTTPS Security Headers & CORS Grader (Free Live Preview)',
    previewPath: '/v1/preview/http-headers-audit',
  },
  'dependency-manifest-audit': {
    dataset: 'dependency-manifest-audit',
    toolName: 'dependency_manifest_audit',
    title: 'package.json & requirements.txt Supply-Chain Audit (Free Live Preview)',
    previewPath: '/v1/preview/dependency-manifest-audit',
  },
  'mcp-config-audit': {
    dataset: 'mcp-config-audit',
    toolName: 'mcp_config_audit',
    title: 'Remote Webin MCP Guard Config & Token Cost Audit (Free Live Preview)',
    previewPath: '/v1/preview/mcp-config-audit',
  },
  'token-risk-verdict': {
    dataset: 'token-risk-verdict',
    toolName: 'token_risk_verdict',
    title: 'Base/EVM/Solana Token Risk Verdict — DexScreener + GoPlus (Free Live Preview)',
    previewPath: '/v1/preview/token-risk-verdict',
  },
  'email-verify': {
    dataset: 'email-verify',
    toolName: 'email_deliverability_verify',
    title: 'Email Deliverability, MX/SPF/DMARC & Disposable Verify (Free Live Preview)',
    previewPath: '/v1/preview/email-verify',
  },
  'evm-wallet-gas-intel': {
    dataset: 'evm-wallet-gas-intel',
    toolName: 'evm_wallet_gas_intel',
    title: 'Base / Ethereum / Arbitrum EIP-1559 Gas & Wallet RPC Intel (Free Live Preview)',
    previewPath: '/v1/preview/evm-wallet-gas-intel',
  },
  'crypto-funding-pulse': {
    dataset: 'crypto-funding-pulse',
    toolName: 'crypto_funding_pulse',
    title: 'Hyperliquid + OKX Perp Funding Rates & Fear/Greed Pulse (Free Live Preview)',
    previewPath: '/v1/preview/crypto-funding-pulse',
  },
  'crypto-news-digest': {
    dataset: 'crypto-news-digest',
    toolName: 'crypto_news_digest',
    title: 'Live Crypto News RSS Digest & Sentiment Tagger (Free Live Preview)',
    previewPath: '/v1/preview/crypto-news-digest',
  },
  'weather-alerts': {
    dataset: 'weather-alerts',
    toolName: 'weather_alerts',
    title: 'Global Open-Meteo Forecast & NOAA/NWS Severe Weather Alerts (Free Live Preview)',
    previewPath: '/v1/preview/weather-alerts',
  },
  'fx-stablecoin-rates': {
    dataset: 'fx-stablecoin-rates',
    toolName: 'fx_stablecoin_rates',
    title: '160+ Fiat FX Rates & DefiLlama Stablecoin Peg Health (Free Live Preview)',
    previewPath: '/v1/preview/fx-stablecoin-rates',
  },
  'domain-whois-rdap': {
    dataset: 'domain-whois-rdap',
    toolName: 'domain_whois_rdap',
    title: 'Authoritative IANA/TLD RDAP WHOIS & Domain Age Lookup (Free Live Preview)',
    previewPath: '/v1/preview/domain-whois-rdap',
  },
  'sec-ofac-compliance': {
    dataset: 'sec-ofac-compliance',
    toolName: 'sec_ofac_compliance',
    title: 'SEC EDGAR EFTS Filings & OFAC Sanctions Compliance Screen (Free Live Preview)',
    previewPath: '/v1/preview/sec-ofac-compliance',
  },
  'web-batch-extract': {
    dataset: 'web-batch-extract',
    toolName: 'web_batch_extract',
    title: 'SSRF-Safe Parallel Web Batch Extract 1-5 URLs -> Markdown (Free Live Preview)',
    previewPath: '/v1/preview/web-batch-extract',
  },
  'prediction-market-odds': {
    dataset: 'prediction-market-odds',
    toolName: 'prediction_market_odds',
    title: 'Polymarket, Kalshi v2 & Manifold Prediction Odds Consensus (Free Live Preview)',
    previewPath: '/v1/preview/prediction-market-odds',
  },
  'defi-yield-tvl': {
    dataset: 'defi-yield-tvl',
    toolName: 'defi_yield_tvl',
    title: 'DefiLlama Risk-Filtered DeFi Yields & Protocol TVL (Free Live Preview)',
    previewPath: '/v1/preview/defi-yield-tvl',
  },
  'solana-wallet-intel': {
    dataset: 'solana-wallet-intel',
    toolName: 'solana_wallet_intel',
    title: 'Solana Mainnet SOL, USDC/SPL & Epoch Health RPC Intel (Free Live Preview)',
    previewPath: '/v1/preview/solana-wallet-intel',
  },
  'tech-research-search': {
    dataset: 'tech-research-search',
    toolName: 'tech_research_search',
    title: 'Hacker News Algolia, arXiv & Wikipedia Research Meta-Search (Free Live Preview)',
    previewPath: '/v1/preview/tech-research-search',
  },
  'osv-vuln-lookup': {
    dataset: 'osv-vuln-lookup',
    toolName: 'osv_vuln_lookup',
    title: 'Google OSV.dev Multi-Ecosystem CVE/GHSA Vulnerability Lookup (Free Live Preview)',
    previewPath: '/v1/preview/osv-vuln-lookup',
  },
  'ip-asn-threat-intel': {
    dataset: 'ip-asn-threat-intel',
    toolName: 'ip_asn_threat_intel',
    title: 'IPv4/IPv6 ASN, RIR, Geo, Bogon & Cloud Hosting Intel (Free Live Preview)',
    previewPath: '/v1/preview/ip-asn-threat-intel',
  },
  'ens-basename-resolve': {
    dataset: 'ens-basename-resolve',
    toolName: 'ens_basename_resolve',
    title: 'ENS (.eth), Base Basenames (.base.eth) & 0x Reverse Resolve (Free Live Preview)',
    previewPath: '/v1/preview/ens-basename-resolve',
  },
  'evm-tx-receipt-decode': {
    dataset: 'evm-tx-receipt-decode',
    toolName: 'evm_tx_receipt_decode',
    title: 'Base/ETH/Arbitrum Tx Receipt, Gas & ERC-20 Log Decoder (Free Live Preview)',
    previewPath: '/v1/preview/evm-tx-receipt-decode',
  },
  'github-release-pulse': {
    dataset: 'github-release-pulse',
    toolName: 'github_release_pulse',
    title: 'GitHub Releases Cadence, Downloads & Breaking-Change Pulse (Free Live Preview)',
    previewPath: '/v1/preview/github-release-pulse',
  },
  'guardrail-batch': {
    dataset: 'guardrail-batch',
    toolName: 'guardrail_batch',
    title: 'Atomic <2ms LLM Guardrail Middleware: Prompt Injection + PII/Secrets + SSRF + SQL (Free Live Preview)',
    previewPath: '/v1/preview/guardrail-batch',
  },
  'structured-web-extract': {
    dataset: 'structured-web-extract',
    toolName: 'structured_web_extract',
    title: 'Structured Webpage JSON, Prices, Tables, Contacts & Fields Extractor (Free Live Preview)',
    previewPath: '/v1/preview/structured-web-extract',
  },
  'ai-llm-failover': {
    dataset: 'ai-llm-failover',
    toolName: 'ai_llm_failover_check',
    title: 'AI & LLM Stack Failover Health Router — OpenAI/Anthropic/Cloudflare/Stripe (Free Live Preview)',
    previewPath: '/v1/preview/status/ai-failover',
  },
  'cloud-stack-health': {
    dataset: 'cloud-stack-health',
    toolName: 'cloud_stack_health',
    title: 'Custom Multi-Vendor Cloud & SaaS Stack Health Score 0-100 (Free Live Preview)',
    previewPath: '/v1/preview/status/stack-health',
  },
  'global-internet-outages': {
    dataset: 'global-internet-outages',
    toolName: 'global_internet_outages',
    title: 'Global Internet Outages Radar (IODA v2) & 20-Vendor Live Incidents (Free Live Preview)',
    previewPath: '/v1/preview/status/internet-outages',
  },
  'sec-13f-qoq-diff': {
    dataset: 'sec-13f-qoq-diff',
    toolName: 'sec_13f_qoq_diff',
    title: 'SEC 13F-HR CUSIP-Deduped QoQ Institutional Portfolio Diff (Free Live Preview)',
    previewPath: '/v1/preview/sec/13f-qoq-diff',
  },
  'sec-form4-insider-buys': {
    dataset: 'sec-form4-insider-buys',
    toolName: 'sec_form4_insider_buys',
    title: 'SEC Form 4 C-Suite Open-Market Buys Feed >= $250k (Free Live Preview)',
    previewPath: '/v1/preview/sec/form4-insider-buys-feed',
  },
  'security-headers-compat': {
    dataset: 'security-headers-compat',
    toolName: 'security_headers_compat',
    title: 'SecurityHeaders.com Drop-In Replacement Grader & Framework Fixes (Free Live Preview)',
    previewPath: '/v1/preview/security-headers-compat',
  },
  'security-headers-batch': {
    dataset: 'security-headers-batch',
    toolName: 'security_headers_batch',
    title: 'CI/CD 20-URL Batch Security Headers Gate (Free Live Preview)',
    previewPath: '/v1/preview/security-headers-batch',
  },
};

const DATASET_ALIASES = {
  'sec-13f-qoq-diff': 'sec-13f-qoq-diff',
  sec_13f_qoq_diff: 'sec-13f-qoq-diff',
  'sec-form4-insider-buys': 'sec-form4-insider-buys',
  sec_form4_insider_buys: 'sec-form4-insider-buys',
  'sec-form4-insider-buys-feed': 'sec-form4-insider-buys',
  'security-headers-compat': 'security-headers-compat',
  security_headers_compat: 'security-headers-compat',
  'security-headers-batch': 'security-headers-batch',
  security_headers_batch: 'security-headers-batch',
  'ai-llm-failover': 'ai-llm-failover',
  ai_llm_failover: 'ai-llm-failover',
  ai_llm_failover_check: 'ai-llm-failover',
  webin_ai_llm_failover_check: 'ai-llm-failover',
  'cloud-stack-health': 'cloud-stack-health',
  cloud_stack_health: 'cloud-stack-health',
  webin_cloud_stack_health: 'cloud-stack-health',
  'global-internet-outages': 'global-internet-outages',
  global_internet_outages: 'global-internet-outages',
  webin_global_internet_outages: 'global-internet-outages',
  'guardrail-batch': 'guardrail-batch',
  guardrail_batch: 'guardrail-batch',
  webin_llm_guardrail_batch: 'guardrail-batch',
  'structured-web-extract': 'structured-web-extract',
  structured_web_extract: 'structured-web-extract',
  webin_structured_web_extract: 'structured-web-extract',
  'web-batch-extract': 'web-batch-extract',
  web_batch_extract: 'web-batch-extract',
  'prediction-market-odds': 'prediction-market-odds',
  prediction_market_odds: 'prediction-market-odds',
  'defi-yield-tvl': 'defi-yield-tvl',
  defi_yield_tvl: 'defi-yield-tvl',
  'solana-wallet-intel': 'solana-wallet-intel',
  solana_wallet_intel: 'solana-wallet-intel',
  'tech-research-search': 'tech-research-search',
  tech_research_search: 'tech-research-search',
  'osv-vuln-lookup': 'osv-vuln-lookup',
  osv_vuln_lookup: 'osv-vuln-lookup',
  'ip-asn-threat-intel': 'ip-asn-threat-intel',
  ip_asn_threat_intel: 'ip-asn-threat-intel',
  'ens-basename-resolve': 'ens-basename-resolve',
  ens_basename_resolve: 'ens-basename-resolve',
  'evm-tx-receipt-decode': 'evm-tx-receipt-decode',
  evm_tx_receipt_decode: 'evm-tx-receipt-decode',
  'github-release-pulse': 'github-release-pulse',
  github_release_pulse: 'github-release-pulse',
  'token-risk-verdict': 'token-risk-verdict',
  token_risk_verdict: 'token-risk-verdict',
  'email-verify': 'email-verify',
  email_deliverability_verify: 'email-verify',
  'evm-wallet-gas-intel': 'evm-wallet-gas-intel',
  evm_wallet_gas_intel: 'evm-wallet-gas-intel',
  'crypto-funding-pulse': 'crypto-funding-pulse',
  crypto_funding_pulse: 'crypto-funding-pulse',
  'crypto-news-digest': 'crypto-news-digest',
  crypto_news_digest: 'crypto-news-digest',
  'weather-alerts': 'weather-alerts',
  weather_alerts: 'weather-alerts',
  'fx-stablecoin-rates': 'fx-stablecoin-rates',
  fx_stablecoin_rates: 'fx-stablecoin-rates',
  'domain-whois-rdap': 'domain-whois-rdap',
  domain_whois_rdap: 'domain-whois-rdap',
  'sec-ofac-compliance': 'sec-ofac-compliance',
  sec_ofac_compliance: 'sec-ofac-compliance',
  'ai-mcp-intel': 'ai-mcp-intel',
  ai_model_mcp_security_intel: 'ai-mcp-intel',
  'kr-corporate-signals': 'kr-corporate-signals',
  kr_corporate_public_signals: 'kr-corporate-signals',
  'saas-pricing': 'saas-pricing',
  saas_pricing_changelog_monitor: 'saas-pricing',
  'url-to-markdown': 'url-to-markdown',
  url_to_clean_markdown: 'url-to-markdown',
  'domain-security-audit': 'domain-security-audit',
  domain_dns_email_security_audit: 'domain-security-audit',
  'package-risk-brief': 'package-risk-brief',
  package_osv_risk_brief: 'package-risk-brief',
  'prompt-injection-scan': 'prompt-injection-scan',
  prompt_injection_unicode_firewall: 'prompt-injection-scan',
  'github-repo-intel': 'github-repo-intel',
  github_repo_due_diligence: 'github-repo-intel',
  'url-safety-check': 'url-safety-check',
  url_phishing_ssrf_safety_check: 'url-safety-check',
  'json-repair-validate': 'json-repair-validate',
  llm_json_repair_and_validate: 'json-repair-validate',
  'pii-secret-redact': 'pii-secret-redact',
  pii_secret_redactor: 'pii-secret-redact',
  'sql-safety-lint': 'sql-safety-lint',
  sql_safety_lint: 'sql-safety-lint',
  'cron-schedule-explain': 'cron-schedule-explain',
  cron_schedule_explain: 'cron-schedule-explain',
  'jwt-inspect-audit': 'jwt-inspect-audit',
  jwt_inspect_audit: 'jwt-inspect-audit',
  'markdown-table-to-json': 'markdown-table-to-json',
  markdown_table_to_json: 'markdown-table-to-json',
  'regex-redos-audit': 'regex-redos-audit',
  regex_redos_audit: 'regex-redos-audit',
  'robots-llms-audit': 'robots-llms-audit',
  robots_llms_audit: 'robots-llms-audit',
  'http-headers-audit': 'http-headers-audit',
  http_headers_audit: 'http-headers-audit',
  'dependency-manifest-audit': 'dependency-manifest-audit',
  dependency_manifest_audit: 'dependency-manifest-audit',
  'mcp-config-audit': 'mcp-config-audit',
  mcp_config_audit: 'mcp-config-audit',
};

const sampleCache = new Map();

export function normalizePreviewDataset(input) {
  if (input === undefined || input === null || input === '') return 'ai-mcp-intel';
  const key = String(input).trim().toLowerCase();
  return DATASET_ALIASES[key] || null;
}

export function buildUpgradeBlock({ dataset, toolName }) {
  const cap = CAPABILITY_CATALOG[toolName] || {};
  const mcpToolName = cap.mcpTool || toolName;
  const paidMeta = MCPIZE_PAID_TOOLS[mcpToolName] || { priceUsdc: '0.01', priceUsd: 0.01 };
  const priceDisplay = `$${paidMeta.priceUsdc} USDC`;

  return {
    message: `Free live preview is capped. Call the full uncapped MCP tool "${mcpToolName}" via MCPize using either a Stripe subscription or x402 pay-per-call (${priceDisplay} on Base Mainnet) — zero API keys required.`,
    mcpTool: mcpToolName,
    mcpMode: cap.mcpMode || null,
    exampleArguments: cap.exampleInput || {},
    billing: {
      platform: 'MCPize',
      dualRail: true,
      stripeSubscription: 'Available on MCPize Marketplace',
      x402: {
        protocol: 'x402',
        network: 'base',
        caip2: BASE_MAINNET_CAIP2,
        asset: 'usdc',
        usdcContract: BASE_USDC_CONTRACT,
        recipient: BASE_RECIPIENT_EIP55,
        priceUsdc: paidMeta.priceUsdc,
        priceUsd: paidMeta.priceUsd,
      },
    },
    availableFreePreviewDatasets: Object.keys(PREVIEW_DATASET_MAP),
    activeDataset: dataset,
    docs: HOMEPAGE_URL,
    repository: REPO_URL,
    support: SUPPORT_EMAIL,
  };
}

async function fetchAiMcpIntelPreviewSample() {
  const raw = await collectAiModelMcpSecurityIntel({
    includeModelPricing: true,
    topModelsLimit: 3,
    includeMcpEcosystem: false,
    includeSecurityAudit: true,
    auditPackages: [
      { name: '@modelcontextprotocol/sdk', ecosystem: 'npm' },
      { name: 'langchain-core', ecosystem: 'PyPI' },
    ],
    includeHuggingFaceTrending: false,
  });

  const topModels = (raw.modelCatalog?.newestReleases || []).slice(0, 3).map((m) => ({
    id: m.id,
    name: m.name,
    provider: m.provider,
    contextLength: m.contextLength,
    promptUsdPer1M: m.promptUsdPer1M,
    completionUsdPer1M: m.completionUsdPer1M,
    blendedUsdPer1M: m.blendedUsdPer1M,
    isOpenWeight: m.isOpenWeight,
    createdAt: m.createdAt,
  }));

  const audits = raw.securityAudit?.packageAudits || [];
  const osvCves = [];
  for (const pkgAudit of audits) {
    const first = pkgAudit.latestVulnerabilities?.[0];
    if (first && osvCves.length < 2) {
      osvCves.push({
        package: pkgAudit.package,
        ecosystem: pkgAudit.ecosystem,
        id: first.id,
        cveIds: first.cveIds,
        severity: first.severity,
        summary: first.summary,
        publishedAt: first.publishedAt,
        fixedVersions: first.fixedVersions,
        advisoryUrl: first.advisoryUrl,
      });
    }
  }
  if (osvCves.length < 2) {
    for (const pkgAudit of audits) {
      for (const vuln of (pkgAudit.latestVulnerabilities || []).slice(1)) {
        if (osvCves.length >= 2) break;
        osvCves.push({
          package: pkgAudit.package,
          ecosystem: pkgAudit.ecosystem,
          id: vuln.id,
          cveIds: vuln.cveIds,
          severity: vuln.severity,
          summary: vuln.summary,
          publishedAt: vuln.publishedAt,
          fixedVersions: vuln.fixedVersions,
          advisoryUrl: vuln.advisoryUrl,
        });
      }
      if (osvCves.length >= 2) break;
    }
  }

  return {
    cacheable: topModels.length > 0 && osvCves.length > 0,
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      modelCatalog: {
        totalCatalogModels: raw.modelCatalog?.totalCatalogModels ?? 0,
        openWeightCount: raw.modelCatalog?.openWeightCount ?? 0,
        topModelsReturned: topModels.length,
        topModels,
      },
      securityAudit: {
        osvApiUrl: raw.securityAudit?.osvApiUrl || 'https://api.osv.dev/v1/query',
        packagesAuditedInPreview: raw.securityAudit?.packagesAudited ?? 0,
        totalVulnerabilitiesInPreviewedPackages: raw.securityAudit?.totalVulnerabilitiesFound ?? 0,
        osvCvesReturned: osvCves.length,
        osvCves,
      },
      limitsApplied: {
        maxModels: 3,
        maxOsvCves: 2,
        omittedInFreePreview: [
          'Full 450+ live AI model catalog with provider, context, and cost filters',
          'Cheapest paid models & longest context window rankings',
          'Official MCP Registry servers & npm/PyPI MCP SDK telemetry',
          'Full 8-package AI/MCP CVE audit & GitHub npm advisories',
          'HuggingFace trending open-weight models',
        ],
      },
    },
  };
}

async function fetchKrCorporatePreviewSample() {
  const raw = await collectKoreaCorporateSignals({
    tickers: ['005930'],
    includeMarketOverview: true,
    marketLeadersLimit: 3,
    includeKrxRegistry: false,
    includeDartTodayRss: false,
    includeKrTechSignals: false,
    disclosuresPerTicker: 2,
    newsPerTicker: 1,
  });

  const kospi = raw.marketOverview?.indices?.KOSPI || null;
  const samsung = raw.companyProfiles?.[0] || null;
  const recentDisclosures = (samsung?.disclosures || []).slice(0, 2);

  return {
    cacheable: Boolean(kospi?.closePrice > 0 && samsung?.valuation?.closePriceKrw > 0),
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      marketOverview: {
        KOSPI: kospi,
      },
      companySnapshot: samsung
        ? {
            ticker: samsung.ticker,
            companyNameKo: samsung.companyNameKo,
            companyNameEn: samsung.companyNameEn,
            exchange: samsung.exchange,
            valuation: {
              closePriceKrw: samsung.valuation?.closePriceKrw ?? null,
              changeKrw: samsung.valuation?.changeKrw ?? null,
              changePct: samsung.valuation?.changePct ?? null,
              marketCapDisplay: samsung.valuation?.marketCapDisplay ?? null,
              per: samsung.valuation?.per ?? null,
              pbr: samsung.valuation?.pbr ?? null,
              dividendYieldPct: samsung.valuation?.dividendYieldPct ?? null,
              foreignOwnershipPct: samsung.valuation?.foreignOwnershipPct ?? null,
              localTradedAt: samsung.valuation?.localTradedAt ?? null,
            },
            disclosuresReturned: recentDisclosures.length,
            recentDisclosures,
          }
        : null,
      limitsApplied: {
        maxTickers: 1,
        previewTicker: '005930',
        maxDisclosures: 2,
        omittedInFreePreview: [
          'Arbitrary multi-ticker KRX batch queries (KOSPI / KOSDAQ / KONEX)',
          '4-year annual financial statements (revenue, operating income, ROE, EPS, BPS, dividends)',
          'Official KRX 2,500+ listed companies master registry search',
          'KOSDAQ index & top market-cap leaders',
          'Real-time FSS OpenDART today RSS feed & Korean tech signals',
        ],
      },
    },
  };
}

async function fetchSaasPricingPreviewSample() {
  const items = await monitorSaasTargets({
    targets: [{ vendor: 'GitHub', pricingUrl: 'https://github.com/pricing' }],
    maxChangelogEntries: 0,
    requestTimeoutMs: 12000,
  });

  const item = items[0] || null;
  const cappedPlans = (item?.plans || []).slice(0, 3).map((p) => ({
    tierName: p.tierName,
    canonicalKey: p.canonicalKey,
    priceAmount: p.priceAmount,
    currency: p.currency,
    billingPeriod: p.billingPeriod,
    billingUnit: p.billingUnit,
    priceDisplay: p.priceDisplay,
    description: p.description,
    features: (p.features || []).slice(0, 3),
    totalFeatureCount: p.featureCount ?? (p.features || []).length,
  }));

  return {
    cacheable: Boolean(item && !item.error && cappedPlans.length > 0),
    sample: {
      sourceGeneratedAt: item?.extractedAt || new Date().toISOString(),
      latencyMs: item?.latencyMs ?? null,
      vendor: item?.vendor || 'GitHub',
      pricingUrl: item?.pricingUrl || 'https://github.com/pricing',
      pageTitle: item?.pageTitle || null,
      fingerprint: item?.fingerprint || null,
      pricingSummary: item?.pricingSummary || null,
      plansReturned: cappedPlans.length,
      plans: cappedPlans,
      limitsApplied: {
        maxVendors: 1,
        previewVendor: 'GitHub',
        maxPlans: 3,
        maxFeaturesPerPlan: 3,
        omittedInFreePreview: [
          'Custom SaaS pricingUrl & changelogUrl targets (multi-vendor batch)',
          'Full feature matrices & metered usage/add-on fee extraction',
          'Recent changelog RSS/Atom/HTML entries',
          'SHA-256 snapshot drift diffing against previousSnapshots (price hikes, added/removed tiers)',
        ],
      },
    },
  };
}

async function fetchUrlToMarkdownPreviewSample() {
  let raw;
  try {
    raw = await convertUrlToCleanMarkdown({
      url: 'https://webinstudio-plugins.github.io/webin-studio-products/',
      includeLinks: true,
      maxChars: 580,
    });
  } catch {
    raw = await convertUrlToCleanMarkdown({
      url: 'https://example.com',
      includeLinks: true,
      maxChars: 580,
    });
  }

  const cappedMarkdown = (raw.markdown || '').slice(0, 600);
  const cappedLinks = (raw.topLinks || []).slice(0, 5);

  return {
    cacheable: Boolean(cappedMarkdown.length > 0),
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      url: raw.url,
      finalUrl: raw.finalUrl,
      httpStatus: raw.httpStatus,
      metadata: {
        ...raw.metadata,
        returnedCharCount: cappedMarkdown.length,
        truncated: raw.metadata.originalCharCount > cappedMarkdown.length,
      },
      markdown: cappedMarkdown,
      topLinksReturned: cappedLinks.length,
      topLinks: cappedLinks,
      limitsApplied: {
        previewUrl: raw.url,
        maxChars: 600,
        maxLinks: 5,
        omittedInFreePreview: [
          'Arbitrary public URL extraction (up to 50,000 chars per call)',
          'Configurable includeLinks toggle & custom maxChars budget',
          'Full extracted topLinks list (up to 20 deduplicated links) & full structured tables/code blocks',
        ],
      },
    },
  };
}

async function fetchDomainSecurityAuditPreviewSample() {
  const raw = await auditDomainDnsEmailSecurity({ domain: 'example.com' });
  const cappedActions = (raw.remediationActions || []).slice(0, 2);

  return {
    cacheable: Boolean(raw.domain === 'example.com' && typeof raw.securityScore === 'number'),
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      domain: raw.domain,
      securityScore: raw.securityScore,
      grade: raw.grade,
      scoreBreakdown: raw.scoreBreakdown,
      dns: raw.dns,
      emailSecurity: raw.emailSecurity,
      webSecurity: raw.webSecurity,
      totalRemediationsFound: raw.remediationCount,
      remediationsReturned: cappedActions.length,
      remediationActions: cappedActions,
      limitsApplied: {
        previewDomain: 'example.com',
        maxRemediations: 2,
        omittedInFreePreview: [
          'Arbitrary custom domain DNS, SPF/DMARC & HTTPS security audits',
          'Complete prioritized copy-paste DNS & HTTP remediation checklist',
        ],
      },
    },
  };
}

async function fetchPackageRiskBriefPreviewSample() {
  const raw = await generatePackageOsvRiskBrief({
    name: 'lodash',
    ecosystem: 'npm',
    version: '4.17.20',
  });
  const cappedVulns = (raw.vulnerabilities || []).slice(0, 2);

  return {
    cacheable: Boolean(raw.totalVulnerabilitiesFound > 0 && cappedVulns.length > 0),
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      package: raw.package,
      ecosystem: raw.ecosystem,
      queriedVersion: raw.queriedVersion,
      riskScore: raw.riskScore,
      riskLevel: raw.riskLevel,
      totalVulnerabilitiesFound: raw.totalVulnerabilitiesFound,
      severityBreakdown: raw.severityBreakdown,
      registry: raw.registry,
      recommendation: raw.recommendation,
      vulnerabilitiesReturned: cappedVulns.length,
      vulnerabilities: cappedVulns,
      limitsApplied: {
        previewPackage: 'lodash@4.17.20 (npm)',
        maxCves: 2,
        omittedInFreePreview: [
          'Arbitrary npm, PyPI, Go, crates.io, Maven, NuGet & RubyGems package audits',
          'Full uncapped OSV.dev CVE/GHSA advisory list & version-pinned risk scoring',
        ],
      },
    },
  };
}

async function fetchPromptInjectionPreviewSample({ text = undefined, filename = undefined, strict = true } = {}) {
  const hasCustomText = typeof text === 'string' && text.length > 0;
  const customTextTruncated = hasCustomText && text.length > 500;
  const scanText = hasCustomText ? text.slice(0, 500) : DEFAULT_TROJAN_SAMPLE;
  const targetFilename = filename || (hasCustomText ? 'preview-input.txt' : 'AGENTS.md');

  const raw = scanPromptInjectionUnicode({
    text: scanText,
    filename: targetFilename,
    strict,
    maxTextLength: 2048,
    source: 'post',
  });

  return {
    cacheable: !hasCustomText,
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      ok: raw.ok,
      filename: raw.filename,
      strict: raw.strict,
      input_length: raw.input_length,
      risk_score: raw.risk_score,
      grade: raw.grade,
      safe_for_llm: raw.safe_for_llm,
      hidden_unicode_payloads: raw.hidden_unicode_payloads,
      finding_count: raw.finding_count,
      severity_breakdown: raw.severity_breakdown,
      categories_triggered: raw.categories_triggered,
      findings: raw.findings,
      sanitized_text: raw.sanitized_text,
      limitsApplied: {
        mode: hasCustomText ? 'custom_text_preview_500_chars' : 'built_in_trojan_sample',
        maxChars: 500,
        customTextTruncated,
        omittedInFreePreview: [
          'Full 200 KB POST /v1/prompt-injection-scan payloads (and 8 KB GET query payloads)',
          'Batch CI/CD scanning of large AGENTS.md, .cursorrules, CLAUDE.md, and tool outputs',
        ],
      },
    },
  };
}

async function fetchGithubRepoPreviewSample({ repo = undefined, env = {} } = {}) {
  const hasCustomRepo = repo !== undefined && repo !== null && String(repo).trim() !== '';
  const validated = hasCustomRepo
    ? validateGithubRepoSlug(String(repo))
    : validateGithubRepoSlug(DEFAULT_GITHUB_PREVIEW_REPO);
  const isDefaultRepo = validated.fullName.toLowerCase() === DEFAULT_GITHUB_PREVIEW_REPO.toLowerCase();

  const raw = await analyzeGithubRepoDueDiligence({
    repo: validated.fullName,
    env,
  });

  if (isDefaultRepo) {
    return {
      cacheable: Boolean(!raw.rate_limited && raw.repo),
      sample: {
        sourceGeneratedAt: raw.generatedAt,
        latencyMs: raw.latencyMs,
        ok: raw.ok,
        data_source: raw.data_source,
        rate_limited: raw.rate_limited,
        repo: raw.repo,
        html_url: raw.html_url,
        description: raw.description,
        stars: raw.stars,
        forks: raw.forks,
        open_issues: raw.open_issues,
        language: raw.language,
        license: raw.license,
        archived: raw.archived,
        pushed_at: raw.pushed_at,
        latest_release: raw.latest_release,
        health_signals: raw.health_signals,
        security_notes: raw.security_notes,
        limitsApplied: {
          mode: 'default_showcase_repo',
          previewRepo: DEFAULT_GITHUB_PREVIEW_REPO,
          omittedInFreePreview: [
            'Full release, health_signals & security_notes breakdown for arbitrary public GitHub repos (free preview returns summary metadata only for other repos)',
          ],
        },
      },
    };
  }

  // Arbitrary repo in free preview: summary metadata only (omit latest_release, health_signals, security_notes)
  return {
    cacheable: false,
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      ok: raw.ok,
      data_source: raw.data_source,
      rate_limited: raw.rate_limited,
      repo: raw.repo,
      html_url: raw.html_url,
      description: raw.description,
      stars: raw.stars,
      forks: raw.forks,
      open_issues: raw.open_issues,
      language: raw.language,
      license: raw.license,
      archived: raw.archived,
      pushed_at: raw.pushed_at,
      limitsApplied: {
        mode: 'arbitrary_repo_summary_only',
        previewRepo: raw.repo,
        omittedInFreePreview: [
          'latest_release tag/timestamp/URL lookup',
          'health_signals (active_30d, days_since_last_push, has_license, issue_to_star_ratio)',
          'Automated security_notes due-diligence summary',
        ],
      },
    },
  };
}

async function fetchUrlSafetyPreviewSample({ url = undefined } = {}) {
  const hasCustomUrl = typeof url === 'string' && url.trim().length > 0;
  const customUrlTruncated = hasCustomUrl && url.trim().length > 512;
  const targetUrl = hasCustomUrl ? url.trim().slice(0, 512) : DEFAULT_UNSAFE_URL_SAMPLE;

  const raw = checkUrlPhishingSsrfSafety({
    url: targetUrl,
    maxUrlLength: 512,
  });

  return {
    cacheable: !hasCustomUrl,
    sample: {
      sourceGeneratedAt: raw.generatedAt,
      latencyMs: raw.latencyMs,
      ok: raw.ok,
      inputUrl: raw.inputUrl,
      canonicalUrl: raw.canonicalUrl,
      safeToFetch: raw.safeToFetch,
      riskScore: raw.riskScore,
      verdict: raw.verdict,
      parsed: raw.parsed,
      findingCount: raw.findingCount,
      severityBreakdown: raw.severityBreakdown,
      categoriesTriggered: raw.categoriesTriggered,
      findings: raw.findings,
      limitsApplied: {
        mode: hasCustomUrl ? 'custom_url_preview_512_chars' : 'built_in_ssrf_phishing_sample',
        maxUrlLength: 512,
        customUrlTruncated,
        omittedInFreePreview: [
          'Full 8 KB URL inspection on POST/GET /v1/url-safety-check ($0.005 Base USDC)',
          'Uncapped high-throughput CI/agent pre-fetch SSRF & phishing gatekeeping',
        ],
      },
    },
  };
}

async function fetchJsonRepairPreviewSample({ raw = undefined, requiredKeys = undefined } = {}) {
  const hasCustomRaw = typeof raw === 'string' && raw.trim().length > 0;
  const customRawTruncated = hasCustomRaw && raw.length > 1000;
  const targetRaw = hasCustomRaw ? raw.slice(0, 1000) : DEFAULT_BROKEN_LLM_JSON_SAMPLE;
  const targetKeys =
    requiredKeys !== undefined
      ? requiredKeys
      : (hasCustomRaw ? [] : ['status', 'verified', 'items']);

  const result = repairAndValidateLlmJson({
    raw: targetRaw,
    requiredKeys: targetKeys,
    maxRawLength: 1000,
    source: 'post',
  });

  return {
    cacheable: !hasCustomRaw && requiredKeys === undefined,
    sample: {
      sourceGeneratedAt: result.generatedAt,
      latencyMs: result.latencyMs,
      ok: result.ok,
      valid: result.valid,
      repairedJson: result.repairedJson,
      parsed: result.parsed,
      fixesApplied: result.fixesApplied,
      missingRequiredKeys: result.missingRequiredKeys,
      inputLength: result.inputLength,
      repairedLength: result.repairedLength,
      rootType: result.rootType,
      parseError: result.parseError,
      limitsApplied: {
        mode: hasCustomRaw ? 'custom_raw_preview_1000_chars' : 'built_in_broken_llm_json_sample',
        maxChars: 1000,
        customRawTruncated,
        omittedInFreePreview: [
          'Full 200 KB POST /v1/json-repair-validate payloads (and 8 KB GET query payloads) ($0.005 Base USDC)',
          'High-volume structured LLM output repair & schema validation pipelines',
        ],
      },
    },
  };
}

async function fetchPiiSecretRedactPreviewSample({ text = undefined, mode = 'all', placeholderStyle = 'typed' } = {}) {
  const hasCustom = typeof text === 'string' && text.trim().length > 0;
  const targetText = hasCustom ? text.slice(0, 600) : DEFAULT_PII_REDACT_SAMPLE;
  const raw = redactPiiAndSecrets({ text: targetText, mode, placeholderStyle, maxTextLength: 1000, source: 'post' });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_preview_600_chars' : 'built_in_pii_secret_sample',
        maxChars: 600,
        omittedInFreePreview: ['Full 200 KB POST /v1/pii-secret-redact redaction ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchSqlSafetyLintPreviewSample({ sql = undefined, dialect = 'postgres' } = {}) {
  const hasCustom = typeof sql === 'string' && sql.trim().length > 0;
  const targetSql = hasCustom ? sql.slice(0, 600) : DEFAULT_UNSAFE_SQL_SAMPLE;
  const raw = lintSqlSafety({ sql: targetSql, dialect, maxLength: 1000, source: 'post' });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_sql_preview_600_chars' : 'built_in_sqli_sample',
        maxChars: 600,
        omittedInFreePreview: ['Full 100 KB POST /v1/sql-safety-lint Text-to-SQL firewall ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchCronSchedulePreviewSample({ expression = undefined } = {}) {
  const hasCustom = typeof expression === 'string' && expression.trim().length > 0;
  const raw = explainCronSchedule({ expression: hasCustom ? expression.slice(0, 128) : DEFAULT_CRON_SAMPLE, count: 5 });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_cron_preview_5_runs' : 'built_in_cron_sample_5_runs',
        maxRuns: 5,
        omittedInFreePreview: ['Next 10-25 UTC firing runs & custom `from` timestamps on /v1/cron-schedule-explain ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchJwtInspectPreviewSample({ token = undefined } = {}) {
  const hasCustom = typeof token === 'string' && token.trim().length > 0;
  const raw = auditJwtToken({ token: hasCustom ? token.slice(0, 2048) : DEFAULT_UNSAFE_JWT_SAMPLE });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_jwt_preview' : 'built_in_vulnerable_jwt_sample',
        maxChars: 2048,
        omittedInFreePreview: ['Full 32 KB JWT security audit on POST/GET /v1/jwt-inspect-audit ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchMarkdownTablePreviewSample({ markdown = undefined } = {}) {
  const hasCustom = typeof markdown === 'string' && markdown.trim().length > 0;
  const raw = extractMarkdownTablesToJson({
    markdown: hasCustom ? markdown.slice(0, 1000) : DEFAULT_MARKDOWN_TABLE_SAMPLE,
    parseTypes: true,
    maxLength: 1000,
    source: 'post',
  });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_markdown_preview_1000_chars' : 'built_in_gfm_table_sample',
        maxChars: 1000,
        omittedInFreePreview: ['Full 200 KB LLM response multi-table & code-block extraction on /v1/markdown-table-to-json ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchRegexRedosPreviewSample({ pattern = undefined } = {}) {
  const hasCustom = typeof pattern === 'string' && pattern.trim().length > 0;
  const raw = auditRegexRedos({ pattern: hasCustom ? pattern.slice(0, 256) : DEFAULT_REDOS_PATTERN_SAMPLE });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_regex_preview_256_chars' : 'built_in_redos_sample',
        maxChars: 256,
        omittedInFreePreview: ['Full 4 KB regex ReDoS AST analysis on POST/GET /v1/regex-redos-audit ($0.01 Base USDC)'],
      },
    },
  };
}

async function fetchRobotsLlmsPreviewSample() {
  const raw = await auditRobotsAndLlms({ domain: 'cloudflare.com' });
  const cappedBots = (raw.aiBotDirectives || []).slice(0, 5);
  return {
    cacheable: Boolean(raw.domain === 'cloudflare.com'),
    sample: {
      ...raw,
      aiBotDirectives: cappedBots,
      limitsApplied: {
        previewDomain: 'cloudflare.com',
        maxBots: 5,
        omittedInFreePreview: ['Arbitrary public domain robots.txt, llms.txt & full 10-crawler AI bot audit on /v1/robots-llms-audit ($0.01 Base USDC)'],
      },
    },
  };
}

async function fetchHttpHeadersPreviewSample() {
  let raw;
  try {
    raw = await auditHttpSecurityHeaders({ url: 'https://webinstudio-plugins.github.io/webin-studio-products/' });
  } catch {
    raw = await auditHttpSecurityHeaders({ url: 'https://example.com/' });
  }
  return {
    cacheable: Boolean(raw.httpStatus > 0),
    sample: {
      ...raw,
      fixes: (raw.fixes || []).slice(0, 3),
      limitsApplied: {
        previewUrl: raw.url,
        maxFixes: 3,
        omittedInFreePreview: ['Arbitrary public HTTPS URL security header grading & full remediation fixes on /v1/http-headers-audit ($0.01 Base USDC)'],
      },
    },
  };
}

async function fetchDependencyManifestPreviewSample({ content = undefined, format = 'auto' } = {}) {
  const hasCustom = typeof content === 'string' && content.trim().length > 0;
  const raw = auditDependencyManifest({
    content: hasCustom ? content.slice(0, 1000) : DEFAULT_UNSAFE_MANIFEST_SAMPLE,
    format,
    maxLength: 1000,
    source: 'post',
  });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_manifest_preview_1000_chars' : 'built_in_unsafe_package_json_sample',
        maxChars: 1000,
        omittedInFreePreview: ['Full 200 KB package.json / requirements.txt supply-chain & typosquatting audit on /v1/dependency-manifest-audit ($0.01 Base USDC)'],
      },
    },
  };
}

async function fetchMcpConfigAuditPreviewSample({ content = undefined, filename = 'mcp.json' } = {}) {
  const hasCustom = typeof content === 'string' && content.trim().length > 0;
  const raw = auditMcpConfig({
    content: hasCustom ? content.slice(0, 1000) : DEFAULT_UNSAFE_MCP_CONFIG_SAMPLE,
    filename,
    maxLength: 1000,
    source: 'post',
  });
  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_mcp_config_preview_1000_chars' : 'built_in_unsafe_mcp_json_sample',
        maxChars: 1000,
        omittedInFreePreview: ['Full 200 KB mcp.json / AGENTS.md / .cursorrules secret, Unicode backdoor & token cost audit on /v1/mcp-config-audit ($0.01 Base USDC)'],
      },
    },
  };
}

async function fetchTokenRiskPreviewSample() {
  const raw = await analyzeTokenRiskVerdict({
    tokenAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    chain: 'base',
  });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      limitsApplied: {
        previewToken: 'Base USDC (0x833589...2913)',
        omittedInFreePreview: ['Arbitrary Base/ETH/BSC/Arbitrum/Solana token risk audits on /v1/token-risk-verdict ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchEmailVerifyPreviewSample() {
  const raw = await verifyEmailDeliverability({ email: 'support@cloudflare.com' });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      mxRecords: (raw.mxRecords || []).slice(0, 2),
      limitsApplied: {
        previewEmail: 'support@cloudflare.com',
        maxMxRecords: 2,
        omittedInFreePreview: ['Arbitrary email MX/SPF/DMARC/disposable verification on /v1/email-verify ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchEvmWalletGasPreviewSample() {
  const raw = await getEvmWalletGasIntel({ chain: 'base' });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      limitsApplied: {
        previewChain: 'base (gas oracle only)',
        omittedInFreePreview: ['Multi-chain Ethereum/Arbitrum/all gas oracle + arbitrary wallet ETH/USDC balance, nonce & contract/proxy check on /v1/evm-wallet-gas-intel ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchCryptoFundingPreviewSample() {
  const raw = await getCryptoFundingPulse({ symbol: 'BTC', limit: 3 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      crossVenueArb: (raw.crossVenueArb || []).slice(0, 2),
      topPositiveFunding: (raw.topPositiveFunding || []).slice(0, 3),
      topNegativeFunding: (raw.topNegativeFunding || []).slice(0, 3),
      limitsApplied: {
        maxPerps: 3,
        omittedInFreePreview: ['Full top-25 Hyperliquid positive/negative funding APR tables + custom symbol cross-venue arb on /v1/crypto-funding-pulse ($0.003 Base USDC)'],
      },
    },
  };
}

async function fetchCryptoNewsPreviewSample() {
  const raw = await getCryptoNewsDigest({ limit: 3 });
  return {
    cacheable: Boolean(raw.ok && raw.articleCount > 0),
    sample: {
      ...raw,
      articles: (raw.articles || []).slice(0, 3),
      limitsApplied: {
        maxArticles: 3,
        omittedInFreePreview: ['Up to 30 live deduplicated articles + custom keyword Google News search & sentiment filter on /v1/crypto-news-digest ($0.001 Base USDC)'],
      },
    },
  };
}

async function fetchWeatherAlertsPreviewSample() {
  const raw = await getWeatherAlerts({ lat: 40.7128, lon: -74.006, days: 3 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      dailyForecast: (raw.dailyForecast || []).slice(0, 3),
      limitsApplied: {
        previewLocation: 'New York, US (40.7128, -74.0060)',
        maxDays: 3,
        omittedInFreePreview: ['Global city geocoding + full 7-day forecast + custom US NOAA/NWS alert lookups on /v1/weather-alerts ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchFxStablecoinPreviewSample() {
  const raw = await getFxStablecoinRates({ base: 'USD', symbols: 'EUR,KRW,JPY,GBP', amount: 1 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      stablecoins: (raw.stablecoins || []).slice(0, 3),
      limitsApplied: {
        previewBase: 'USD',
        maxStablecoins: 3,
        omittedInFreePreview: ['160+ base fiat currencies, custom conversion amounts & full 10-stablecoin DefiLlama peg tracker on /v1/fx-stablecoin-rates ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchDomainWhoisRdapPreviewSample() {
  const raw = await lookupDomainWhoisRdap({ domain: 'cloudflare.com' });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      limitsApplied: {
        previewDomain: 'cloudflare.com',
        omittedInFreePreview: ['Arbitrary domain authoritative RDAP WHOIS, domain age, expiry & availability lookup on /v1/domain-whois-rdap ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchSecOfacPreviewSample() {
  const raw = await screenSecOfacCompliance({ query: 'NVIDIA', forms: '10-K,8-K', limit: 2 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      limitsApplied: {
        previewQuery: 'NVIDIA',
        maxFilings: 2,
        omittedInFreePreview: ['Arbitrary company/ticker/0x-wallet SEC EDGAR EFTS filings + enforcement & OFAC compliance screening on /v1/sec-ofac-compliance ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchWebBatchExtractPreviewSample() {
  const raw = await extractWebBatch({
    urls: ['https://webinstudio-plugins.github.io/webin-studio-products/'],
    includeLinks: true,
    maxCharsPerUrl: 500,
  });
  return {
    cacheable: Boolean(raw.ok && raw.succeededCount > 0),
    sample: {
      ...raw,
      limitsApplied: {
        maxUrls: 1,
        maxCharsPerUrl: 500,
        omittedInFreePreview: ['Parallel extraction of up to 5 public URLs with 20 KB Markdown per URL & JSON-LD blocks on /v1/web-batch-extract ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchPredictionMarketOddsPreviewSample() {
  const raw = await getPredictionMarketOdds({ query: 'bitcoin', limit: 3 });
  return {
    cacheable: Boolean(raw.ok && raw.marketCount > 0),
    sample: {
      ...raw,
      markets: (raw.markets || []).slice(0, 3),
      limitsApplied: {
        previewQuery: 'bitcoin',
        maxMarkets: 3,
        omittedInFreePreview: ['Arbitrary topic queries & up to 25 cross-market Polymarket/Kalshi v2/Manifold/Metaculus contracts on /v1/prediction-market-odds ($0.005 Base USDC)'],
      },
    },
  };
}

async function fetchDefiYieldTvlPreviewSample() {
  const raw = await getDefiYieldTvl({ chain: 'Base', stablecoinOnly: true, minTvl: 1000000, limit: 3 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      pools: (raw.pools || []).slice(0, 3),
      limitsApplied: {
        previewFilter: 'chain=Base, stablecoinOnly=true, minTvl=$1M',
        maxPools: 3,
        omittedInFreePreview: ['Custom chain/protocol/APY filters & up to 30 risk-scored DefiLlama yield pools + protocol TVL on /v1/defi-yield-tvl ($0.003 Base USDC)'],
      },
    },
  };
}

async function fetchSolanaWalletPreviewSample() {
  const raw = await getSolanaWalletIntel({ address: '86xCnPeV69n6t3DnyGvkKobf9FdN2H9oiVDdaMpo2MMY', limit: 2 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      splTokens: {
        ...raw.splTokens,
        topHoldings: (raw.splTokens?.topHoldings || []).slice(0, 3),
      },
      recentTransactions: (raw.recentTransactions || []).slice(0, 2),
      limitsApplied: {
        previewWallet: '86xCnP...2MMY',
        maxSplHoldings: 3,
        maxRecentTransactions: 2,
        omittedInFreePreview: ['Arbitrary Solana wallet SOL/USDC/SPL holdings & up to 20 recent tx signatures on /v1/solana-wallet-intel ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchTechResearchPreviewSample() {
  const raw = await searchTechResearch({ query: 'Model Context Protocol', limit: 2 });
  return {
    cacheable: Boolean(raw.ok && raw.totalResults > 0),
    sample: {
      ...raw,
      unifiedResults: (raw.unifiedResults || []).slice(0, 4),
      hackerNews: (raw.hackerNews || []).slice(0, 2),
      arxivPapers: (raw.arxivPapers || []).slice(0, 2),
      wikipediaArticles: (raw.wikipediaArticles || []).slice(0, 2),
      limitsApplied: {
        previewQuery: 'Model Context Protocol',
        maxPerSource: 2,
        omittedInFreePreview: ['Arbitrary research queries with up to 10 results per source across HN Algolia, arXiv & Wikipedia on /v1/tech-research-search ($0.003 Base USDC)'],
      },
    },
  };
}

async function fetchOsvVulnLookupPreviewSample() {
  const raw = await lookupOsvVulnerabilities({ ecosystem: 'npm', package: 'axios', version: '1.6.0' });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      vulnerabilities: (raw.vulnerabilities || []).slice(0, 3),
      limitsApplied: {
        previewTarget: 'npm:axios@1.6.0',
        maxAdvisories: 3,
        omittedInFreePreview: ['Arbitrary npm/PyPI/Go/crates.io/Maven package & version CVE/GHSA lookup (up to 25 advisories) on /v1/osv-vuln-lookup ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchIpAsnThreatIntelPreviewSample() {
  const raw = await analyzeIpAsnThreatIntel({ ip: '8.8.8.8' });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      limitsApplied: {
        previewIp: '8.8.8.8',
        omittedInFreePreview: ['Arbitrary IPv4/IPv6 ASN, BGP prefix, RIR, geo, bogon & cloud hosting intel on /v1/ip-asn-threat-intel ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchEnsBasenamePreviewSample() {
  const raw = await resolveEnsBasename({ name: 'jesse.base.eth' });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      limitsApplied: {
        previewQuery: 'jesse.base.eth',
        omittedInFreePreview: ['Arbitrary .eth ENS, .base.eth Basename & 0x reverse ENS/Base L2 lookups on /v1/ens-basename-resolve ($0.001 Base USDC)'],
      },
    },
  };
}

async function fetchEvmTxReceiptDecodePreviewSample() {
  const raw = await decodeEvmTxReceipt({
    chain: 'base',
    txHash: '0xd362c8ff763a1046cc5c0a61fe5ee3b8da9af6f13e4b8a5040db2926e6372006',
  });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      decodedLogs: (raw.decodedLogs || []).slice(0, 3),
      limitsApplied: {
        previewTx: 'Base Mainnet USDC transfer (0xd362...2006)',
        maxDecodedLogs: 3,
        omittedInFreePreview: ['Arbitrary Base/Ethereum/Arbitrum tx + receipt decoding, 4-byte OpenChain lookup & up to 40 event logs on /v1/evm-tx-receipt-decode ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchGithubReleasePulsePreviewSample(env) {
  const raw = await getGithubReleasePulse({ repo: 'modelcontextprotocol/servers', limit: 3, env });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      releases: (raw.releases || []).slice(0, 3),
      limitsApplied: {
        previewRepo: 'modelcontextprotocol/servers',
        maxReleases: 3,
        omittedInFreePreview: ['Arbitrary owner/repo GitHub release cadence, asset downloads, breaking-change & security signals (up to 20 releases) on /v1/github-release-pulse ($0.002 Base USDC)'],
      },
    },
  };
}

async function fetchGuardrailBatchPreviewSample({
  text = undefined,
  sql = undefined,
  urls = undefined,
  mode = 'all',
  placeholderStyle = 'typed',
  strict = true,
  dialect = 'postgres',
} = {}) {
  const hasCustom = Boolean(
    (typeof text === 'string' && text.trim().length > 0) ||
    (typeof sql === 'string' && sql.trim().length > 0) ||
    (Array.isArray(urls) && urls.length > 0) ||
    (typeof urls === 'string' && urls.trim().length > 0)
  );
  const targetText =
    typeof text === 'string' && text.trim().length > 0
      ? text.slice(0, 600)
      : hasCustom
        ? undefined
        : DEFAULT_GUARDRAIL_BATCH_SAMPLE;
  const targetSql =
    typeof sql === 'string' && sql.trim().length > 0
      ? sql.slice(0, 600)
      : hasCustom
        ? null
        : DEFAULT_GUARDRAIL_BATCH_SQL_SAMPLE;

  const raw = runGuardrailBatch({
    text: targetText,
    sql: targetSql,
    urls: urls ?? null,
    mode,
    placeholderStyle,
    strict,
    dialect,
    maxTextLength: 1000,
    source: 'post',
  });

  return {
    cacheable: !hasCustom,
    sample: {
      ...raw,
      limitsApplied: {
        mode: hasCustom ? 'custom_guardrail_batch_preview_600_chars' : 'built_in_multi_threat_guardrail_sample',
        maxChars: 600,
        omittedInFreePreview: [
          'Full 200 KB atomic webin_llm_guardrail_batch payloads (Prompt Injection + Unicode Tag Decoder + 38+ Secrets/PII + URL SSRF + SQL Lint in <2ms)',
          'Unlimited production throughput via MCPize Stripe (Free $0 / Pro $9 / Team $29 / Scale $79), Base USDC x402, or Polar $19/mo REST API Key',
        ],
      },
    },
  };
}

async function fetchStructuredWebExtractPreviewSample() {
  let raw;
  try {
    raw = await extractStructuredWeb({
      url: 'https://webinstudio-plugins.github.io/webin-studio-products/',
      fields: ['title', 'email', 'github', 'prices'],
      extractTables: true,
      extractPrices: true,
      extractLinks: true,
      maxChars: 600,
    });
  } catch {
    raw = await extractStructuredWeb({
      url: 'https://example.com/',
      fields: ['title', 'h1'],
      extractTables: true,
      extractPrices: true,
      extractLinks: true,
      maxChars: 600,
    });
  }

  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      pricesDetected: (raw.pricesDetected || []).slice(0, 5),
      tables: (raw.tables || []).slice(0, 2),
      headings: (raw.headings || []).slice(0, 8),
      links: (raw.links || []).slice(0, 5),
      limitsApplied: {
        previewUrl: raw.url,
        maxChars: 600,
        maxPrices: 5,
        maxTables: 2,
        omittedInFreePreview: [
          'Arbitrary SSRF-guarded public URL extraction with custom fields[] / css: selectors via webin_structured_web_extract',
          'Full up to 40 prices, 15 typed HTML tables, 60 headings & 20 KB clean Markdown excerpt',
        ],
      },
    },
  };
}

async function fetchAiLlmFailoverPreviewSample() {
  const raw = await checkAiLlmFailover({ preferred_llm: 'anthropic', includeStripe: true });
  return {
    cacheable: Boolean(raw.ok && raw.recommendedLlmProvider),
    sample: {
      ...raw,
      vendors: (raw.vendors || []).slice(0, 6),
      limitsApplied: {
        maxVendors: 6,
        omittedInFreePreview: [
          'Full 7-vendor AI/Cloud/Payments failover cards (OpenAI, Anthropic, Cloudflare, GitHub, Stripe, Vercel, Supabase) via webin_ai_llm_failover_check',
          'Configurable preferred_llm tie-breaker & live uncached checks',
        ],
      },
    },
  };
}

async function fetchCloudStackHealthPreviewSample() {
  const raw = await checkCloudStackHealth({
    vendors: 'openai,anthropic,stripe,github,cloudflare,vercel',
  });
  return {
    cacheable: Boolean(raw.ok && typeof raw.availabilityScore === 'number'),
    sample: {
      ...raw,
      vendors: (raw.vendors || []).slice(0, 4),
      limitsApplied: {
        previewStack: 'openai,anthropic,stripe,github,cloudflare,vercel',
        maxVendorCards: 4,
        omittedInFreePreview: [
          'Custom 1-10 vendor stack selection across all 20 tier-1 Cloud/AI/DevOps/Payment/DB providers via webin_cloud_stack_health',
          'Full per-vendor status cards, degraded components & PagerDuty/Slack alert summaries',
        ],
      },
    },
  };
}

async function fetchGlobalInternetOutagesPreviewSample() {
  const raw = await checkGlobalInternetOutages({
    hours: 24,
    limit: 5,
    entity_type: 'all',
    category: 'all',
    includeVendorIncidents: true,
  });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      alerts: (raw.alerts || []).slice(0, 3),
      cloudVendorIncidents: raw.cloudVendorIncidents
        ? {
            ...raw.cloudVendorIncidents,
            incidents: (raw.cloudVendorIncidents.incidents || []).slice(0, 3),
          }
        : null,
      limitsApplied: {
        maxIodaAlerts: 3,
        maxVendorIncidents: 3,
        omittedInFreePreview: [
          'Up to 50 Georgia Tech IODA v2 BGP/ASN/country outage alerts & custom 1-168h lookback windows via webin_global_internet_outages',
          'Full category-filtered 20-vendor Cloud/AI/SaaS live active incident stream',
        ],
      },
    },
  };
}

async function fetchSec13FQoqDiffPreviewSample() {
  const raw = await getSec13FQoqDiff({ cik: '0001067983', limit: 3 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      newPositions: (raw.newPositions || []).slice(0, 3),
      exitedPositions: (raw.exitedPositions || []).slice(0, 3),
      increasedPositions: (raw.increasedPositions || []).slice(0, 3),
      decreasedPositions: (raw.decreasedPositions || []).slice(0, 3),
      limitsApplied: {
        previewCik: '0001067983',
        maxPerBucket: 3,
      },
    },
  };
}

async function fetchSecForm4InsiderBuysPreviewSample() {
  const raw = await getSecForm4InsiderBuys({ minUsd: 250000, limit: 3 });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      signals: (raw.signals || []).slice(0, 3),
      limitsApplied: {
        minUsd: 250000,
        maxSignals: 3,
      },
    },
  };
}

async function fetchSecurityHeadersCompatPreviewSample() {
  const raw = await checkSecurityHeadersCompat({ url: 'https://stripe.com' });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      limitsApplied: {
        previewUrl: 'https://stripe.com',
      },
    },
  };
}

async function fetchSecurityHeadersBatchPreviewSample() {
  const raw = await checkSecurityHeadersBatch({
    urls: ['https://stripe.com', 'https://github.com'],
    minGrade: 'B',
  });
  return {
    cacheable: Boolean(raw.ok),
    sample: {
      ...raw,
      results: (raw.results || []).slice(0, 2),
      limitsApplied: {
        maxUrls: 2,
      },
    },
  };
}

export async function executeFreePreview(
  rawDataset,
  { env = {}, gatewayOrigin = null, bypassCache = false, queryParams = null } = {}
) {
  const dataset = normalizePreviewDataset(rawDataset);
  if (!dataset) {
    throw new Error(
      `Unsupported preview dataset: "${rawDataset}". Valid datasets: ${Object.keys(PREVIEW_DATASET_MAP).join(', ')}.`
    );
  }

  const meta = PREVIEW_DATASET_MAP[dataset];
  const now = Date.now();
  const hasDynamicPreviewQuery =
    (dataset === 'prompt-injection-scan' && Boolean(queryParams?.text)) ||
    (dataset === 'github-repo-intel' && Boolean(queryParams?.repo)) ||
    (dataset === 'url-safety-check' && Boolean(queryParams?.url)) ||
    (dataset === 'json-repair-validate' && Boolean(queryParams?.raw || queryParams?.requiredKeys)) ||
    (dataset === 'pii-secret-redact' && Boolean(queryParams?.text)) ||
    (dataset === 'sql-safety-lint' && Boolean(queryParams?.sql)) ||
    (dataset === 'cron-schedule-explain' && Boolean(queryParams?.expression)) ||
    (dataset === 'jwt-inspect-audit' && Boolean(queryParams?.token)) ||
    (dataset === 'markdown-table-to-json' && Boolean(queryParams?.markdown)) ||
    (dataset === 'regex-redos-audit' && Boolean(queryParams?.pattern)) ||
    (dataset === 'dependency-manifest-audit' && Boolean(queryParams?.content)) ||
    (dataset === 'mcp-config-audit' && Boolean(queryParams?.content)) ||
    (dataset === 'guardrail-batch' && Boolean(queryParams?.text || queryParams?.sql || queryParams?.urls));

  const cached = !bypassCache && !hasDynamicPreviewQuery ? sampleCache.get(dataset) : null;

  let sample;
  let cacheStatus = 'MISS';

  if (cached && cached.expiresAt > now) {
    sample = cached.sample;
    cacheStatus = 'HIT';
  } else {
    let fetched;
    if (dataset === 'ai-mcp-intel') {
      fetched = await fetchAiMcpIntelPreviewSample();
    } else if (dataset === 'kr-corporate-signals') {
      fetched = await fetchKrCorporatePreviewSample();
    } else if (dataset === 'saas-pricing') {
      fetched = await fetchSaasPricingPreviewSample();
    } else if (dataset === 'url-to-markdown') {
      fetched = await fetchUrlToMarkdownPreviewSample();
    } else if (dataset === 'domain-security-audit') {
      fetched = await fetchDomainSecurityAuditPreviewSample();
    } else if (dataset === 'package-risk-brief') {
      fetched = await fetchPackageRiskBriefPreviewSample();
    } else if (dataset === 'prompt-injection-scan') {
      fetched = await fetchPromptInjectionPreviewSample({
        text: queryParams?.text,
        filename: queryParams?.filename,
        strict: queryParams?.strict,
      });
    } else if (dataset === 'github-repo-intel') {
      fetched = await fetchGithubRepoPreviewSample({
        repo: queryParams?.repo,
        env,
      });
    } else if (dataset === 'url-safety-check') {
      fetched = await fetchUrlSafetyPreviewSample({
        url: queryParams?.url,
      });
    } else if (dataset === 'json-repair-validate') {
      fetched = await fetchJsonRepairPreviewSample({
        raw: queryParams?.raw,
        requiredKeys: queryParams?.requiredKeys,
      });
    } else if (dataset === 'pii-secret-redact') {
      fetched = await fetchPiiSecretRedactPreviewSample({
        text: queryParams?.text,
        mode: queryParams?.mode,
        placeholderStyle: queryParams?.placeholderStyle,
      });
    } else if (dataset === 'sql-safety-lint') {
      fetched = await fetchSqlSafetyLintPreviewSample({
        sql: queryParams?.sql,
        dialect: queryParams?.dialect,
      });
    } else if (dataset === 'cron-schedule-explain') {
      fetched = await fetchCronSchedulePreviewSample({
        expression: queryParams?.expression,
      });
    } else if (dataset === 'jwt-inspect-audit') {
      fetched = await fetchJwtInspectPreviewSample({
        token: queryParams?.token,
      });
    } else if (dataset === 'markdown-table-to-json') {
      fetched = await fetchMarkdownTablePreviewSample({
        markdown: queryParams?.markdown,
      });
    } else if (dataset === 'regex-redos-audit') {
      fetched = await fetchRegexRedosPreviewSample({
        pattern: queryParams?.pattern,
      });
    } else if (dataset === 'robots-llms-audit') {
      fetched = await fetchRobotsLlmsPreviewSample();
    } else if (dataset === 'http-headers-audit') {
      fetched = await fetchHttpHeadersPreviewSample();
    } else if (dataset === 'dependency-manifest-audit') {
      fetched = await fetchDependencyManifestPreviewSample({
        content: queryParams?.content,
        format: queryParams?.format,
      });
    } else if (dataset === 'token-risk-verdict') {
      fetched = await fetchTokenRiskPreviewSample();
    } else if (dataset === 'email-verify') {
      fetched = await fetchEmailVerifyPreviewSample();
    } else if (dataset === 'evm-wallet-gas-intel') {
      fetched = await fetchEvmWalletGasPreviewSample();
    } else if (dataset === 'crypto-funding-pulse') {
      fetched = await fetchCryptoFundingPreviewSample();
    } else if (dataset === 'crypto-news-digest') {
      fetched = await fetchCryptoNewsPreviewSample();
    } else if (dataset === 'weather-alerts') {
      fetched = await fetchWeatherAlertsPreviewSample();
    } else if (dataset === 'fx-stablecoin-rates') {
      fetched = await fetchFxStablecoinPreviewSample();
    } else if (dataset === 'domain-whois-rdap') {
      fetched = await fetchDomainWhoisRdapPreviewSample();
    } else if (dataset === 'sec-ofac-compliance') {
      fetched = await fetchSecOfacPreviewSample();
    } else if (dataset === 'web-batch-extract') {
      fetched = await fetchWebBatchExtractPreviewSample();
    } else if (dataset === 'prediction-market-odds') {
      fetched = await fetchPredictionMarketOddsPreviewSample();
    } else if (dataset === 'defi-yield-tvl') {
      fetched = await fetchDefiYieldTvlPreviewSample();
    } else if (dataset === 'solana-wallet-intel') {
      fetched = await fetchSolanaWalletPreviewSample();
    } else if (dataset === 'tech-research-search') {
      fetched = await fetchTechResearchPreviewSample();
    } else if (dataset === 'osv-vuln-lookup') {
      fetched = await fetchOsvVulnLookupPreviewSample();
    } else if (dataset === 'ip-asn-threat-intel') {
      fetched = await fetchIpAsnThreatIntelPreviewSample();
    } else if (dataset === 'ens-basename-resolve') {
      fetched = await fetchEnsBasenamePreviewSample();
    } else if (dataset === 'evm-tx-receipt-decode') {
      fetched = await fetchEvmTxReceiptDecodePreviewSample();
    } else if (dataset === 'github-release-pulse') {
      fetched = await fetchGithubReleasePulsePreviewSample(env);
    } else if (dataset === 'guardrail-batch') {
      fetched = await fetchGuardrailBatchPreviewSample({
        text: queryParams?.text,
        sql: queryParams?.sql,
        urls: queryParams?.urls,
        mode: queryParams?.mode,
        placeholderStyle: queryParams?.placeholderStyle,
        strict: queryParams?.strict,
        dialect: queryParams?.dialect,
      });
    } else if (dataset === 'structured-web-extract') {
      fetched = await fetchStructuredWebExtractPreviewSample();
    } else if (dataset === 'ai-llm-failover') {
      fetched = await fetchAiLlmFailoverPreviewSample();
    } else if (dataset === 'cloud-stack-health') {
      fetched = await fetchCloudStackHealthPreviewSample();
    } else if (dataset === 'global-internet-outages') {
      fetched = await fetchGlobalInternetOutagesPreviewSample();
    } else if (dataset === 'sec-13f-qoq-diff') {
      fetched = await fetchSec13FQoqDiffPreviewSample();
    } else if (dataset === 'sec-form4-insider-buys') {
      fetched = await fetchSecForm4InsiderBuysPreviewSample();
    } else if (dataset === 'security-headers-compat') {
      fetched = await fetchSecurityHeadersCompatPreviewSample();
    } else if (dataset === 'security-headers-batch') {
      fetched = await fetchSecurityHeadersBatchPreviewSample();
    } else {
      fetched = await fetchMcpConfigAuditPreviewSample({
        content: queryParams?.content,
        filename: queryParams?.filename,
      });
    }

    sample = fetched.sample;
    if (fetched.cacheable && !hasDynamicPreviewQuery) {
      sampleCache.set(dataset, {
        sample,
        expiresAt: now + PREVIEW_CACHE_TTL_SECONDS * 1000,
      });
    }
  }

  return {
    preview: true,
    free: true,
    dataset: meta.dataset,
    title: meta.title,
    tool: meta.toolName,
    provider: 'Webin Studio',
    generatedAt: new Date().toISOString(),
    cache: {
      status: cacheStatus,
      ttlSeconds: PREVIEW_CACHE_TTL_SECONDS,
    },
    sample,
    upgrade: buildUpgradeBlock({
      dataset: meta.dataset,
      toolName: meta.toolName,
      gatewayOrigin,
      env,
    }),
  };
}
