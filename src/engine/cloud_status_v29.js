import { withTtlCache } from './ttl_cache.js';

export const DEFAULT_CLOUD_STATUS_GATEWAY_URL =
  'https://webinstudio-cloud-status-api.thenthenthen.workers.dev';

const DEFAULT_TIMEOUT_MS = 22000;
const CACHE_TTL_SECONDS = 30;
const USER_AGENT =
  'WebinStudio-MCPize-Server/2.10.0 (+https://mcpize.com/mcp/webin-intelligence-security-suite; support@webinstudio.co.kr)';

export const SUPPORTED_CLOUD_VENDORS = [
  'openai',
  'anthropic',
  'cloudflare',
  'vercel',
  'netlify',
  'digitalocean',
  'render',
  'hashicorp',
  'github',
  'sentry',
  'npm',
  'pypi',
  'linear',
  'atlassian',
  'discord',
  'stripe',
  'twilio',
  'supabase',
  'mongodb',
  'snowflake',
];

export const DEFAULT_CLOUD_STACK_VENDORS = 'openai,anthropic,stripe,github,cloudflare,vercel';
export const SUPPORTED_IODA_ENTITY_TYPES = ['all', 'country', 'asn', 'region'];
export const SUPPORTED_INCIDENT_CATEGORIES = ['all', 'ai', 'cloud', 'devtools', 'payments', 'databases'];

const VERDICT_RANK = {
  UNREACHABLE: 5,
  CRITICAL_OUTAGE: 4,
  MAJOR_OUTAGE: 3,
  MINOR_OUTAGE: 2,
  MAINTENANCE: 1,
  HEALTHY: 0,
};

class CloudStatusError extends Error {
  constructor(message, statusCode = 502, code = 'CLOUD_STATUS_ERROR') {
    super(message);
    this.name = 'CloudStatusError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

function getGatewayBaseUrl(overrideUrl) {
  const raw = overrideUrl || process.env.WEBIN_CLOUD_STATUS_GATEWAY_URL || DEFAULT_CLOUD_STATUS_GATEWAY_URL;
  return String(raw).trim().replace(/\/+$/, '');
}

function getOriginApiKey(overrideKey) {
  if (overrideKey !== undefined) return String(overrideKey || '').trim();
  return String(process.env.WEBIN_CLOUD_STATUS_API_KEY || process.env.WEBIN_API_KEY || '').trim();
}

function parseBoundedInteger(raw, { name, defaultValue, min, max }) {
  if (raw === undefined || raw === null || raw === '') return defaultValue;
  const num = Number.parseInt(String(raw), 10);
  if (!Number.isFinite(num) || String(num) !== String(raw).trim() || num < min || num > max) {
    throw new CloudStatusError(
      `Parameter "${name}" must be an integer between ${min} and ${max}.`,
      400,
      'INVALID_PARAMETER'
    );
  }
  return num;
}

function normalizeVendorsInput(rawVendors) {
  let tokens;
  if (rawVendors === undefined || rawVendors === null || rawVendors === '') {
    tokens = DEFAULT_CLOUD_STACK_VENDORS.split(',');
  } else if (Array.isArray(rawVendors)) {
    tokens = rawVendors.map((v) => String(v ?? '').trim().toLowerCase()).filter(Boolean);
  } else if (typeof rawVendors === 'string') {
    tokens = rawVendors
      .split(',')
      .map((v) => v.trim().toLowerCase())
      .filter(Boolean);
  } else {
    throw new CloudStatusError(
      'Parameter "vendors" must be a comma-separated string or array of 1-10 vendor slugs.',
      400,
      'INVALID_VENDORS'
    );
  }

  if (tokens.length < 1 || tokens.length > 10) {
    throw new CloudStatusError(
      `Parameter "vendors" must include between 1 and 10 vendor slugs (got ${tokens.length}).`,
      400,
      'INVALID_VENDORS'
    );
  }

  for (const token of tokens) {
    if (!/^[a-z0-9._\s-]{1,40}$/.test(token)) {
      throw new CloudStatusError(
        `Invalid vendor identifier "${token.slice(0, 32)}". Supported vendors: ${SUPPORTED_CLOUD_VENDORS.join(', ')}.`,
        400,
        'INVALID_VENDORS'
      );
    }
  }

  return [...new Set(tokens)];
}

async function fetchJsonWithTimeout(url, headers, fetchImpl, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: controller.signal,
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { ok: res.ok, status: res.status, json, text };
  } catch (err) {
    const msg = err?.name === 'AbortError' ? `Timed out after ${timeoutMs}ms` : err?.message || String(err);
    throw new CloudStatusError(`Upstream Cloud Status Gateway unreachable: ${msg}`, 502, 'GATEWAY_UNREACHABLE');
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Calls our live #17 Cloud Status Gateway with origin API key authentication when configured,
 * automatically falling back to the public zero-auth `/v1/preview/status/*` route when no
 * origin key is present or when the paid route returns 401/402/403.
 */
export async function fetchCloudStatusEndpoint({
  paidPath,
  previewPath,
  queryParams = {},
  gatewayUrl,
  apiKey,
  fetchImpl = fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  const base = getGatewayBaseUrl(gatewayUrl);
  const key = getOriginApiKey(apiKey);
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(queryParams)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  const suffix = qs ? `?${qs}` : '';

  const baseHeaders = {
    Accept: 'application/json',
    'User-Agent': USER_AGENT,
  };

  if (key) {
    const paidUrl = `${base}${paidPath}${suffix}`;
    const paidRes = await fetchJsonWithTimeout(
      paidUrl,
      { ...baseHeaders, 'X-Webin-Api-Key': key },
      fetchImpl,
      timeoutMs
    );
    if (paidRes.ok && paidRes.json && typeof paidRes.json === 'object') {
      return {
        data: paidRes.json,
        authMode: 'origin-api-key',
        endpoint: paidPath,
        gatewayOrigin: base,
      };
    }
    if (paidRes.status === 400) {
      throw new CloudStatusError(
        paidRes.json?.message || 'Invalid Cloud Status request parameters.',
        400,
        paidRes.json?.error || 'INVALID_PARAMETER'
      );
    }
    // Fall back to public preview endpoint on auth/paywall rejection (401/402/403)
    if (paidRes.status !== 401 && paidRes.status !== 402 && paidRes.status !== 403) {
      throw new CloudStatusError(
        paidRes.json?.message || `Cloud Status Gateway returned HTTP ${paidRes.status} on ${paidPath}`,
        paidRes.status >= 400 && paidRes.status < 500 ? paidRes.status : 502,
        paidRes.json?.error || 'UPSTREAM_HTTP_ERROR'
      );
    }
  }

  const previewUrl = `${base}${previewPath}${suffix}`;
  const prevRes = await fetchJsonWithTimeout(previewUrl, baseHeaders, fetchImpl, timeoutMs);
  if (prevRes.ok && prevRes.json && typeof prevRes.json === 'object') {
    const payload =
      prevRes.json.preview === true && prevRes.json.data && typeof prevRes.json.data === 'object'
        ? prevRes.json.data
        : prevRes.json;
    return {
      data: payload,
      authMode: 'preview-fallback',
      endpoint: previewPath,
      gatewayOrigin: base,
    };
  }
  if (prevRes.status === 400) {
    throw new CloudStatusError(
      prevRes.json?.message || 'Invalid Cloud Status request parameters.',
      400,
      prevRes.json?.error || 'INVALID_PARAMETER'
    );
  }
  throw new CloudStatusError(
    prevRes.json?.message || `Cloud Status Gateway returned HTTP ${prevRes.status} on ${previewPath}`,
    prevRes.status >= 400 && prevRes.status < 500 ? prevRes.status : 502,
    prevRes.json?.error || 'UPSTREAM_HTTP_ERROR'
  );
}

function buildCompactVendorCardFromVendorResponse(vData) {
  if (!vData || typeof vData !== 'object' || !vData.vendor) return null;
  const activeIncidents = Array.isArray(vData.activeIncidents) ? vData.activeIncidents : [];
  const degradedComponents = Array.isArray(vData.degradedComponents) ? vData.degradedComponents : [];
  const scheduledMaintenances = Array.isArray(vData.scheduledMaintenances) ? vData.scheduledMaintenances : [];
  const top = activeIncidents[0] || null;
  return {
    slug: vData.vendor.slug || 'stripe',
    name: vData.vendor.name || 'Stripe',
    category: vData.vendor.category || 'payments',
    statusVerdict: vData.statusVerdict || 'HEALTHY',
    indicator: vData.indicator || 'none',
    description: vData.description || 'All Systems Operational',
    activeIncidentCount: activeIncidents.length,
    degradedComponentCount: degradedComponents.length,
    scheduledMaintenanceCount: scheduledMaintenances.length,
    topIncident: top
      ? {
          name: top.name || 'Active Incident',
          status: top.status || 'investigating',
          impact: top.impact || 'minor',
          updatedAt: top.updatedAt || null,
        }
      : null,
    statusPageUrl: vData.statusPageUrl || vData.vendor.statusPageUrl || 'https://www.stripestatus.com',
    reachable: true,
    latencyMs: vData.latencyMs ?? 0,
  };
}

/**
 * Tool 1 (v2.9.0): webin_ai_llm_failover_check
 * Live AI/Cloud stack health & automated LLM failover router covering
 * OpenAI, Anthropic, Cloudflare, GitHub, Stripe, Vercel (plus Supabase).
 */
export async function checkAiLlmFailover(
  {
    preferred_llm,
    preferredLlm,
    includeStripe = true,
  } = {},
  { fetchImpl = fetch, gatewayUrl, apiKey, bypassCache = false } = {}
) {
  const prefRaw = String(preferred_llm ?? preferredLlm ?? 'anthropic').trim().toLowerCase();
  if (prefRaw !== 'anthropic' && prefRaw !== 'openai') {
    throw new CloudStatusError(
      'Parameter "preferred_llm" must be either "anthropic" or "openai".',
      400,
      'INVALID_PARAMETER'
    );
  }
  const withStripe = includeStripe !== false && String(includeStripe) !== 'false';
  const useCache = !bypassCache && fetchImpl === fetch && !gatewayUrl && apiKey === undefined;
  const cacheKey = `cloud_v29:ai_failover:${prefRaw}:${withStripe}`;

  return withTtlCache(cacheKey, useCache ? CACHE_TTL_SECONDS : 0, async () => {
    const startedAt = Date.now();
    const failoverPromise = fetchCloudStatusEndpoint({
      paidPath: '/v1/status/ai-failover',
      previewPath: '/v1/preview/status/ai-failover',
      queryParams: { preferred_llm: prefRaw },
      gatewayUrl,
      apiKey,
      fetchImpl,
    });

    const stripePromise = withStripe
      ? fetchCloudStatusEndpoint({
          paidPath: '/v1/status/vendor',
          previewPath: '/v1/preview/status/vendor',
          queryParams: { vendor: 'stripe' },
          gatewayUrl,
          apiKey,
          fetchImpl,
        }).catch(() => null)
      : Promise.resolve(null);

    const [failoverRes, stripeRes] = await Promise.all([failoverPromise, stripePromise]);
    const baseData = failoverRes.data || {};
    const vendors = Array.isArray(baseData.vendors) ? [...baseData.vendors] : [];

    if (stripeRes?.data && !vendors.some((v) => v.slug === 'stripe')) {
      const stripeCard = buildCompactVendorCardFromVendorResponse(stripeRes.data);
      if (stripeCard) vendors.push(stripeCard);
    }

    const healthyVendors = vendors.filter((v) => v.statusVerdict === 'HEALTHY');
    const degradedVendors = vendors
      .filter((v) => v.statusVerdict !== 'HEALTHY')
      .map((v) => ({
        slug: v.slug,
        name: v.name,
        statusVerdict: v.statusVerdict,
        activeIncidentCount: v.activeIncidentCount ?? 0,
        description: v.description || '',
      }));

    let routingVerdict = baseData.routingVerdict || 'ALL_PRIMARY_HEALTHY';
    if (degradedVendors.length >= 2) {
      routingVerdict = 'MULTI_VENDOR_DEGRADED';
    } else if (degradedVendors.length === 1) {
      routingVerdict = 'FAILOVER_RECOMMENDED';
    } else if (vendors.length > 0) {
      routingVerdict = 'ALL_PRIMARY_HEALTHY';
    }

    const existingActions = Array.isArray(baseData.routingAdvice?.actions)
      ? [...baseData.routingAdvice.actions]
      : [];
    const stripeDegraded = degradedVendors.find((v) => v.slug === 'stripe');
    if (stripeDegraded && !existingActions.some((a) => /stripe/i.test(a))) {
      existingActions.push(
        `Payments dependency Stripe is ${stripeDegraded.statusVerdict} (${stripeDegraded.activeIncidentCount} active incident(s)); queue or retry billing webhooks.`
      );
    }

    return {
      ok: true,
      tool: 'webin_ai_llm_failover_check',
      provider: 'Webin Studio',
      source: baseData.source || 'Webin Studio AI Stack Failover Radar',
      routingVerdict,
      recommendedLlmProvider: baseData.recommendedLlmProvider || prefRaw,
      fallbackLlmProvider:
        baseData.fallbackLlmProvider ||
        ((baseData.recommendedLlmProvider || prefRaw) === 'anthropic' ? 'openai' : 'anthropic'),
      preferredLlm: prefRaw,
      llmHealth: baseData.llmHealth || {},
      totalVendorsChecked: vendors.length,
      healthyCount: healthyVendors.length,
      degradedCount: degradedVendors.length,
      degradedVendors,
      vendors,
      routingAdvice: {
        summary: baseData.routingAdvice?.summary || existingActions[0] || 'Check per-vendor status details.',
        actions: existingActions,
        retryBackoffRecommended: degradedVendors.length > 0,
      },
      upstream: {
        gatewayOrigin: failoverRes.gatewayOrigin,
        endpoint: failoverRes.endpoint,
        authMode: failoverRes.authMode,
        stripeIncluded: vendors.some((v) => v.slug === 'stripe'),
      },
      fetchedAt: baseData.fetchedAt || new Date().toISOString(),
      latencyMs: Date.now() - startedAt,
    };
  });
}

/**
 * Tool 2 (v2.9.0): webin_cloud_stack_health
 * Custom 1-10 vendor Cloud/AI/SaaS stack health score (0-100), blast-radius tier,
 * active incidents, and Slack/PagerDuty alert payloads.
 */
export async function checkCloudStackHealth(
  { vendors = DEFAULT_CLOUD_STACK_VENDORS } = {},
  { fetchImpl = fetch, gatewayUrl, apiKey, bypassCache = false } = {}
) {
  const normalizedList = normalizeVendorsInput(vendors);
  const vendorsCsv = normalizedList.join(',');
  const useCache = !bypassCache && fetchImpl === fetch && !gatewayUrl && apiKey === undefined;
  const cacheKey = `cloud_v29:stack_health:${vendorsCsv}`;

  return withTtlCache(cacheKey, useCache ? CACHE_TTL_SECONDS : 0, async () => {
    const startedAt = Date.now();
    const res = await fetchCloudStatusEndpoint({
      paidPath: '/v1/status/stack-health',
      previewPath: '/v1/preview/status/stack-health',
      queryParams: { vendors: vendorsCsv },
      gatewayUrl,
      apiKey,
      fetchImpl,
    });
    const d = res.data || {};
    const vendorCards = Array.isArray(d.vendors) ? d.vendors : [];
    const affectedVendors = Array.isArray(d.affectedVendors) ? d.affectedVendors : [];
    const availabilityScore = typeof d.availabilityScore === 'number' ? d.availabilityScore : 100;

    return {
      ok: true,
      tool: 'webin_cloud_stack_health',
      provider: 'Webin Studio',
      source: d.source || 'Webin Studio Custom Stack Health & Blast Radius Monitor',
      requestedVendors: normalizedList,
      availabilityScore,
      blastRadiusTier: d.blastRadiusTier || (availabilityScore >= 95 ? 'GREEN' : availabilityScore >= 75 ? 'AMBER' : 'RED'),
      totalChecked: d.totalChecked ?? normalizedList.length,
      healthyCount: d.healthyCount ?? Math.max(0, normalizedList.length - affectedVendors.length),
      affectedCount: d.affectedCount ?? affectedVendors.length,
      affectedVendors,
      totalActiveIncidents: d.totalActiveIncidents ?? 0,
      totalDegradedComponents: d.totalDegradedComponents ?? 0,
      vendors: vendorCards,
      alertSummary: d.alertSummary || null,
      supportedVendorsCount: SUPPORTED_CLOUD_VENDORS.length,
      upstream: {
        gatewayOrigin: res.gatewayOrigin,
        endpoint: res.endpoint,
        authMode: res.authMode,
        previewTruncated: Boolean(d.previewTruncated),
      },
      fetchedAt: d.fetchedAt || new Date().toISOString(),
      latencyMs: Date.now() - startedAt,
    };
  });
}

/**
 * Tool 3 (v2.9.0): webin_global_internet_outages
 * Georgia Tech IODA v2 BGP/ASN/country global internet disruption radar combined with
 * live 20-vendor Cloud/AI/SaaS active incidents feed.
 */
export async function checkGlobalInternetOutages(
  {
    hours = 24,
    limit = 10,
    entity_type,
    entityType,
    category = 'all',
    includeVendorIncidents = true,
  } = {},
  { fetchImpl = fetch, gatewayUrl, apiKey, bypassCache = false } = {}
) {
  const validHours = parseBoundedInteger(hours, { name: 'hours', defaultValue: 24, min: 1, max: 168 });
  const validLimit = parseBoundedInteger(limit, { name: 'limit', defaultValue: 10, min: 1, max: 50 });
  const validEntityType = String(entity_type ?? entityType ?? 'all').trim().toLowerCase() || 'all';
  if (!SUPPORTED_IODA_ENTITY_TYPES.includes(validEntityType)) {
    throw new CloudStatusError(
      `Parameter "entity_type" must be one of: ${SUPPORTED_IODA_ENTITY_TYPES.join(', ')}.`,
      400,
      'INVALID_PARAMETER'
    );
  }
  const validCategory = String(category ?? 'all').trim().toLowerCase() || 'all';
  if (!SUPPORTED_INCIDENT_CATEGORIES.includes(validCategory)) {
    throw new CloudStatusError(
      `Parameter "category" must be one of: ${SUPPORTED_INCIDENT_CATEGORIES.join(', ')}.`,
      400,
      'INVALID_PARAMETER'
    );
  }
  const withVendors = includeVendorIncidents !== false && String(includeVendorIncidents) !== 'false';
  const useCache = !bypassCache && fetchImpl === fetch && !gatewayUrl && apiKey === undefined;
  const cacheKey = `cloud_v29:global_outages:${validHours}:${validLimit}:${validEntityType}:${validCategory}:${withVendors}`;

  return withTtlCache(cacheKey, useCache ? CACHE_TTL_SECONDS : 0, async () => {
    const startedAt = Date.now();
    const iodaPromise = fetchCloudStatusEndpoint({
      paidPath: '/v1/status/internet-outages',
      previewPath: '/v1/preview/status/internet-outages',
      queryParams: {
        hours: validHours,
        limit: validLimit,
        entity_type: validEntityType,
      },
      gatewayUrl,
      apiKey,
      fetchImpl,
    });

    const incidentsPromise = withVendors
      ? fetchCloudStatusEndpoint({
          paidPath: '/v1/status/incidents-feed',
          previewPath: '/v1/preview/status/incidents-feed',
          queryParams: {
            category: validCategory,
            limit: validLimit,
          },
          gatewayUrl,
          apiKey,
          fetchImpl,
        }).catch((err) => ({
          data: {
            ok: false,
            error: err?.message || 'Incidents feed temporarily unavailable',
            vendorsScanned: 0,
            vendorsReachable: 0,
            vendorsWithActiveIncidents: 0,
            totalActiveIncidents: 0,
            returnedCount: 0,
            severityBreakdown: { critical: 0, major: 0, minor: 0, maintenance: 0 },
            incidents: [],
            degradedVendors: [],
          },
          authMode: 'degraded',
          endpoint: '/v1/status/incidents-feed',
          gatewayOrigin: getGatewayBaseUrl(gatewayUrl),
        }))
      : Promise.resolve(null);

    const [iodaRes, incidentsRes] = await Promise.all([iodaPromise, incidentsPromise]);
    const ioda = iodaRes.data || {};
    const inc = incidentsRes?.data || null;

    const degradedVendors = Array.isArray(inc?.degradedVendors) ? inc.degradedVendors : [];
    const worstVendorRank = degradedVendors.reduce(
      (max, v) => Math.max(max, VERDICT_RANK[v.statusVerdict] ?? 0),
      0
    );

    return {
      ok: true,
      tool: 'webin_global_internet_outages',
      provider: 'Webin Studio',
      source: 'Georgia Tech IODA API v2 + 20 Tier-1 Cloud/AI/SaaS Status Feeds',
      globalStabilityTier: ioda.globalStabilityTier || 'UNKNOWN',
      windowHours: ioda.windowHours ?? validHours,
      entityTypeFilter: ioda.entityTypeFilter || validEntityType,
      degradedUpstream: Boolean(ioda.degradedUpstream),
      summary: ioda.summary || {
        criticalCount: 0,
        warningCount: 0,
        normalCount: 0,
        affectedCountriesCount: 0,
        affectedAsnsCount: 0,
      },
      affectedCountries: Array.isArray(ioda.affectedCountries) ? ioda.affectedCountries : [],
      affectedAsns: Array.isArray(ioda.affectedAsns) ? ioda.affectedAsns : [],
      totalAlertsFetched: ioda.totalAlertsFetched ?? 0,
      returnedAlertsCount: ioda.returnedCount ?? (Array.isArray(ioda.alerts) ? ioda.alerts.length : 0),
      alerts: Array.isArray(ioda.alerts) ? ioda.alerts : [],
      cloudVendorIncidents: inc
        ? {
            category: inc.category || validCategory,
            vendorsScanned: inc.vendorsScanned ?? 20,
            vendorsReachable: inc.vendorsReachable ?? 0,
            vendorsWithActiveIncidents: inc.vendorsWithActiveIncidents ?? 0,
            totalActiveIncidents: inc.totalActiveIncidents ?? 0,
            returnedCount: inc.returnedCount ?? (Array.isArray(inc.incidents) ? inc.incidents.length : 0),
            severityBreakdown: inc.severityBreakdown || {
              critical: 0,
              major: 0,
              minor: 0,
              maintenance: 0,
            },
            worstVendorSeverityRank: worstVendorRank,
            degradedVendors,
            incidents: Array.isArray(inc.incidents) ? inc.incidents : [],
          }
        : null,
      upstream: {
        gatewayOrigin: iodaRes.gatewayOrigin,
        iodaEndpoint: iodaRes.endpoint,
        iodaAuthMode: iodaRes.authMode,
        incidentsEndpoint: incidentsRes?.endpoint || null,
        incidentsAuthMode: incidentsRes?.authMode || null,
      },
      fetchedAt: ioda.fetchedAt || new Date().toISOString(),
      latencyMs: Date.now() - startedAt,
    };
  });
}
