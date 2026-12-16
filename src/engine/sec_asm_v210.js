import { withTtlCache } from './ttl_cache.js';

export const DEFAULT_SEC_GATEWAY_URL =
  'https://webinstudio-sec-edgar-api.thenthenthen.workers.dev';
export const DEFAULT_ASM_GATEWAY_URL =
  'https://webinstudio-web-asm-techstack-api.thenthenthen.workers.dev';

const DEFAULT_TIMEOUT_MS = 18000;
const CACHE_TTL_SECONDS = 60;
const USER_AGENT =
  'WebinStudio-MCPize-Server/2.10.0 (+https://mcpize.com/mcp/webin-intelligence-security-suite; support@webinstudio.co.kr)';

export const VALID_SECURITY_GRADES = ['A+', 'A', 'B', 'C', 'D', 'E', 'F'];

class GatewayToolError extends Error {
  constructor(message, statusCode = 502, code = 'GATEWAY_TOOL_ERROR') {
    super(message);
    this.name = 'GatewayToolError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

function getSecGatewayBaseUrl(overrideUrl) {
  const raw = overrideUrl || process.env.WEBIN_SEC_GATEWAY_URL || DEFAULT_SEC_GATEWAY_URL;
  return String(raw).trim().replace(/\/+$/, '');
}

function getAsmGatewayBaseUrl(overrideUrl) {
  const raw = overrideUrl || process.env.WEBIN_ASM_GATEWAY_URL || DEFAULT_ASM_GATEWAY_URL;
  return String(raw).trim().replace(/\/+$/, '');
}

function getOriginApiKey(overrideKey, envVarName) {
  if (overrideKey !== undefined) return String(overrideKey || '').trim();
  return String(process.env[envVarName] || process.env.WEBIN_API_KEY || '').trim();
}

function parseBoundedInt(raw, { name, defaultValue, min, max }) {
  if (raw === undefined || raw === null || raw === '') return defaultValue;
  const num = Number.parseInt(String(raw), 10);
  if (!Number.isFinite(num) || String(num) !== String(raw).trim() || num < min || num > max) {
    throw new GatewayToolError(
      `Parameter "${name}" must be an integer between ${min} and ${max}.`,
      400,
      'INVALID_PARAMETER'
    );
  }
  return num;
}

function parseBoundedNumber(raw, { name, defaultValue, min, max }) {
  if (raw === undefined || raw === null || raw === '') return defaultValue;
  const num = Number(raw);
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new GatewayToolError(
      `Parameter "${name}" must be a number between ${min} and ${max}.`,
      400,
      'INVALID_PARAMETER'
    );
  }
  return num;
}

function normalizePublicHttpUrl(rawUrl, fieldName = 'url') {
  const s = String(rawUrl || '').trim();
  if (!s) {
    throw new GatewayToolError(`Parameter "${fieldName}" is required.`, 400, 'MISSING_PARAMETER');
  }
  const withScheme = /^https?:\/\//i.test(s) ? s : `https://${s}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new GatewayToolError(`Invalid URL "${s.slice(0, 80)}".`, 400, 'INVALID_URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new GatewayToolError(`Unsupported protocol "${parsed.protocol}". Use http:// or https://.`, 400, 'INVALID_URL');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.startsWith('[')
  ) {
    throw new GatewayToolError(
      `Blocked private, loopback, or metadata host "${host}". Only public FQDNs are permitted.`,
      400,
      'SSRF_BLOCKED'
    );
  }
  if (!host.includes('.')) {
    throw new GatewayToolError(`Invalid public hostname "${host}".`, 400, 'INVALID_URL');
  }
  return parsed.toString();
}

async function fetchJsonWithTimeout(url, { method = 'GET', headers = {}, body = undefined }, fetchImpl, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method,
      headers,
      ...(body !== undefined ? { body } : {}),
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
    throw new GatewayToolError(`Upstream Webin Studio gateway unreachable: ${msg}`, 502, 'GATEWAY_UNREACHABLE');
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchGatewayEndpoint({
  baseUrl,
  paidPath,
  previewPath,
  method = 'GET',
  queryParams = {},
  postBody = null,
  apiKey = '',
  fetchImpl = fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  const base = String(baseUrl).trim().replace(/\/+$/, '');
  const key = String(apiKey || '').trim();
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
    const isPost = method.toUpperCase() === 'POST' && postBody !== null;
    const paidUrl = isPost ? `${base}${paidPath}` : `${base}${paidPath}${suffix}`;
    const paidHeaders = {
      ...baseHeaders,
      'X-Webin-Api-Key': key,
      ...(isPost ? { 'Content-Type': 'application/json' } : {}),
    };
    const paidRes = await fetchJsonWithTimeout(
      paidUrl,
      {
        method: isPost ? 'POST' : 'GET',
        headers: paidHeaders,
        body: isPost ? JSON.stringify(postBody) : undefined,
      },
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
    if (paidRes.status === 400 || paidRes.status === 404) {
      throw new GatewayToolError(
        paidRes.json?.message || `Upstream rejected request on ${paidPath} (HTTP ${paidRes.status}).`,
        paidRes.status,
        paidRes.json?.error || 'INVALID_PARAMETER'
      );
    }
    if (paidRes.status !== 401 && paidRes.status !== 402 && paidRes.status !== 403) {
      throw new GatewayToolError(
        paidRes.json?.message || `Upstream gateway returned HTTP ${paidRes.status} on ${paidPath}`,
        paidRes.status >= 400 && paidRes.status < 500 ? paidRes.status : 502,
        paidRes.json?.error || 'UPSTREAM_HTTP_ERROR'
      );
    }
  }

  const previewUrl = `${base}${previewPath}${suffix}`;
  const prevRes = await fetchJsonWithTimeout(previewUrl, { method: 'GET', headers: baseHeaders }, fetchImpl, timeoutMs);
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
  if (prevRes.status === 400 || prevRes.status === 404) {
    throw new GatewayToolError(
      prevRes.json?.message || `Upstream rejected preview request on ${previewPath} (HTTP ${prevRes.status}).`,
      prevRes.status,
      prevRes.json?.error || 'INVALID_PARAMETER'
    );
  }
  throw new GatewayToolError(
    prevRes.json?.message || `Upstream gateway returned HTTP ${prevRes.status} on ${previewPath}`,
    prevRes.status >= 400 && prevRes.status < 500 ? prevRes.status : 502,
    prevRes.json?.error || 'UPSTREAM_HTTP_ERROR'
  );
}

/**
 * Tool 1 (v2.10.0): sec_13f_qoq_diff
 * CUSIP-deduplicated Form 13F-HR quarter-over-quarter institutional portfolio diff (D1-cached).
 */
export async function getSec13FQoqDiff(
  { cik, manager, limit = 50 } = {},
  { fetchImpl = fetch, gatewayUrl, apiKey, bypassCache = false } = {}
) {
  const validLimit = parseBoundedInt(limit, { name: 'limit', defaultValue: 50, min: 1, max: 200 });
  const rawCik = String(cik || '').trim();
  const rawManager = String(manager || '').trim();
  const targetCik = rawCik || (!rawManager ? '0001067983' : '');

  const useCache = !bypassCache && fetchImpl === fetch && !gatewayUrl && apiKey === undefined;
  const cacheKey = `v210:sec_13f_qoq_diff:${targetCik}:${rawManager}:${validLimit}`;

  return withTtlCache(cacheKey, useCache ? CACHE_TTL_SECONDS : 0, async () => {
    const startedAt = Date.now();
    const res = await fetchGatewayEndpoint({
      baseUrl: getSecGatewayBaseUrl(gatewayUrl),
      paidPath: '/v1/sec/13f-qoq-diff',
      previewPath: '/v1/preview/sec/13f-qoq-diff',
      method: 'GET',
      queryParams: {
        ...(targetCik ? { cik: targetCik } : {}),
        ...(rawManager ? { manager: rawManager } : {}),
        limit: validLimit,
      },
      apiKey: getOriginApiKey(apiKey, 'WEBIN_SEC_API_KEY'),
      fetchImpl,
    });
    const d = res.data || {};
    return {
      ...d,
      ok: d.ok !== false,
      tool: 'sec_13f_qoq_diff',
      provider: 'Webin Studio',
      upstream: {
        gatewayOrigin: res.gatewayOrigin,
        endpoint: res.endpoint,
        authMode: res.authMode,
        previewTruncated: Boolean(d.previewTruncated),
      },
      latencyMs: Date.now() - startedAt,
    };
  });
}

/**
 * Tool 2 (v2.10.0): sec_form4_insider_buys
 * High-signal C-suite & Director SEC Form 4 open-market purchase feed (Code P >= $250k, D1-cached).
 */
export async function getSecForm4InsiderBuys(
  { minUsd = 250000, ticker = '', days = 365, exclude10b51 = false, limit = 25 } = {},
  { fetchImpl = fetch, gatewayUrl, apiKey, bypassCache = false } = {}
) {
  const validMinUsd = parseBoundedNumber(minUsd, { name: 'minUsd', defaultValue: 250000, min: 10000, max: 1e10 });
  const validDays = parseBoundedInt(days, { name: 'days', defaultValue: 365, min: 1, max: 730 });
  const validLimit = parseBoundedInt(limit, { name: 'limit', defaultValue: 25, min: 1, max: 100 });
  const cleanTicker = String(ticker || '').trim().toUpperCase();
  if (cleanTicker && !/^[A-Z0-9.-]{1,12}$/.test(cleanTicker)) {
    throw new GatewayToolError(`Invalid ticker filter "${cleanTicker}".`, 400, 'INVALID_PARAMETER');
  }
  const exPlan = exclude10b51 === true || String(exclude10b51).toLowerCase() === 'true';

  const useCache = !bypassCache && fetchImpl === fetch && !gatewayUrl && apiKey === undefined;
  const cacheKey = `v210:sec_form4_buys:${validMinUsd}:${cleanTicker}:${validDays}:${exPlan}:${validLimit}`;

  return withTtlCache(cacheKey, useCache ? CACHE_TTL_SECONDS : 0, async () => {
    const startedAt = Date.now();
    const res = await fetchGatewayEndpoint({
      baseUrl: getSecGatewayBaseUrl(gatewayUrl),
      paidPath: '/v1/sec/form4-insider-buys-feed',
      previewPath: '/v1/preview/sec/form4-insider-buys-feed',
      method: 'GET',
      queryParams: {
        minUsd: validMinUsd,
        ...(cleanTicker ? { ticker: cleanTicker } : {}),
        days: validDays,
        ...(exPlan ? { exclude10b51: 'true' } : {}),
        limit: validLimit,
      },
      apiKey: getOriginApiKey(apiKey, 'WEBIN_SEC_API_KEY'),
      fetchImpl,
    });
    const d = res.data || {};
    return {
      ...d,
      ok: d.ok !== false,
      tool: 'sec_form4_insider_buys',
      provider: 'Webin Studio',
      upstream: {
        gatewayOrigin: res.gatewayOrigin,
        endpoint: res.endpoint,
        authMode: res.authMode,
        previewTruncated: Boolean(d.previewTruncated),
      },
      latencyMs: Date.now() - startedAt,
    };
  });
}

/**
 * Tool 3 (v2.10.0): security_headers_compat
 * April 2026 SecurityHeaders.com sunset drop-in grader + Nginx/CF Workers/Vercel/Next.js fixes.
 */
export async function checkSecurityHeadersCompat(
  { url, domain } = {},
  { fetchImpl = fetch, gatewayUrl, apiKey, bypassCache = false } = {}
) {
  const targetInput = url !== undefined && url !== null && String(url).trim() !== ''
    ? url
    : domain !== undefined && domain !== null && String(domain).trim() !== ''
      ? domain
      : 'https://stripe.com';
  const normalizedUrl = normalizePublicHttpUrl(targetInput, 'url');

  const useCache = !bypassCache && fetchImpl === fetch && !gatewayUrl && apiKey === undefined;
  const cacheKey = `v210:sh_compat:${normalizedUrl}`;

  return withTtlCache(cacheKey, useCache ? CACHE_TTL_SECONDS : 0, async () => {
    const startedAt = Date.now();
    const res = await fetchGatewayEndpoint({
      baseUrl: getAsmGatewayBaseUrl(gatewayUrl),
      paidPath: '/v1/security-headers-compat',
      previewPath: '/v1/preview/security-headers-compat',
      method: 'GET',
      queryParams: { url: normalizedUrl },
      apiKey: getOriginApiKey(apiKey, 'WEBIN_ASM_API_KEY'),
      fetchImpl,
    });
    const d = res.data || {};
    return {
      ...d,
      ok: d.ok !== false,
      tool: 'security_headers_compat',
      provider: 'Webin Studio',
      upstream: {
        gatewayOrigin: res.gatewayOrigin,
        endpoint: res.endpoint,
        authMode: res.authMode,
        previewTruncated: Boolean(d.previewTruncated),
      },
      latencyMs: Date.now() - startedAt,
    };
  });
}

/**
 * Tool 4 (v2.10.0): security_headers_batch
 * 20-URL parallel CI/CD HTTP security headers gate with configurable minGrade pass/fail verdict.
 */
export async function checkSecurityHeadersBatch(
  { urls, minGrade = 'B' } = {},
  { fetchImpl = fetch, gatewayUrl, apiKey, bypassCache = false } = {}
) {
  let rawList;
  if (Array.isArray(urls)) {
    rawList = urls.map((u) => String(u ?? '').trim()).filter(Boolean);
  } else if (typeof urls === 'string') {
    rawList = urls.split(',').map((u) => u.trim()).filter(Boolean);
  } else {
    throw new GatewayToolError(
      'Parameter "urls" must be an array of 1-20 public URLs or a comma-separated URL string.',
      400,
      'INVALID_PARAMETER'
    );
  }
  if (rawList.length < 1 || rawList.length > 20) {
    throw new GatewayToolError(
      `Parameter "urls" must contain between 1 and 20 URLs (got ${rawList.length}).`,
      400,
      'INVALID_PARAMETER'
    );
  }
  const normalizedUrls = rawList.map((u) => normalizePublicHttpUrl(u, 'urls'));
  const normGrade = String(minGrade || 'B').trim().toUpperCase();
  if (!VALID_SECURITY_GRADES.includes(normGrade)) {
    throw new GatewayToolError(
      `Parameter "minGrade" must be one of: ${VALID_SECURITY_GRADES.join(', ')}.`,
      400,
      'INVALID_PARAMETER'
    );
  }

  const useCache = !bypassCache && fetchImpl === fetch && !gatewayUrl && apiKey === undefined;
  const cacheKey = `v210:sh_batch:${normGrade}:${normalizedUrls.join(',')}`;

  return withTtlCache(cacheKey, useCache ? CACHE_TTL_SECONDS : 0, async () => {
    const startedAt = Date.now();
    const res = await fetchGatewayEndpoint({
      baseUrl: getAsmGatewayBaseUrl(gatewayUrl),
      paidPath: '/v1/security-headers-batch',
      previewPath: '/v1/preview/security-headers-batch',
      method: 'POST',
      queryParams: {
        urls: normalizedUrls.join(','),
        minGrade: normGrade,
      },
      postBody: {
        urls: normalizedUrls,
        minGrade: normGrade,
      },
      apiKey: getOriginApiKey(apiKey, 'WEBIN_ASM_API_KEY'),
      fetchImpl,
    });
    const d = res.data || {};
    return {
      ...d,
      ok: d.ok !== false,
      tool: 'security_headers_batch',
      provider: 'Webin Studio',
      upstream: {
        gatewayOrigin: res.gatewayOrigin,
        endpoint: res.endpoint,
        authMode: res.authMode,
        previewTruncated: Boolean(d.previewTruncated),
      },
      latencyMs: Date.now() - startedAt,
    };
  });
}
