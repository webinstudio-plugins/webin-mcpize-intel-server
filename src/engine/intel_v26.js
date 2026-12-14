import {
  convertUrlToCleanMarkdown,
  validateGithubRepoSlug,
  validatePublicHttpUrl,
} from './utilities.js';

const WEBIN_UA = 'WebinStudio-x402-Gateway/2.7.0 (+https://webinstudio-plugins.github.io/webin-studio-products/; support@webinstudio.co.kr)';
const DEFAULT_TIMEOUT_MS = 7500;
const EDGE_CACHE_ORIGIN = 'https://cache.webinstudio.internal/v26/';

class InputValidationError extends Error {
  constructor(message, code = 'INVALID_INPUT') {
    super(message);
    this.name = 'InputValidationError';
    this.statusCode = 400;
    this.code = code;
  }
}

async function withEdgeCache(cacheKey, ttlSeconds, computeFn) {
  const edgeCache = typeof caches !== 'undefined' && caches?.default ? caches.default : null;
  const reqUrl = `${EDGE_CACHE_ORIGIN}${encodeURIComponent(cacheKey)}`;
  if (edgeCache && ttlSeconds > 0) {
    try {
      const hit = await edgeCache.match(reqUrl);
      if (hit) {
        const data = await hit.json();
        return { ...data, edgeCached: true };
      }
    } catch {
      // ignore edge cache read errors
    }
  }

  const result = await computeFn();
  if (edgeCache && ttlSeconds > 0 && result && result.ok) {
    try {
      await edgeCache.put(
        reqUrl,
        new Response(JSON.stringify(result), {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': `public, max-age=${ttlSeconds}`,
          },
        })
      );
    } catch {
      // ignore edge cache write errors
    }
  }
  return result;
}

async function fetchJson(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  try {
    const res = await fetch(url, {
      ...options,
      signal: options.signal || AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    return { ok: res.ok, status: res.status, data, rawText: text, error: res.ok ? null : `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, status: 0, data: null, rawText: '', error: err?.message || String(err) };
  }
}

async function fetchText(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  try {
    const res = await fetch(url, {
      ...options,
      signal: options.signal || AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    return { ok: res.ok, status: res.status, text, error: res.ok ? null : `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, status: 0, text: '', error: err?.message || String(err) };
  }
}

function roundNum(n, digits = 6) {
  if (!Number.isFinite(n)) return null;
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#x27;/g, "'")
    .replace(/&#x2F;/g, '/')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function hexToUtf8(hex) {
  const clean = String(hex || '').replace(/^0x/i, '');
  if (!clean || clean.length % 2 !== 0) return '';
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function decodeAbiString(hexResult) {
  const hex = String(hexResult || '').replace(/^0x/i, '');
  if (hex.length < 128) return '';
  try {
    const offsetBytes = parseInt(hex.slice(0, 64), 16);
    if (!Number.isFinite(offsetBytes) || offsetBytes < 0) return '';
    const lenStart = offsetBytes * 2;
    if (lenStart + 64 > hex.length) return '';
    const strLen = parseInt(hex.slice(lenStart, lenStart + 64), 16);
    if (!Number.isFinite(strLen) || strLen <= 0 || strLen > 4096) return '';
    const dataHex = hex.slice(lenStart + 64, lenStart + 64 + strLen * 2);
    return hexToUtf8(dataHex).replace(/\0+$/, '').trim();
  } catch {
    return '';
  }
}

function hexToBigInt(hex) {
  if (hex === null || hex === undefined || hex === '' || hex === '0x') return 0n;
  try {
    return BigInt(hex);
  } catch {
    return 0n;
  }
}

function formatUnitsBigInt(rawBigInt, decimals = 18, precision = 6) {
  const neg = rawBigInt < 0n;
  const val = neg ? -rawBigInt : rawBigInt;
  const base = 10n ** BigInt(decimals);
  const whole = val / base;
  const frac = val % base;
  const fracStr = frac.toString().padStart(decimals, '0').slice(0, precision).replace(/0+$/, '');
  const str = `${neg ? '-' : ''}${whole.toString()}${fracStr ? `.${fracStr}` : ''}`;
  const asNum = Number(str);
  return Number.isFinite(asNum) ? asNum : str;
}

// ============================================================================
// 1. /v1/web-batch-extract ($0.005) — SSRF-safe parallel 1-5 URLs -> Markdown
// ============================================================================
export async function extractWebBatch({
  urls,
  url,
  includeLinks = true,
  maxCharsPerUrl = 6000,
  maxChars = null,
} = {}) {
  const started = Date.now();
  let rawList = [];

  if (Array.isArray(urls)) {
    rawList = urls.map((u) => String(u || '').trim()).filter(Boolean);
  } else if (typeof urls === 'string' && urls.trim()) {
    const trimmed = urls.trim();
    if (trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) rawList = parsed.map((u) => String(u || '').trim()).filter(Boolean);
      } catch {
        rawList = trimmed.split(/[\n,]+/).map((u) => u.trim()).filter(Boolean);
      }
    } else {
      rawList = trimmed.split(/[\n,]+/).map((u) => u.trim()).filter(Boolean);
    }
  } else if (typeof url === 'string' && url.trim()) {
    rawList = [url.trim()];
  }

  // Deduplicate while preserving order
  const uniqueUrls = [...new Set(rawList)];
  if (uniqueUrls.length === 0) {
    throw new InputValidationError('Provide between 1 and 5 public http(s) URLs in "urls" (array or comma-separated string).', 'INVALID_URLS');
  }
  if (uniqueUrls.length > 5) {
    throw new InputValidationError(`Maximum 5 URLs allowed per batch call (received ${uniqueUrls.length}).`, 'TOO_MANY_URLS');
  }

  // Strictly validate EVERY URL against SSRF rules BEFORE any network I/O or settlement
  for (const target of uniqueUrls) {
    validatePublicHttpUrl(target);
  }

  const perUrlLimit = Math.min(20000, Math.max(200, Number(maxCharsPerUrl ?? maxChars) || 6000));
  const keepLinks = includeLinks !== false && String(includeLinks) !== 'false';

  const settled = await Promise.allSettled(
    uniqueUrls.map((target) =>
      convertUrlToCleanMarkdown({
        url: target,
        includeLinks: keepLinks,
        maxChars: perUrlLimit,
        includeJsonLd: true,
      })
    )
  );

  let succeededCount = 0;
  let failedCount = 0;
  let totalEstimatedTokens = 0;

  const results = settled.map((item, idx) => {
    const requestedUrl = uniqueUrls[idx];
    if (item.status === 'fulfilled') {
      succeededCount += 1;
      const d = item.value;
      const estTokens = Number(d.metadata?.estimatedTokens || 0);
      totalEstimatedTokens += estTokens;
      return {
        ok: true,
        url: requestedUrl,
        finalUrl: d.finalUrl,
        httpStatus: d.httpStatus,
        contentType: d.contentType,
        latencyMs: d.latencyMs,
        title: d.metadata?.title || null,
        description: d.metadata?.description || null,
        canonical: d.metadata?.canonical || d.finalUrl,
        wordCount: d.metadata?.wordCount || 0,
        estimatedTokens: estTokens,
        truncated: Boolean(d.metadata?.truncated),
        jsonLdCount: d.metadata?.jsonLdCount || 0,
        jsonLd: Array.isArray(d.jsonLd) ? d.jsonLd : [],
        topLinks: Array.isArray(d.topLinks) ? d.topLinks.slice(0, 12) : [],
        markdown: d.markdown,
      };
    }
    failedCount += 1;
    return {
      ok: false,
      url: requestedUrl,
      error: item.reason?.message || 'Failed to fetch or extract URL',
      errorCode: item.reason?.code || 'FETCH_ERROR',
    };
  });

  return {
    ok: true,
    tool: 'web_batch_extract',
    provider: 'Webin Studio',
    generatedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    requestedCount: uniqueUrls.length,
    succeededCount,
    failedCount,
    maxCharsPerUrl: perUrlLimit,
    totalEstimatedTokens,
    results,
  };
}

// ============================================================================
// 2. /v1/prediction-market-odds ($0.005) — Polymarket + Kalshi v2 + Manifold + Metaculus
// ============================================================================
const KALSHI_SERIES_HINTS = [
  { re: /\b(bitcoin|btc)\b/i, series: 'KXBTC' },
  { re: /\b(ethereum|eth)\b/i, series: 'KXETH' },
  { re: /\b(solana|sol)\b/i, series: 'KXSOL' },
  { re: /\b(fed|fomc|interest rate|rate cut)\b/i, series: 'KXFED' },
  { re: /\b(cpi|inflation)\b/i, series: 'KXCPI' },
  { re: /\b(recession|gdp)\b/i, series: 'KXRECSSNBER' },
  { re: /\b(s&p|sp500|spx)\b/i, series: 'KXINX' },
];

function scoreQueryMatch(text, tokens) {
  if (!tokens.length) return 1;
  const hay = String(text || '').toLowerCase();
  let matched = 0;
  for (const tok of tokens) {
    if (hay.includes(tok)) matched += 1;
  }
  return matched / tokens.length;
}

function parsePolymarketYesProb(market) {
  try {
    const raw = typeof market.outcomePrices === 'string' ? JSON.parse(market.outcomePrices) : market.outcomePrices;
    if (Array.isArray(raw) && raw.length > 0) {
      const p = Number(raw[0]);
      if (Number.isFinite(p) && p >= 0 && p <= 1) return roundNum(p, 4);
    }
  } catch {
    // ignore malformed outcomePrices
  }
  if (Number.isFinite(Number(market.lastTradePrice))) {
    const p = Number(market.lastTradePrice);
    if (p >= 0 && p <= 1) return roundNum(p, 4);
  }
  return null;
}

function parseKalshiYesProb(market) {
  const bid = Number(market.yes_bid_dollars);
  const ask = Number(market.yes_ask_dollars);
  const last = Number(market.last_price_dollars);
  if (Number.isFinite(bid) && Number.isFinite(ask) && bid > 0 && ask > 0 && ask <= 1) {
    return roundNum((bid + ask) / 2, 4);
  }
  if (Number.isFinite(last) && last > 0 && last <= 1) return roundNum(last, 4);
  if (Number.isFinite(ask) && ask > 0 && ask <= 1) return roundNum(ask, 4);
  if (Number.isFinite(bid) && bid >= 0 && bid <= 1) return roundNum(bid, 4);
  return null;
}

const ARB_STOPWORDS = new Set([
  'will', 'the', 'a', 'an', 'in', 'on', 'of', 'to', 'by', 'for', 'be', 'is', 'are', 'at', 'or', 'and',
  'before', 'after', 'end', 'price', 'yes', 'no', 'market', 'than', 'from', 'with', 'this', 'that',
  'its', 'their', 'what', 'when', 'how', 'does', 'do', 'has', 'have', 'any', 'into', 'during', 'month',
  'year', 'day', 'close', 'trading', 'trade', 'usd', 'dollars', 'dollar',
]);

const ARB_SYNONYMS = {
  btc: 'bitcoin',
  xbt: 'bitcoin',
  eth: 'ethereum',
  ether: 'ethereum',
  sol: 'solana',
  xrp: 'ripple',
  doge: 'dogecoin',
  fomc: 'fed',
  powell: 'fed',
  sp500: 'sp500',
  spx: 'sp500',
  usa: 'usa',
  us: 'usa',
  potus: 'president',
  presidency: 'president',
  presidential: 'president',
  cuts: 'cut',
  cutting: 'cut',
  hikes: 'hike',
  rates: 'rate',
  recessions: 'recession',
  elections: 'election',
  wins: 'win',
  winning: 'win',
  approves: 'approve',
  approved: 'approve',
  approval: 'approve',
};

const ARB_UP_WORDS = new Set(['above', 'over', 'exceed', 'exceeds', 'reach', 'reaches', 'hit', 'hits', 'surpass', 'surpasses', 'higher', 'more', 'atleast']);
const ARB_DOWN_WORDS = new Set(['below', 'under', 'drop', 'drops', 'fall', 'falls', 'lower', 'less', 'beneath', 'crash']);
const ARB_NEGATION_RE = /\b(not|never|won't|wont|fail|fails|without|no\s+longer)\b/i;
const REAL_MONEY_VENUES = new Set(['polymarket', 'kalshi']);

function normalizeMarketFingerprint(title) {
  const raw = String(title || '').toLowerCase();
  const normalizedMulti = raw
    .replace(/\bs\s*&\s*p\s*500\b/g, 'sp500')
    .replace(/\bfederal\s+reserve\b/g, 'fed')
    .replace(/\bunited\s+states\b/g, 'usa')
    .replace(/\bat\s+least\b/g, 'atleast')
    .replace(/(\d),(\d{3})/g, '$1$2')
    .replace(/(\d),(\d{3})/g, '$1$2');

  const years = new Set();
  for (const m of normalizedMulti.matchAll(/\b(202[4-9]|203\d)\b/g)) {
    years.add(m[1]);
  }

  const thresholds = new Set();
  // Match currency / magnitude numbers like $100k, 100k, $100000, 3.5%, 25bps, 1.5m
  for (const m of normalizedMulti.matchAll(/(?:\$\s*)?(\d+(?:\.\d+)?)\s*(k|m|b|%|bps)?\b/g)) {
    const num = Number(m[1]);
    const suffix = (m[2] || '').toLowerCase();
    if (!Number.isFinite(num)) continue;
    // Skip plain 4-digit years (handled in years set)
    if (!suffix && num >= 2024 && num <= 2039 && Number.isInteger(num)) continue;
    if (suffix === 'k') thresholds.add(`num:${Math.round(num * 1000)}`);
    else if (suffix === 'm') thresholds.add(`num:${Math.round(num * 1000000)}`);
    else if (suffix === 'b') thresholds.add(`num:${Math.round(num * 1000000000)}`);
    else if (suffix === '%') thresholds.add(`pct:${roundNum(num, 3)}`);
    else if (suffix === 'bps') thresholds.add(`bps:${Math.round(num)}`);
    else if (num >= 10 || m[0].includes('$')) thresholds.add(`num:${roundNum(num, 4)}`);
  }

  let direction = null;
  const words = normalizedMulti.split(/[^a-z0-9]+/).filter(Boolean);
  const tokens = new Set();
  for (const w of words) {
    if (ARB_UP_WORDS.has(w)) {
      if (direction === 'DOWN') direction = 'MIXED';
      else direction = 'UP';
      continue;
    }
    if (ARB_DOWN_WORDS.has(w)) {
      if (direction === 'UP') direction = 'MIXED';
      else direction = 'DOWN';
      continue;
    }
    if (years.has(w)) continue;
    // Skip raw numeric tokens already normalized into thresholds
    if (/^\d+(?:k|m|b|bps)?$/.test(w)) continue;
    const mapped = ARB_SYNONYMS[w] || w;
    if (mapped.length < 2 || ARB_STOPWORDS.has(mapped)) continue;
    tokens.add(mapped);
  }

  return {
    tokens,
    years,
    thresholds,
    direction,
    negated: ARB_NEGATION_RE.test(raw),
  };
}

export function detectPredictionArbitrageOpportunities(
  markets = [],
  { minSimilarity = 0.45, minSpreadBps = 50, maxOpportunities = 10 } = {}
) {
  const valid = (Array.isArray(markets) ? markets : []).filter(
    (m) => m && m.venue && m.title && Number.isFinite(m.yesProbability) && m.yesProbability > 0 && m.yesProbability < 1
  );
  if (valid.length < 2) return [];

  const fps = valid.map((m) => normalizeMarketFingerprint(m.title));
  const opportunities = [];
  const seenPairs = new Set();

  for (let i = 0; i < valid.length; i += 1) {
    for (let j = i + 1; j < valid.length; j += 1) {
      const a = valid[i];
      const b = valid[j];
      if (a.venue === b.venue) continue;

      const fpA = fps[i];
      const fpB = fps[j];

      // Strict anti-false-positive guards
      if (fpA.negated !== fpB.negated) continue;
      if (
        (fpA.direction === 'UP' && fpB.direction === 'DOWN') ||
        (fpA.direction === 'DOWN' && fpB.direction === 'UP')
      ) {
        continue;
      }

      const sharedYears = [...fpA.years].filter((y) => fpB.years.has(y));
      if (fpA.years.size > 0 && fpB.years.size > 0 && sharedYears.length === 0) continue;

      const sharedThresholds = [...fpA.thresholds].filter((t) => fpB.thresholds.has(t));
      if (fpA.thresholds.size > 0 && fpB.thresholds.size > 0 && sharedThresholds.length === 0) continue;

      const sharedEntities = [...fpA.tokens].filter((t) => fpB.tokens.has(t));
      if (sharedEntities.length === 0) continue;
      if (sharedEntities.length < 2 && sharedThresholds.length === 0 && sharedYears.length === 0) continue;

      const unionSize = new Set([...fpA.tokens, ...fpB.tokens]).size;
      const minSetSize = Math.max(1, Math.min(fpA.tokens.size, fpB.tokens.size));
      const jaccard = unionSize > 0 ? sharedEntities.length / unionSize : 0;
      const overlap = sharedEntities.length / minSetSize;

      let similarity = 0.5 * jaccard + 0.5 * overlap;
      if (sharedThresholds.length > 0) similarity += 0.15;
      if (sharedYears.length > 0) similarity += 0.10;
      if (fpA.direction && fpA.direction === fpB.direction && fpA.direction !== 'MIXED') similarity += 0.05;
      similarity = Math.min(1, similarity);

      if (similarity < minSimilarity) continue;

      const spreadProb = Math.abs(a.yesProbability - b.yesProbability);
      const spreadBps = Math.round(spreadProb * 10000);
      if (spreadBps < minSpreadBps) continue;

      const buyYes = a.yesProbability <= b.yesProbability ? a : b;
      const buyNo = a.yesProbability <= b.yesProbability ? b : a;
      const pairKey = `${buyYes.venue}:${buyYes.id}__${buyNo.venue}:${buyNo.id}`;
      if (seenPairs.has(pairKey)) continue;
      seenPairs.add(pairKey);

      const buyYesPrice = roundNum(buyYes.yesProbability, 4);
      const buyNoPrice = roundNum(1 - buyNo.yesProbability, 4);
      const impliedCombinedCost = roundNum(buyYesPrice + buyNoPrice, 4);
      const grossEdgeRatio = impliedCombinedCost > 0 ? spreadProb / impliedCombinedCost : 0;
      const isRealMoneyPair = REAL_MONEY_VENUES.has(buyYes.venue) && REAL_MONEY_VENUES.has(buyNo.venue);

      opportunities.push({
        pairId: pairKey,
        executionGrade: isRealMoneyPair ? 'REAL_MONEY_PAIR' : 'CROSS_VENUE_SIGNAL',
        matchConfidence: roundNum(similarity, 3),
        sharedEntities,
        sharedYears,
        sharedThresholds,
        buyYesOn: buyYes.venue,
        buyNoOn: buyNo.venue,
        buyYesPrice,
        buyNoPrice,
        impliedCombinedCost,
        spreadPct: roundNum(spreadProb * 100, 2),
        spreadBps,
        grossEdgePct: roundNum(grossEdgeRatio * 100, 2),
        grossEdgeBps: Math.round(grossEdgeRatio * 10000),
        buyYesMarket: {
          venue: buyYes.venue,
          id: buyYes.id,
          title: buyYes.title,
          yesProbability: buyYes.yesProbability,
          liquidityUsd: buyYes.liquidityUsd ?? 0,
          url: buyYes.url,
        },
        buyNoMarket: {
          venue: buyNo.venue,
          id: buyNo.id,
          title: buyNo.title,
          yesProbability: buyNo.yesProbability,
          noProbability: buyNoPrice,
          liquidityUsd: buyNo.liquidityUsd ?? 0,
          url: buyNo.url,
        },
      });
    }
  }

  opportunities.sort((x, y) => {
    const gradeRankX = x.executionGrade === 'REAL_MONEY_PAIR' ? 1 : 0;
    const gradeRankY = y.executionGrade === 'REAL_MONEY_PAIR' ? 1 : 0;
    if (gradeRankY !== gradeRankX) return gradeRankY - gradeRankX;
    if (y.spreadBps !== x.spreadBps) return y.spreadBps - x.spreadBps;
    return y.matchConfidence - x.matchConfidence;
  });

  return opportunities.slice(0, maxOpportunities);
}

export async function getPredictionMarketOdds({ query, q, limit = 10 } = {}) {
  const started = Date.now();
  const cleanQuery = String(query ?? q ?? '').trim();
  if (cleanQuery.length > 160) {
    throw new InputValidationError('Query must be 160 characters or fewer.', 'QUERY_TOO_LONG');
  }
  const boundedLimit = Math.min(25, Math.max(1, Number(limit) || 10));
  const queryTokens = cleanQuery
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2);

  return withEdgeCache(`pred-odds:${cleanQuery.toLowerCase()}:${boundedLimit}`, 60, async () => {
    const polyUrl = cleanQuery
      ? `https://gamma-api.polymarket.com/public-search?q=${encodeURIComponent(cleanQuery)}&limit_per_type=8`
      : 'https://gamma-api.polymarket.com/markets?closed=false&limit=15&order=volume24hr&ascending=false';

    const matchedSeries = KALSHI_SERIES_HINTS.find((h) => cleanQuery && h.re.test(cleanQuery))?.series || null;
    const kalshiEventsUrl = 'https://api.elections.kalshi.com/trade-api/v2/events?status=open&with_nested_markets=true&limit=50';
    const kalshiSeriesUrl = matchedSeries
      ? `https://api.elections.kalshi.com/trade-api/v2/markets?status=open&limit=15&series_ticker=${encodeURIComponent(matchedSeries)}`
      : null;

    const manifoldUrl = `https://api.manifold.markets/v0/search-markets?term=${encodeURIComponent(cleanQuery || '2026')}&contractType=BINARY&filter=open&sort=liquidity&limit=10`;
    const metaculusUrl = `https://www.metaculus.com/api/posts/?search=${encodeURIComponent(cleanQuery || 'AI')}&limit=5`;

    const [polyRes, kalshiEventsRes, kalshiSeriesRes, manifoldRes, metaculusRes] = await Promise.all([
      fetchJson(polyUrl, { headers: { 'User-Agent': WEBIN_UA, Accept: 'application/json' } }, 5500),
      fetchJson(kalshiEventsUrl, { headers: { 'User-Agent': WEBIN_UA, Accept: 'application/json' } }, 6500),
      kalshiSeriesUrl ? fetchJson(kalshiSeriesUrl, { headers: { 'User-Agent': WEBIN_UA, Accept: 'application/json' } }, 6500) : Promise.resolve({ ok: false, data: null }),
      fetchJson(manifoldUrl, { headers: { 'User-Agent': WEBIN_UA, Accept: 'application/json' } }, 6500),
      fetchJson(metaculusUrl, { headers: { 'User-Agent': WEBIN_UA, Accept: 'application/json' } }, 5500),
    ]);

    const normalizedMarkets = [];

    // 1. Parse Polymarket Gamma
    if (polyRes.ok && polyRes.data) {
      const polyRaw = Array.isArray(polyRes.data)
        ? polyRes.data
        : [
            ...(Array.isArray(polyRes.data.markets) ? polyRes.data.markets : []),
            ...(Array.isArray(polyRes.data.events) ? polyRes.data.events.flatMap((e) => (Array.isArray(e.markets) ? e.markets : [])) : []),
          ];
      for (const m of polyRaw.slice(0, 12)) {
        const prob = parsePolymarketYesProb(m);
        if (prob === null) continue;
        const vol = Number(m.volumeNum ?? m.volume ?? m.volume24hr ?? 0) || 0;
        const liq = Number(m.liquidityNum ?? m.liquidity ?? 0) || 0;
        const title = String(m.question || m.title || '').trim();
        if (!title) continue;
        normalizedMarkets.push({
          venue: 'polymarket',
          id: String(m.id || m.slug || ''),
          title,
          yesProbability: prob,
          yesProbabilityPct: roundNum(prob * 100, 2),
          volumeUsd: roundNum(vol, 2),
          volume24hUsd: roundNum(Number(m.volume24hr || 0), 2),
          liquidityUsd: roundNum(liq, 2),
          closeTime: m.endDate || m.endDateIso || null,
          url: m.slug ? `https://polymarket.com/event/${m.slug}` : 'https://polymarket.com',
          relevance: roundNum(scoreQueryMatch(title, queryTokens), 2),
        });
      }
    }

    // 2. Parse Kalshi v2 (_dollars / _fp fields)
    const kalshiCandidates = [];
    if (kalshiSeriesRes.ok && Array.isArray(kalshiSeriesRes.data?.markets)) {
      for (const m of kalshiSeriesRes.data.markets) {
        kalshiCandidates.push({ market: m, eventTitle: m.title || '' });
      }
    }
    if (kalshiEventsRes.ok && Array.isArray(kalshiEventsRes.data?.events)) {
      for (const ev of kalshiEventsRes.data.events) {
        const nested = Array.isArray(ev.markets) ? ev.markets : [];
        for (const m of nested.slice(0, 3)) {
          kalshiCandidates.push({ market: m, eventTitle: ev.title || ev.sub_title || '' });
        }
      }
    }

    const seenKalshi = new Set();
    const scoredKalshi = [];
    for (const { market: m, eventTitle } of kalshiCandidates) {
      if (!m?.ticker || seenKalshi.has(m.ticker)) continue;
      seenKalshi.add(m.ticker);
      const prob = parseKalshiYesProb(m);
      if (prob === null) continue;
      const fullTitle = [m.title || eventTitle, m.yes_sub_title || m.subtitle].filter(Boolean).join(' — ');
      const rel = scoreQueryMatch(`${fullTitle} ${m.ticker} ${m.event_ticker || ''}`, queryTokens);
      if (queryTokens.length > 0 && rel === 0 && !matchedSeries) continue;
      const vol = Number(m.volume_fp ?? m.volume ?? 0) || 0;
      const vol24 = Number(m.volume_24h_fp ?? 0) || 0;
      const oi = Number(m.open_interest_fp ?? 0) || 0;
      scoredKalshi.push({
        venue: 'kalshi',
        id: m.ticker,
        title: fullTitle.slice(0, 220),
        yesProbability: prob,
        yesProbabilityPct: roundNum(prob * 100, 2),
        yesBidUsd: Number.isFinite(Number(m.yes_bid_dollars)) ? roundNum(Number(m.yes_bid_dollars), 4) : null,
        yesAskUsd: Number.isFinite(Number(m.yes_ask_dollars)) ? roundNum(Number(m.yes_ask_dollars), 4) : null,
        volumeUsd: roundNum(vol, 2),
        volume24hUsd: roundNum(vol24, 2),
        liquidityUsd: roundNum(oi, 2),
        closeTime: m.close_time || m.expected_expiration_time || null,
        url: `https://kalshi.com/markets/${encodeURIComponent(String(m.event_ticker || m.ticker).toLowerCase())}`,
        relevance: roundNum(Math.max(rel, matchedSeries && m.ticker.startsWith(matchedSeries) ? 0.75 : 0), 2),
      });
    }
    scoredKalshi
      .sort((a, b) => (b.relevance - a.relevance) || ((b.volumeUsd + b.liquidityUsd) - (a.volumeUsd + a.liquidityUsd)))
      .slice(0, 8)
      .forEach((item) => normalizedMarkets.push(item));

    // 3. Parse Manifold Markets
    if (manifoldRes.ok && Array.isArray(manifoldRes.data)) {
      for (const m of manifoldRes.data.slice(0, 8)) {
        const prob = Number(m.probability);
        if (!Number.isFinite(prob) || prob < 0 || prob > 1) continue;
        const title = String(m.question || '').trim();
        if (!title) continue;
        normalizedMarkets.push({
          venue: 'manifold',
          id: String(m.id || ''),
          title,
          yesProbability: roundNum(prob, 4),
          yesProbabilityPct: roundNum(prob * 100, 2),
          volumeUsd: roundNum(Number(m.volume || 0), 2),
          volume24hUsd: roundNum(Number(m.volume24Hours || 0), 2),
          liquidityUsd: roundNum(Number(m.totalLiquidity || 0), 2),
          uniqueTraders: Number(m.uniqueBettorCount || 0),
          closeTime: m.closeTime ? new Date(m.closeTime).toISOString() : null,
          url: m.url || `https://manifold.markets`,
          relevance: roundNum(scoreQueryMatch(title, queryTokens), 2),
        });
      }
    }

    // 4. Parse Metaculus (community forecasts when available)
    if (metaculusRes.ok && Array.isArray(metaculusRes.data?.results)) {
      for (const p of metaculusRes.data.results.slice(0, 4)) {
        const latest = p.question?.aggregations?.recency_weighted?.latest;
        const center = Array.isArray(latest?.centers) ? Number(latest.centers[0]) : null;
        if (!Number.isFinite(center) || center < 0 || center > 1) continue;
        normalizedMarkets.push({
          venue: 'metaculus',
          id: String(p.id),
          title: String(p.title || '').trim(),
          yesProbability: roundNum(center, 4),
          yesProbabilityPct: roundNum(center * 100, 2),
          volumeUsd: 0,
          volume24hUsd: 0,
          liquidityUsd: Number(p.nr_forecasters || 0),
          uniqueTraders: Number(p.nr_forecasters || 0),
          closeTime: p.scheduled_close_time || null,
          url: p.slug ? `https://www.metaculus.com/questions/${p.id}/${p.slug}/` : `https://www.metaculus.com/questions/${p.id}/`,
          relevance: roundNum(scoreQueryMatch(p.title, queryTokens), 2),
        });
      }
    }

    // Rank within each venue and interleave round-robin so no single venue crowds out cross-market consensus
    const byVenue = new Map();
    for (const m of normalizedMarkets) {
      if (!byVenue.has(m.venue)) byVenue.set(m.venue, []);
      byVenue.get(m.venue).push(m);
    }
    for (const arr of byVenue.values()) {
      arr.sort((a, b) => (b.relevance - a.relevance) || ((b.volumeUsd + b.liquidityUsd * 2) - (a.volumeUsd + a.liquidityUsd * 2)));
    }
    const venueOrder = ['polymarket', 'kalshi', 'manifold', 'metaculus'].filter((v) => byVenue.has(v));
    const topMarkets = [];
    for (let idx = 0; topMarkets.length < boundedLimit; idx += 1) {
      let addedAny = false;
      for (const v of venueOrder) {
        const list = byVenue.get(v);
        if (list[idx] && topMarkets.length < boundedLimit) {
          topMarkets.push(list[idx]);
          addedAny = true;
        }
      }
      if (!addedAny) break;
    }
    const probs = topMarkets.map((m) => m.yesProbability).filter((p) => Number.isFinite(p));
    let simpleMean = null;
    let weightedMean = null;
    let minProb = null;
    let maxProb = null;

    if (probs.length > 0) {
      simpleMean = roundNum(probs.reduce((acc, v) => acc + v, 0) / probs.length, 4);
      minProb = roundNum(Math.min(...probs), 4);
      maxProb = roundNum(Math.max(...probs), 4);
      let wSum = 0;
      let wTotal = 0;
      for (const m of topMarkets) {
        const w = Math.log10(Math.max(10, (m.volumeUsd || 0) + (m.liquidityUsd || 0) + 10));
        wSum += m.yesProbability * w;
        wTotal += w;
      }
      weightedMean = wTotal > 0 ? roundNum(wSum / wTotal, 4) : simpleMean;
    }

    const venuesWithMatches = [...new Set(topMarkets.map((m) => m.venue))];
    const arbitrageOpportunities = detectPredictionArbitrageOpportunities(normalizedMarkets, {
      minSimilarity: 0.45,
      minSpreadBps: 50,
      maxOpportunities: 10,
    });
    const bestArb = arbitrageOpportunities[0] || null;
    const realMoneyPairCount = arbitrageOpportunities.filter((o) => o.executionGrade === 'REAL_MONEY_PAIR').length;

    return {
      ok: true,
      tool: 'prediction_market_odds',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      query: cleanQuery || '(top active markets)',
      marketCount: topMarkets.length,
      consensus: {
        simpleMeanProbability: simpleMean,
        simpleMeanPct: simpleMean !== null ? roundNum(simpleMean * 100, 2) : null,
        weightedMeanProbability: weightedMean,
        weightedMeanPct: weightedMean !== null ? roundNum(weightedMean * 100, 2) : null,
        minProbability: minProb,
        maxProbability: maxProb,
        spreadPct: minProb !== null && maxProb !== null ? roundNum((maxProb - minProb) * 100, 2) : null,
        venuesWithMatches,
      },
      arbitrageSummary: {
        opportunityCount: arbitrageOpportunities.length,
        realMoneyPairCount,
        bestSpreadBps: bestArb ? bestArb.spreadBps : 0,
        bestSpreadPct: bestArb ? bestArb.spreadPct : 0,
        bestGrossEdgeBps: bestArb ? bestArb.grossEdgeBps : 0,
        bestPair: bestArb
          ? {
              buyYesOn: bestArb.buyYesOn,
              buyNoOn: bestArb.buyNoOn,
              spreadBps: bestArb.spreadBps,
              grossEdgePct: bestArb.grossEdgePct,
              executionGrade: bestArb.executionGrade,
            }
          : null,
      },
      arbitrageOpportunities,
      markets: topMarkets,
      sources: {
        polymarket: { ok: polyRes.ok, status: polyRes.status },
        kalshi: { ok: kalshiEventsRes.ok || kalshiSeriesRes.ok, status: kalshiEventsRes.status, seriesProbed: matchedSeries },
        manifold: { ok: manifoldRes.ok, status: manifoldRes.status },
        metaculus: { ok: metaculusRes.ok, status: metaculusRes.status },
      },
    };
  });
}

// ============================================================================
// 3. /v1/defi-yield-tvl ($0.003) — DefiLlama Risk-Filtered Yields & TVL
// ============================================================================
function scorePoolRisk(pool) {
  let score = 15;
  const flags = [];
  const tvl = Number(pool.tvlUsd || 0);
  const apy = Number(pool.apy || 0);
  const apyBase = Number(pool.apyBase || 0);
  const apyReward = Number(pool.apyReward || 0);

  if (tvl < 500000) { score += 30; flags.push('LOW_TVL'); }
  else if (tvl < 2000000) { score += 15; flags.push('MODERATE_TVL'); }
  if (pool.ilRisk === 'yes') { score += 20; flags.push('IMPERMANENT_LOSS_RISK'); }
  if (pool.outlier) { score += 25; flags.push('OUTLIER_APY'); }
  if (apy > 50) { score += 20; flags.push('HIGH_APY_VARIANCE'); }
  if (apyReward > 0 && apyBase > 0 && apyReward > apyBase * 2) {
    score += 12;
    flags.push('REWARD_EMISSION_HEAVY');
  }
  if (pool.stablecoin) score = Math.max(5, score - 10);

  score = Math.min(100, Math.max(0, score));
  const tier = score <= 25 ? 'LOW' : score <= 55 ? 'MEDIUM' : 'HIGH';
  return { riskScore: score, riskTier: tier, riskFlags: flags };
}

export async function getDefiYieldTvl({
  chain = null,
  protocol = null,
  stablecoinOnly = false,
  minTvl = 1000000,
  minApy = 0,
  maxApy = 250,
  sortBy = 'apy',
  limit = 15,
} = {}) {
  const started = Date.now();
  const normChain = chain ? String(chain).trim() : '';
  const normProtocol = protocol ? String(protocol).trim().toLowerCase() : '';
  const onlyStable = stablecoinOnly === true || String(stablecoinOnly).toLowerCase() === 'true' || String(stablecoinOnly) === '1';
  const minTvlNum = Math.max(0, Number(minTvl ?? 1000000) || 0);
  const minApyNum = Math.max(0, Number(minApy ?? 0) || 0);
  const maxApyNum = Math.min(10000, Math.max(1, Number(maxApy ?? 250) || 250));
  const boundedLimit = Math.min(30, Math.max(1, Number(limit) || 15));
  const sortMode = String(sortBy || 'apy').toLowerCase() === 'tvl' ? 'tvl' : 'apy';

  if (normChain.length > 64 || normProtocol.length > 80) {
    throw new InputValidationError('Chain or protocol filter is too long.', 'INVALID_FILTER');
  }

  const cacheKey = `defi:${normChain.toLowerCase()}:${normProtocol}:${onlyStable}:${minTvlNum}:${minApyNum}:${maxApyNum}:${sortMode}:${boundedLimit}`;

  return withEdgeCache(cacheKey, 180, async () => {
    const protoSlug = normProtocol ? normProtocol.replace(/[^a-z0-9-]/g, '') : '';
    const [yieldsRes, chainsRes, protoTvlRes] = await Promise.all([
      fetchJson('https://yields.llama.fi/pools', { headers: { 'User-Agent': WEBIN_UA } }, 9500),
      fetchJson('https://api.llama.fi/v2/chains', { headers: { 'User-Agent': WEBIN_UA } }, 7000),
      protoSlug
        ? fetchJson(`https://api.llama.fi/tvl/${encodeURIComponent(protoSlug)}`, { headers: { 'User-Agent': WEBIN_UA } }, 7000)
        : Promise.resolve({ ok: false, data: null }),
    ]);

    if (!yieldsRes.ok || !Array.isArray(yieldsRes.data?.data)) {
      throw new Error(`DefiLlama yields upstream unavailable (${yieldsRes.error || 'invalid response'})`);
    }

    const allPools = yieldsRes.data.data;
    const chainLower = normChain.toLowerCase();
    const filtered = [];

    for (const p of allPools) {
      if (!p || p.outlier === true) continue;
      const tvl = Number(p.tvlUsd || 0);
      const apy = Number(p.apy ?? 0);
      if (!Number.isFinite(tvl) || tvl < minTvlNum) continue;
      if (!Number.isFinite(apy) || apy < minApyNum || apy > maxApyNum) continue;
      if (onlyStable && !p.stablecoin) continue;
      if (chainLower && String(p.chain || '').toLowerCase() !== chainLower) continue;
      if (normProtocol) {
        const proj = String(p.project || '').toLowerCase();
        if (proj !== normProtocol && !proj.includes(normProtocol)) continue;
      }

      const risk = scorePoolRisk(p);
      filtered.push({
        poolId: p.pool,
        chain: p.chain,
        project: p.project,
        symbol: p.symbol,
        tvlUsd: Math.round(tvl),
        apy: roundNum(apy, 3),
        apyBase: p.apyBase !== null && p.apyBase !== undefined ? roundNum(Number(p.apyBase), 3) : null,
        apyReward: p.apyReward !== null && p.apyReward !== undefined ? roundNum(Number(p.apyReward), 3) : null,
        apyPct7D: p.apyPct7D !== null && p.apyPct7D !== undefined ? roundNum(Number(p.apyPct7D), 3) : null,
        apyPct30D: p.apyPct30D !== null && p.apyPct30D !== undefined ? roundNum(Number(p.apyPct30D), 3) : null,
        stablecoin: Boolean(p.stablecoin),
        ilRisk: p.ilRisk || 'unknown',
        exposure: p.exposure || 'unknown',
        poolMeta: p.poolMeta || null,
        ...risk,
      });
    }

    filtered.sort((a, b) => (sortMode === 'tvl' ? b.tvlUsd - a.tvlUsd : b.apy - a.apy));
    const topPools = filtered.slice(0, boundedLimit);

    let chainOverview = null;
    if (chainsRes.ok && Array.isArray(chainsRes.data)) {
      const targetChain = chainLower
        ? chainsRes.data.find((c) => String(c.name || '').toLowerCase() === chainLower)
        : null;
      if (targetChain) {
        chainOverview = {
          name: targetChain.name,
          tvlUsd: Math.round(Number(targetChain.tvl || 0)),
          tokenSymbol: targetChain.tokenSymbol || null,
          chainId: targetChain.chainId || null,
        };
      } else {
        const topChains = [...chainsRes.data]
          .sort((a, b) => Number(b.tvl || 0) - Number(a.tvl || 0))
          .slice(0, 6)
          .map((c) => ({ name: c.name, tvlUsd: Math.round(Number(c.tvl || 0)) }));
        chainOverview = { topChainsByTvl: topChains };
      }
    }

    const protocolTvlUsd = protoTvlRes.ok && Number.isFinite(Number(protoTvlRes.data))
      ? Math.round(Number(protoTvlRes.data))
      : null;

    const avgApy = topPools.length > 0
      ? roundNum(topPools.reduce((acc, p) => acc + p.apy, 0) / topPools.length, 3)
      : null;

    return {
      ok: true,
      tool: 'defi_yield_tvl',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      filters: {
        chain: normChain || 'all',
        protocol: normProtocol || 'all',
        stablecoinOnly: onlyStable,
        minTvlUsd: minTvlNum,
        apyRange: [minApyNum, maxApyNum],
        sortBy: sortMode,
      },
      summary: {
        totalPoolsScanned: allPools.length,
        matchingPoolsCount: filtered.length,
        returnedCount: topPools.length,
        averageTopApyPct: avgApy,
        protocolTvlUsd,
      },
      chainOverview,
      pools: topPools,
      sources: {
        defillamaYields: yieldsRes.ok,
        defillamaChains: chainsRes.ok,
        defillamaProtocolTvl: protoTvlRes.ok,
      },
    };
  });
}

// ============================================================================
// 4. /v1/solana-wallet-intel ($0.002) — Solana Mainnet Public RPC Intel
// ============================================================================
const SOL_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const KNOWN_SOL_MINTS = {
  EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: { symbol: 'USDC', name: 'USD Coin', isStable: true },
  Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: { symbol: 'USDT', name: 'Tether USD', isStable: true },
  So11111111111111111111111111111111111111112: { symbol: 'WSOL', name: 'Wrapped SOL', isStable: false },
  JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN: { symbol: 'JUP', name: 'Jupiter', isStable: false },
  mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So: { symbol: 'mSOL', name: 'Marinade Staked SOL', isStable: false },
  J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn: { symbol: 'JitoSOL', name: 'Jito Staked SOL', isStable: false },
  DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263: { symbol: 'BONK', name: 'Bonk', isStable: false },
  cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij: { symbol: 'cbBTC', name: 'Coinbase Wrapped BTC', isStable: false },
};

async function solanaRpcCall(endpoints, method, params = [], timeoutMs = 4500) {
  for (const endpoint of endpoints) {
    const res = await fetchJson(
      endpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      },
      timeoutMs
    );
    if (res.ok && res.data && !res.data.error && res.data.result !== undefined) {
      return { ok: true, result: res.data.result, endpoint };
    }
  }
  return { ok: false, result: null, endpoint: null };
}

export async function getSolanaWalletIntel({ address, wallet, query, limit = 10 } = {}) {
  const started = Date.now();
  const addr = String(address ?? wallet ?? query ?? '').trim();
  if (!SOL_ADDR_RE.test(addr)) {
    throw new InputValidationError('A valid base58 Solana wallet address (32-44 base58 characters) is required.', 'INVALID_SOLANA_ADDRESS');
  }
  const txLimit = Math.min(20, Math.max(1, Number(limit) || 10));

  return withEdgeCache(`sol-wallet:${addr}:${txLimit}`, 30, async () => {
    // Rotate primary endpoint per RPC method to avoid burst 429s on free public Solana RPC pools
    const balRpcs = [
      'https://solana-rpc.publicnode.com',
      'https://solana-mainnet.gateway.tatum.io',
      'https://solana.leorpc.com/?api_key=FREE',
      'https://api.mainnet-beta.solana.com',
    ];
    const epochRpcs = [
      'https://solana-mainnet.gateway.tatum.io',
      'https://solana-rpc.publicnode.com',
      'https://solana.leorpc.com/?api_key=FREE',
      'https://api.mainnet-beta.solana.com',
    ];
    const sigsRpcs = [
      'https://solana-rpc.publicnode.com',
      'https://solana.leorpc.com/?api_key=FREE',
      'https://solana-mainnet.gateway.tatum.io',
      'https://api.mainnet-beta.solana.com',
    ];
    const splRpcs = [
      'https://solana.leorpc.com/?api_key=FREE',
      'https://api.mainnet-beta.solana.com',
      'https://solana-rpc.publicnode.com',
      'https://solana-mainnet.gateway.tatum.io',
    ];

    const [balRes, epochRes, sigsRes, splRes] = await Promise.all([
      solanaRpcCall(balRpcs, 'getBalance', [addr]),
      solanaRpcCall(epochRpcs, 'getEpochInfo', []),
      solanaRpcCall(sigsRpcs, 'getSignaturesForAddress', [addr, { limit: txLimit }]),
      solanaRpcCall(splRpcs, 'getTokenAccountsByOwner', [
        addr,
        { programId: SPL_TOKEN_PROGRAM_ID },
        { encoding: 'jsonParsed' },
      ]),
    ]);

    if (!balRes.ok && !epochRes.ok) {
      throw new Error('Solana public RPC endpoints are currently unavailable.');
    }

    const lamports = Number(balRes.result?.value ?? 0);
    const solBalance = roundNum(lamports / 1e9, 6);

    const rawSplAccounts = Array.isArray(splRes.result?.value) ? splRes.result.value : [];
    const nonZeroTokens = [];
    let usdcBalance = 0;
    let usdtBalance = 0;

    for (const acc of rawSplAccounts) {
      const info = acc?.account?.data?.parsed?.info;
      if (!info) continue;
      const uiAmount = Number(info.tokenAmount?.uiAmount ?? 0);
      if (!Number.isFinite(uiAmount) || uiAmount <= 0) continue;
      const mint = String(info.mint || '');
      const known = KNOWN_SOL_MINTS[mint] || null;
      if (mint === 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v') usdcBalance += uiAmount;
      if (mint === 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB') usdtBalance += uiAmount;
      nonZeroTokens.push({
        mint,
        symbol: known?.symbol || null,
        name: known?.name || null,
        amount: roundNum(uiAmount, 6),
        decimals: Number(info.tokenAmount?.decimals ?? 0),
        tokenAccount: acc.pubkey,
        knownToken: Boolean(known),
      });
    }

    nonZeroTokens.sort((a, b) => {
      if (a.knownToken !== b.knownToken) return a.knownToken ? -1 : 1;
      return b.amount - a.amount;
    });

    const recentTransactions = (Array.isArray(sigsRes.result) ? sigsRes.result : []).map((tx) => ({
      signature: tx.signature,
      slot: tx.slot,
      blockTimeIso: tx.blockTime ? new Date(tx.blockTime * 1000).toISOString() : null,
      confirmationStatus: tx.confirmationStatus || null,
      status: tx.err ? 'FAILED' : 'SUCCESS',
      memo: tx.memo || null,
    }));

    const ep = epochRes.result || null;
    const clusterHealth = ep
      ? {
          slot: ep.absoluteSlot,
          blockHeight: ep.blockHeight,
          epoch: ep.epoch,
          slotIndex: ep.slotIndex,
          slotsInEpoch: ep.slotsInEpoch,
          epochProgressPct: ep.slotsInEpoch ? roundNum((ep.slotIndex / ep.slotsInEpoch) * 100, 2) : null,
          transactionCount: ep.transactionCount || null,
        }
      : null;

    return {
      ok: true,
      tool: 'solana_wallet_intel',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      network: 'solana-mainnet',
      address: addr,
      balances: {
        sol: solBalance,
        lamports,
        usdc: roundNum(usdcBalance, 6),
        usdt: roundNum(usdtBalance, 6),
      },
      splTokens: {
        totalAccountsFound: rawSplAccounts.length,
        nonZeroTokenCount: nonZeroTokens.length,
        topHoldings: nonZeroTokens.slice(0, 15),
      },
      recentTransactions,
      clusterHealth,
      sources: {
        balanceRpc: balRes.endpoint,
        splRpc: splRes.endpoint,
        epochRpc: epochRes.endpoint,
      },
    };
  });
}

// ============================================================================
// 5. /v1/tech-research-search ($0.003) — HN Algolia + arXiv + Wikipedia
// ============================================================================
function parseArxivAtom(xml, maxItems = 5) {
  const entries = [];
  const matches = xml.matchAll(/<entry>([\s\S]*?)<\/entry>/gi);
  for (const m of matches) {
    if (entries.length >= maxItems) break;
    const block = m[1];
    const id = decodeXmlEntities((block.match(/<id>([\s\S]*?)<\/id>/i) || [])[1]);
    const title = decodeXmlEntities((block.match(/<title>([\s\S]*?)<\/title>/i) || [])[1]);
    const summary = decodeXmlEntities((block.match(/<summary>([\s\S]*?)<\/summary>/i) || [])[1]);
    const published = decodeXmlEntities((block.match(/<published>([\s\S]*?)<\/published>/i) || [])[1]);
    const updated = decodeXmlEntities((block.match(/<updated>([\s\S]*?)<\/updated>/i) || [])[1]);
    const authors = [...block.matchAll(/<author>\s*<name>([\s\S]*?)<\/name>/gi)]
      .map((a) => decodeXmlEntities(a[1]))
      .slice(0, 5);
    const categories = [...block.matchAll(/<category[^>]*term="([^"]+)"/gi)]
      .map((c) => c[1])
      .slice(0, 4);
    const arxivId = id.split('/abs/').pop() || id;
    if (!title) continue;
    entries.push({
      source: 'arxiv',
      id: arxivId,
      title,
      url: id.replace(/^http:\/\//i, 'https://'),
      pdfUrl: id ? id.replace('/abs/', '/pdf/').replace(/^http:\/\//i, 'https://') : null,
      authors,
      categories,
      publishedAt: published || null,
      updatedAt: updated || null,
      snippet: summary.slice(0, 360),
    });
  }
  return entries;
}

export async function searchTechResearch({ query, q, limit = 5 } = {}) {
  const started = Date.now();
  const cleanQuery = String(query ?? q ?? '').trim();
  if (!cleanQuery || cleanQuery.length > 200) {
    throw new InputValidationError('A non-empty research query (1-200 chars) is required.', 'INVALID_QUERY');
  }
  const perSource = Math.min(10, Math.max(1, Number(limit) || 5));

  return withEdgeCache(`tech-research:${cleanQuery.toLowerCase()}:${perSource}`, 300, async () => {
    const hnUrl = `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(cleanQuery)}&tags=story&hitsPerPage=${perSource}`;
    const arxivTerms = cleanQuery.split(/\s+/).filter(Boolean).slice(0, 6).map((w) => encodeURIComponent(w)).join('+');
    const arxivUrl = `https://export.arxiv.org/api/query?search_query=all:${arxivTerms}&start=0&max_results=${perSource}&sortBy=relevance`;
    const wikiUrl = `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(cleanQuery)}&format=json&srlimit=${perSource}`;

    const [hnRes, arxivRes, wikiRes] = await Promise.all([
      fetchJson(hnUrl, { headers: { 'User-Agent': WEBIN_UA } }, 6500),
      fetchText(arxivUrl, { headers: { 'User-Agent': WEBIN_UA } }, 8500),
      fetchJson(wikiUrl, { headers: { 'User-Agent': WEBIN_UA } }, 6500),
    ]);

    const hackerNews = (Array.isArray(hnRes.data?.hits) ? hnRes.data.hits : [])
      .filter((h) => h.title)
      .slice(0, perSource)
      .map((h) => ({
        source: 'hacker_news',
        id: String(h.objectID || ''),
        title: String(h.title).trim(),
        url: h.url || `https://news.ycombinator.com/item?id=${h.objectID}`,
        hnDiscussionUrl: `https://news.ycombinator.com/item?id=${h.objectID}`,
        author: h.author || null,
        points: Number(h.points || 0),
        commentsCount: Number(h.num_comments || 0),
        publishedAt: h.created_at || null,
      }));

    let arxivPapers = arxivRes.ok && arxivRes.text ? parseArxivAtom(arxivRes.text, perSource) : [];
    let paperSource = arxivPapers.length > 0 ? 'arxiv_api' : null;

    // Fallback to HuggingFace arXiv Papers Search -> CrossRef when export.arxiv.org returns 429 on shared edge IPs
    if (arxivPapers.length === 0) {
      const hfRes = await fetchJson(
        `https://huggingface.co/api/papers/search?q=${encodeURIComponent(cleanQuery)}`,
        { headers: { 'User-Agent': WEBIN_UA } },
        6500
      );
      if (hfRes.ok && Array.isArray(hfRes.data) && hfRes.data.length > 0) {
        paperSource = 'huggingface_arxiv_fallback';
        arxivPapers = hfRes.data
          .filter((item) => item?.paper?.id && item?.paper?.title)
          .slice(0, perSource)
          .map((item) => {
            const p = item.paper;
            return {
              source: 'arxiv',
              id: String(p.id),
              title: String(p.title).trim(),
              url: `https://arxiv.org/abs/${encodeURIComponent(p.id)}`,
              pdfUrl: `https://arxiv.org/pdf/${encodeURIComponent(p.id)}`,
              authors: Array.isArray(p.authors) ? p.authors.map((a) => a.name).filter(Boolean).slice(0, 5) : [],
              categories: [],
              publishedAt: p.publishedAt || null,
              updatedAt: null,
              snippet: String(p.summary || '').replace(/\s+/g, ' ').trim().slice(0, 360),
            };
          });
      } else {
        const crRes = await fetchJson(
          `https://api.crossref.org/works?query=${encodeURIComponent(cleanQuery)}&rows=${perSource}&mailto=support@webinstudio.co.kr`,
          { headers: { 'User-Agent': WEBIN_UA } },
          6500
        );
        const items = Array.isArray(crRes.data?.message?.items) ? crRes.data.message.items : [];
        if (items.length > 0) {
          paperSource = 'crossref_fallback';
          arxivPapers = items.slice(0, perSource).map((w) => ({
            source: 'crossref',
            id: String(w.DOI || ''),
            title: String((Array.isArray(w.title) ? w.title[0] : w.title) || '').trim(),
            url: w.URL || (w.DOI ? `https://doi.org/${w.DOI}` : null),
            pdfUrl: null,
            authors: Array.isArray(w.author)
              ? w.author.map((a) => [a.given, a.family].filter(Boolean).join(' ')).filter(Boolean).slice(0, 5)
              : [],
            categories: Array.isArray(w.subject) ? w.subject.slice(0, 3) : [],
            publishedAt: w.created?.['date-time'] || null,
            updatedAt: null,
            snippet: decodeXmlEntities(w.abstract || w['container-title']?.[0] || '').slice(0, 320),
          })).filter((x) => x.title);
        }
      }
    }

    const wikipediaArticles = (Array.isArray(wikiRes.data?.query?.search) ? wikiRes.data.query.search : [])
      .slice(0, perSource)
      .map((w) => ({
        source: 'wikipedia',
        id: String(w.pageid),
        title: String(w.title || '').trim(),
        url: `https://en.wikipedia.org/wiki/${encodeURIComponent(String(w.title || '').replace(/ /g, '_'))}`,
        wordCount: Number(w.wordcount || 0),
        publishedAt: w.timestamp || null,
        snippet: decodeXmlEntities(w.snippet || '').slice(0, 320),
      }));

    // Deduplicate unified stream across sources by normalized URL/title
    const seen = new Set();
    const unifiedResults = [];
    const maxRows = Math.max(hackerNews.length, arxivPapers.length, wikipediaArticles.length);
    for (let i = 0; i < maxRows; i += 1) {
      for (const item of [wikipediaArticles[i], arxivPapers[i], hackerNews[i]]) {
        if (!item) continue;
        const dedupKey = (item.url || item.title).toLowerCase().replace(/\/+$/, '');
        if (seen.has(dedupKey)) continue;
        seen.add(dedupKey);
        unifiedResults.push({
          source: item.source,
          title: item.title,
          url: item.url,
          publishedAt: item.publishedAt || null,
          snippet: item.snippet || (item.points !== undefined ? `${item.points} HN points · ${item.commentsCount} comments` : null),
        });
      }
    }

    return {
      ok: true,
      tool: 'tech_research_search',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      query: cleanQuery,
      totalResults: unifiedResults.length,
      countsBySource: {
        hackerNews: hackerNews.length,
        arxiv: arxivPapers.length,
        wikipedia: wikipediaArticles.length,
      },
      unifiedResults,
      hackerNews,
      arxivPapers,
      wikipediaArticles,
      sources: {
        hackerNewsAlgolia: hnRes.ok,
        arxivApi: arxivRes.ok,
        academicPaperSource: paperSource,
        wikipediaApi: wikiRes.ok,
      },
    };
  });
}

// ============================================================================
// 6. /v1/osv-vuln-lookup ($0.002) — Live Google OSV CVE/GHSA Lookup
// ============================================================================
const OSV_ECOSYSTEM_MAP = {
  npm: 'npm',
  node: 'npm',
  javascript: 'npm',
  pypi: 'PyPI',
  python: 'PyPI',
  pip: 'PyPI',
  go: 'Go',
  golang: 'Go',
  'crates.io': 'crates.io',
  crates: 'crates.io',
  cargo: 'crates.io',
  rust: 'crates.io',
  maven: 'Maven',
  java: 'Maven',
  nuget: 'NuGet',
  packagist: 'Packagist',
  rubygems: 'RubyGems',
  pub: 'Pub',
  hex: 'Hex',
};

function normalizeOsvSeverity(vuln) {
  const dbSev = String(vuln?.database_specific?.severity || '').toUpperCase();
  if (['CRITICAL', 'HIGH', 'MODERATE', 'MEDIUM', 'LOW'].includes(dbSev)) {
    return dbSev === 'MEDIUM' ? 'MODERATE' : dbSev;
  }
  const sevArr = Array.isArray(vuln?.severity) ? vuln.severity : [];
  for (const s of sevArr) {
    const scoreStr = String(s.score || '');
    const numeric = Number(scoreStr);
    if (Number.isFinite(numeric)) {
      if (numeric >= 9) return 'CRITICAL';
      if (numeric >= 7) return 'HIGH';
      if (numeric >= 4) return 'MODERATE';
      return 'LOW';
    }
    if (scoreStr.startsWith('CVSS:3') || scoreStr.startsWith('CVSS:4')) {
      if (/AV:N.*AC:L.*C:H.*I:H.*A:H/.test(scoreStr)) return 'CRITICAL';
      if (/C:H|I:H|A:H/.test(scoreStr)) return 'HIGH';
      return 'MODERATE';
    }
  }
  return 'UNKNOWN';
}

function compareSemverLoose(a, b) {
  const pa = String(a || '').replace(/^v/i, '').split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = String(b || '').replace(/^v/i, '').split(/[^0-9]+/).filter(Boolean).map(Number);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da !== db) return da - db;
  }
  return String(a).localeCompare(String(b));
}

export async function lookupOsvVulnerabilities({ ecosystem = 'npm', package: pkg, name, version = null } = {}) {
  const started = Date.now();
  const rawPkg = String(pkg ?? name ?? '').trim();
  if (!rawPkg || rawPkg.length > 200 || /[\s\r\n\0]/.test(rawPkg)) {
    throw new InputValidationError('A valid package name (1-200 chars, no whitespace) is required.', 'INVALID_PACKAGE');
  }
  const ecoKey = String(ecosystem || 'npm').trim().toLowerCase();
  const normEco = OSV_ECOSYSTEM_MAP[ecoKey];
  if (!normEco) {
    throw new InputValidationError(
      `Unsupported ecosystem "${ecosystem}". Supported: npm, PyPI, Go, crates.io, Maven, NuGet, Packagist, RubyGems.`,
      'UNSUPPORTED_ECOSYSTEM'
    );
  }
  const cleanVersion = version !== null && version !== undefined && String(version).trim()
    ? String(version).trim()
    : null;
  if (cleanVersion && (cleanVersion.length > 80 || /[\r\n\0]/.test(cleanVersion))) {
    throw new InputValidationError('Invalid package version string.', 'INVALID_VERSION');
  }

  return withEdgeCache(`osv:${normEco}:${rawPkg}:${cleanVersion || 'all'}`, 300, async () => {
    const body = {
      package: { name: rawPkg, ecosystem: normEco },
      ...(cleanVersion ? { version: cleanVersion } : {}),
    };
    const res = await fetchJson(
      'https://api.osv.dev/v1/query',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'User-Agent': WEBIN_UA },
        body: JSON.stringify(body),
      },
      7500
    );

    if (!res.ok) {
      throw new Error(`OSV.dev API query failed (${res.error || 'unknown error'})`);
    }

    const rawVulns = Array.isArray(res.data?.vulns) ? res.data.vulns : [];
    const severityCounts = { critical: 0, high: 0, moderate: 0, low: 0, unknown: 0 };
    const allFixedVersions = new Set();

    const vulnerabilities = rawVulns.map((v) => {
      const severity = normalizeOsvSeverity(v);
      severityCounts[severity.toLowerCase()] = (severityCounts[severity.toLowerCase()] || 0) + 1;

      const fixedVersions = [];
      for (const aff of Array.isArray(v.affected) ? v.affected : []) {
        for (const range of Array.isArray(aff.ranges) ? aff.ranges : []) {
          for (const ev of Array.isArray(range.events) ? range.events : []) {
            if (ev.fixed && !fixedVersions.includes(ev.fixed)) {
              fixedVersions.push(ev.fixed);
              allFixedVersions.add(ev.fixed);
            }
          }
        }
      }

      const aliases = Array.isArray(v.aliases) ? v.aliases : [];
      const cves = aliases.filter((a) => /^CVE-/i.test(a));
      return {
        id: v.id,
        cves,
        aliases: aliases.slice(0, 8),
        severity,
        summary: String(v.summary || v.details || '').slice(0, 260),
        publishedAt: v.published || null,
        modifiedAt: v.modified || null,
        fixedVersions: fixedVersions.slice(0, 6),
        advisoryUrl: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
      };
    });

    // Sort highest severity first
    const sevRank = { CRITICAL: 4, HIGH: 3, MODERATE: 2, LOW: 1, UNKNOWN: 0 };
    vulnerabilities.sort((a, b) => (sevRank[b.severity] - sevRank[a.severity]) || String(b.publishedAt || '').localeCompare(String(a.publishedAt || '')));

    const sortedFixed = [...allFixedVersions].sort(compareSemverLoose);
    const minimumSafeVersion = sortedFixed.length > 0 ? sortedFixed[sortedFixed.length - 1] : null;

    const riskScore = Math.min(
      100,
      severityCounts.critical * 40 +
        severityCounts.high * 25 +
        severityCounts.moderate * 12 +
        severityCounts.low * 5 +
        severityCounts.unknown * 8
    );

    let verdict = 'SAFE';
    if (severityCounts.critical > 0) verdict = 'VULNERABLE_CRITICAL';
    else if (severityCounts.high > 0) verdict = 'VULNERABLE_HIGH';
    else if (severityCounts.moderate > 0) verdict = 'VULNERABLE_MODERATE';
    else if (vulnerabilities.length > 0) verdict = 'VULNERABLE_LOW';

    const upgradeRecommendation =
      vulnerabilities.length === 0
        ? `No known OSV advisories matched ${rawPkg}${cleanVersion ? `@${cleanVersion}` : ''} (${normEco}).`
        : minimumSafeVersion
          ? `Upgrade ${rawPkg} (${normEco}) to >= ${minimumSafeVersion} to remediate ${vulnerabilities.length} known advisor${vulnerabilities.length === 1 ? 'y' : 'ies'}.`
          : `Review ${vulnerabilities.length} advisory(ies) for ${rawPkg} (${normEco}); no fixed release tag was listed in OSV ranges.`;

    return {
      ok: true,
      tool: 'osv_vuln_lookup',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      ecosystem: normEco,
      package: rawPkg,
      version: cleanVersion,
      vulnerabilityCount: vulnerabilities.length,
      severityCounts,
      riskScore,
      verdict,
      minimumSafeVersion,
      upgradeRecommendation,
      vulnerabilities: vulnerabilities.slice(0, 25),
      source: 'osv.dev',
    };
  });
}

// ============================================================================
// 7. /v1/ip-asn-threat-intel ($0.002) — RIPEstat + ipwho.is + Bogon/Cloud Intel
// ============================================================================
const CLOUD_ASN_MAP = {
  16509: 'Amazon AWS',
  14618: 'Amazon AWS',
  15169: 'Google Cloud / Google',
  396982: 'Google Cloud',
  8075: 'Microsoft Azure',
  13335: 'Cloudflare',
  14061: 'DigitalOcean',
  24940: 'Hetzner Online',
  16276: 'OVHcloud',
  31898: 'Oracle Cloud',
  54113: 'Fastly',
  20940: 'Akamai',
  63949: 'Akamai / Linode',
  20473: 'Vultr / Choopa',
  45102: 'Alibaba Cloud',
  132203: 'Tencent Cloud',
  9009: 'M247 (VPN/Hosting)',
};

const ANYCAST_DNS_IPS = new Set(['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '2606:4700:4700::1111', '2001:4860:4860::8888']);

function parseAndClassifyIp(rawIp) {
  const ip = String(rawIp || '').trim().replace(/^\[|\]$/g, '');
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const octs = v4.slice(1).map(Number);
    if (octs.some((n) => n < 0 || n > 255)) return null;
    const [a, b, c] = octs;
    let bogonReason = null;
    let isPrivate = false;
    if (a === 0) bogonReason = 'RFC1122_UNSPECIFIED_0/8';
    else if (a === 10) { bogonReason = 'RFC1918_PRIVATE_10/8'; isPrivate = true; }
    else if (a === 100 && b >= 64 && b <= 127) { bogonReason = 'RFC6598_CGNAT_100.64/10'; isPrivate = true; }
    else if (a === 127) { bogonReason = 'RFC1122_LOOPBACK_127/8'; isPrivate = true; }
    else if (a === 169 && b === 254) { bogonReason = 'RFC3927_LINK_LOCAL_METADATA_169.254/16'; isPrivate = true; }
    else if (a === 172 && b >= 16 && b <= 31) { bogonReason = 'RFC1918_PRIVATE_172.16/12'; isPrivate = true; }
    else if (a === 192 && b === 0 && c === 0) bogonReason = 'RFC6890_IETF_PROTOCOL';
    else if (a === 192 && b === 0 && c === 2) bogonReason = 'RFC5737_TEST_NET_1';
    else if (a === 192 && b === 168) { bogonReason = 'RFC1918_PRIVATE_192.168/16'; isPrivate = true; }
    else if (a === 198 && (b === 18 || b === 19)) bogonReason = 'RFC2544_BENCHMARK';
    else if (a === 198 && b === 51 && c === 100) bogonReason = 'RFC5737_TEST_NET_2';
    else if (a === 203 && b === 0 && c === 113) bogonReason = 'RFC5737_TEST_NET_3';
    else if (a >= 224) bogonReason = a >= 240 ? 'RFC1112_RESERVED_240/4' : 'RFC5771_MULTICAST_224/4';
    return { ip, ipVersion: 4, isBogon: Boolean(bogonReason), isPrivate, bogonReason };
  }

  // Strict IPv6 validation
  if (ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip) && !ip.includes(':::')) {
    const parts = ip.split('::');
    if (parts.length <= 2) {
      const left = parts[0] ? parts[0].split(':') : [];
      const right = parts[1] ? parts[1].split(':') : [];
      const allGroups = [...left, ...right];
      const validGroups = allGroups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
      const groupCountOk = parts.length === 1 ? allGroups.length === 8 : allGroups.length < 8;
      if (validGroups && groupCountOk) {
        const lower = ip.toLowerCase();
        let bogonReason = null;
        let isPrivate = false;
        if (lower === '::' || lower === '::1') { bogonReason = 'RFC4291_LOOPBACK_OR_UNSPECIFIED'; isPrivate = true; }
        else if (/^(fc|fd)/i.test(lower)) { bogonReason = 'RFC4193_ULA_PRIVATE'; isPrivate = true; }
        else if (/^fe[89ab]/i.test(lower)) { bogonReason = 'RFC4291_LINK_LOCAL'; isPrivate = true; }
        else if (/^ff/i.test(lower)) bogonReason = 'RFC4291_MULTICAST';
        else if (/^2001:0?db8:/i.test(lower)) bogonReason = 'RFC3849_DOCUMENTATION';
        return { ip: lower, ipVersion: 6, isBogon: Boolean(bogonReason), isPrivate, bogonReason };
      }
    }
  }
  return null;
}

function detectCloudProvider(asnNum, holderText) {
  if (asnNum && CLOUD_ASN_MAP[asnNum]) return CLOUD_ASN_MAP[asnNum];
  const h = String(holderText || '').toLowerCase();
  if (h.includes('amazon') || h.includes('aws')) return 'Amazon AWS';
  if (h.includes('google')) return 'Google Cloud / Google';
  if (h.includes('microsoft') || h.includes('azure')) return 'Microsoft Azure';
  if (h.includes('cloudflare')) return 'Cloudflare';
  if (h.includes('digitalocean')) return 'DigitalOcean';
  if (h.includes('hetzner')) return 'Hetzner Online';
  if (h.includes('ovh')) return 'OVHcloud';
  if (h.includes('oracle')) return 'Oracle Cloud';
  if (h.includes('fastly')) return 'Fastly';
  if (h.includes('akamai') || h.includes('linode')) return 'Akamai';
  if (h.includes('vultr') || h.includes('choopa')) return 'Vultr';
  if (h.includes('alibaba') || h.includes('aliyun')) return 'Alibaba Cloud';
  if (h.includes('tencent')) return 'Tencent Cloud';
  return null;
}

export async function analyzeIpAsnThreatIntel({ ip, address, query } = {}) {
  const started = Date.now();
  const parsed = parseAndClassifyIp(ip ?? address ?? query);
  if (!parsed) {
    throw new InputValidationError('A valid IPv4 or IPv6 address is required (e.g. "8.8.8.8" or "2606:4700:4700::1111").', 'INVALID_IP');
  }

  // Fast <1ms return for private/bogon ranges (never leak internal SSRF targets)
  if (parsed.isBogon) {
    return {
      ok: true,
      tool: 'ip_asn_threat_intel',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      ip: parsed.ip,
      ipVersion: parsed.ipVersion,
      isBogon: true,
      isPrivate: parsed.isPrivate,
      bogonReason: parsed.bogonReason,
      asn: null,
      asnHolder: null,
      prefix: null,
      rir: null,
      cloudProvider: null,
      networkType: 'private_bogon',
      geo: null,
      threatSignals: ['NON_ROUTABLE_BOGON_OR_PRIVATE', parsed.bogonReason],
      riskScore: parsed.bogonReason.includes('METADATA') ? 90 : 35,
      sources: { deterministicRfcCheck: true },
    };
  }

  return withEdgeCache(`ip-asn:${parsed.ip}`, 300, async () => {
    const [ripeNetRes, ripeRirRes, ipWhoRes] = await Promise.all([
      fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(parsed.ip)}`, { headers: { 'User-Agent': WEBIN_UA } }, 6500),
      fetchJson(`https://stat.ripe.net/data/rir/data.json?resource=${encodeURIComponent(parsed.ip)}`, { headers: { 'User-Agent': WEBIN_UA } }, 6500),
      fetchJson(`https://ipwho.is/${encodeURIComponent(parsed.ip)}`, { headers: { 'User-Agent': WEBIN_UA } }, 6500),
    ]);

    const ripeAsns = Array.isArray(ripeNetRes.data?.data?.asns) ? ripeNetRes.data.data.asns : [];
    const primaryAsnNum = ripeAsns[0]
      ? Number(ripeAsns[0])
      : ipWhoRes.data?.success && ipWhoRes.data?.connection?.asn
        ? Number(ipWhoRes.data.connection.asn)
        : null;
    const prefix = ripeNetRes.data?.data?.prefix || null;
    const rirEntry = Array.isArray(ripeRirRes.data?.data?.rirs) ? ripeRirRes.data.data.rirs[0] : null;
    const rir = rirEntry?.rir || null;

    const needRipeGeoFallback = !(ipWhoRes.ok && ipWhoRes.data?.success);
    const [asOverviewRes, ripeGeoRes] = await Promise.all([
      primaryAsnNum
        ? fetchJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${primaryAsnNum}`, { headers: { 'User-Agent': WEBIN_UA } }, 3000)
        : Promise.resolve({ ok: false, data: null }),
      needRipeGeoFallback
        ? fetchJson(`https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=${encodeURIComponent(parsed.ip)}`, { headers: { 'User-Agent': WEBIN_UA } }, 3500)
        : Promise.resolve({ ok: false, data: null }),
    ]);

    const asnHolder =
      asOverviewRes.data?.data?.holder ||
      ipWhoRes.data?.connection?.org ||
      ipWhoRes.data?.connection?.isp ||
      null;
    const announced = asOverviewRes.data?.data?.announced ?? Boolean(prefix);
    const cloudProvider = detectCloudProvider(primaryAsnNum, `${asnHolder || ''} ${ipWhoRes.data?.connection?.isp || ''}`);

    let geo = null;
    if (ipWhoRes.ok && ipWhoRes.data?.success) {
      geo = {
        country: ipWhoRes.data.country || null,
        countryCode: ipWhoRes.data.country_code || null,
        region: ipWhoRes.data.region || null,
        city: ipWhoRes.data.city || null,
        latitude: Number.isFinite(Number(ipWhoRes.data.latitude)) ? roundNum(Number(ipWhoRes.data.latitude), 4) : null,
        longitude: Number.isFinite(Number(ipWhoRes.data.longitude)) ? roundNum(Number(ipWhoRes.data.longitude), 4) : null,
        timezone: ipWhoRes.data.timezone?.id || null,
      };
    } else if (ripeGeoRes.ok && Array.isArray(ripeGeoRes.data?.data?.located_resources)) {
      const loc = ripeGeoRes.data.data.located_resources[0]?.locations?.[0];
      if (loc) {
        geo = {
          country: loc.country || null,
          countryCode: loc.country || null,
          region: null,
          city: loc.city || null,
          latitude: Number.isFinite(Number(loc.latitude)) ? roundNum(Number(loc.latitude), 4) : null,
          longitude: Number.isFinite(Number(loc.longitude)) ? roundNum(Number(loc.longitude), 4) : null,
          timezone: null,
        };
      }
    }

    const threatSignals = [];
    let riskScore = 5;
    let networkType = 'isp_or_enterprise';

    if (ANYCAST_DNS_IPS.has(parsed.ip)) {
      networkType = 'anycast_public_dns';
      threatSignals.push('WELL_KNOWN_PUBLIC_ANYCAST_DNS');
      riskScore = 0;
    } else if (cloudProvider) {
      networkType = 'cloud_datacenter';
      threatSignals.push(`CLOUD_HOSTING_ASN:${cloudProvider.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`);
      riskScore += 15;
    }
    if (!announced && !prefix) {
      threatSignals.push('UNANNOUNCED_BGP_PREFIX');
      riskScore += 30;
    }
    if (primaryAsnNum === 9009 || /vpn|proxy|tor|bulletproof|hosting/i.test(String(asnHolder || ''))) {
      threatSignals.push('HOSTING_OR_PROXY_AS_INDICATOR');
      riskScore += 20;
    }

    return {
      ok: true,
      tool: 'ip_asn_threat_intel',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      ip: parsed.ip,
      ipVersion: parsed.ipVersion,
      isBogon: false,
      isPrivate: false,
      asn: primaryAsnNum ? `AS${primaryAsnNum}` : null,
      asnNumber: primaryAsnNum,
      asnHolder,
      prefix,
      announced: Boolean(announced),
      rir,
      isp: ipWhoRes.data?.connection?.isp || null,
      orgDomain: ipWhoRes.data?.connection?.domain || null,
      cloudProvider,
      networkType,
      geo,
      threatSignals,
      riskScore: Math.min(100, riskScore),
      sources: {
        ripestatNetworkInfo: ripeNetRes.ok,
        ripestatRir: ripeRirRes.ok,
        ripestatAsOverview: asOverviewRes.ok,
        ipwhois: Boolean(ipWhoRes.ok && ipWhoRes.data?.success),
        ripestatGeoFallback: ripeGeoRes.ok,
      },
    };
  });
}

// ============================================================================
// 8. /v1/ens-basename-resolve ($0.001) — .eth ENS, .base.eth Basenames & 0x Reverse
// ============================================================================
const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const ENS_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.eth$/i;
const BASE_REVERSE_REGISTRAR = '0x79EA96012eEa67A83431F1701B3dFf7e37F9E282';
const BASE_L2_RESOLVER = '0xC6d566A56A1aFf6508b41f6c90ff131615583BCD';

async function resolveBaseReverseOnchain(address) {
  const addrPadded = address.toLowerCase().replace(/^0x/, '').padStart(64, '0');
  const step1 = await fetchJson(
    'https://base-rpc.publicnode.com',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': WEBIN_UA },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'eth_call',
        params: [{ to: BASE_REVERSE_REGISTRAR, data: `0xbffbe61c${addrPadded}` }, 'latest'],
      }),
    },
    5500
  );
  const nodeHex = step1.data?.result;
  if (!step1.ok || typeof nodeHex !== 'string' || nodeHex.length !== 66) {
    return { ok: false, basename: null };
  }
  const step2 = await fetchJson(
    'https://base-rpc.publicnode.com',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': WEBIN_UA },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'eth_call',
        params: [{ to: BASE_L2_RESOLVER, data: `0x691f3431${nodeHex.slice(2)}` }, 'latest'],
      }),
    },
    5500
  );
  const decoded = decodeAbiString(step2.data?.result);
  return { ok: step2.ok, basename: decoded && decoded.includes('.') ? decoded : null };
}

export async function resolveEnsBasename({ name, address, query } = {}) {
  const started = Date.now();
  const raw = String(name ?? address ?? query ?? '').trim();
  const isAddress = EVM_ADDR_RE.test(raw);
  const isEnsOrBase = !isAddress && ENS_NAME_RE.test(raw);

  if (!isAddress && !isEnsOrBase) {
    throw new InputValidationError(
      'Provide a valid .eth ENS name (e.g. "vitalik.eth"), .base.eth Basename (e.g. "jesse.base.eth"), or 0x EVM address.',
      'INVALID_ENS_OR_ADDRESS'
    );
  }

  const normalizedQuery = raw.toLowerCase();
  const direction = isAddress ? 'reverse' : 'forward';

  return withEdgeCache(`ens-base:${direction}:${normalizedQuery}`, 300, async () => {
    const [ensDataRes, ensIdeasRes, baseRevRes] = await Promise.all([
      fetchJson(`https://api.ensdata.net/${encodeURIComponent(normalizedQuery)}`, { headers: { 'User-Agent': WEBIN_UA } }, 6500),
      fetchJson(`https://api.ensideas.com/ens/resolve/${encodeURIComponent(normalizedQuery)}`, { headers: { 'User-Agent': WEBIN_UA } }, 6500),
      isAddress ? resolveBaseReverseOnchain(normalizedQuery) : Promise.resolve({ ok: false, basename: null }),
    ]);

    const ed = ensDataRes.ok && ensDataRes.data && !ensDataRes.data.error ? ensDataRes.data : null;
    const ei = ensIdeasRes.ok && ensIdeasRes.data && !ensIdeasRes.data.error ? ensIdeasRes.data : null;

    const resolvedAddress = isAddress
      ? raw
      : ed?.address || ei?.address || null;

    const isBaseQuery = !isAddress && normalizedQuery.endsWith('.base.eth');
    const ensPrimary = ed?.ens_primary || ed?.ens || ei?.name || (!isAddress && !isBaseQuery ? normalizedQuery : null);
    const basename = baseRevRes.basename || (isBaseQuery && resolvedAddress ? normalizedQuery : null);
    const primaryName = isBaseQuery
      ? basename || ensPrimary
      : ensPrimary || basename || null;

    const resolved = Boolean(isAddress ? primaryName : resolvedAddress);
    const records = ed
      ? {
          description: ed.description || null,
          twitter: ed.twitter || null,
          github: ed.github || null,
          url: ed.url || null,
          email: ed.email || null,
          contentHash: ed.contentHash || null,
        }
      : null;

    return {
      ok: true,
      tool: 'ens_basename_resolve',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      direction,
      query: raw,
      resolved,
      address: resolvedAddress,
      ensName: ensPrimary && !ensPrimary.endsWith('.base.eth') ? ensPrimary : null,
      basename: basename || (ensPrimary && ensPrimary.endsWith('.base.eth') ? ensPrimary : null),
      primaryName,
      avatar: ed?.avatar_small || ed?.avatar || ei?.avatar || null,
      records,
      sources: {
        ensdata: Boolean(ed),
        ensideas: Boolean(ei && (ei.address || ei.name)),
        baseL2ReverseRpc: Boolean(baseRevRes.ok && baseRevRes.basename),
      },
    };
  });
}

// ============================================================================
// 9. /v1/evm-tx-receipt-decode ($0.002) — Base/ETH/Arbitrum Tx & Receipt Decoder
// ============================================================================
const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const EVM_TX_RPCS = {
  base: {
    chainId: 8453,
    rpcs: [
      'https://base-rpc.publicnode.com',
      'https://base.drpc.org',
      'https://base.meowrpc.com',
      'https://base.public.blockpi.network/v1/rpc/public',
      'https://base-pokt.nodies.app',
      'https://mainnet.base.org',
    ],
  },
  ethereum: {
    chainId: 1,
    rpcs: [
      'https://ethereum-rpc.publicnode.com',
      'https://eth.drpc.org',
      'https://eth.meowrpc.com',
      'https://ethereum.public.blockpi.network/v1/rpc/public',
      'https://eth-pokt.nodies.app',
    ],
  },
  eth: {
    chainId: 1,
    rpcs: [
      'https://ethereum-rpc.publicnode.com',
      'https://eth.drpc.org',
      'https://eth.meowrpc.com',
      'https://ethereum.public.blockpi.network/v1/rpc/public',
      'https://eth-pokt.nodies.app',
    ],
  },
  arbitrum: {
    chainId: 42161,
    rpcs: [
      'https://arbitrum-one-rpc.publicnode.com',
      'https://arbitrum.drpc.org',
      'https://arb1.arbitrum.io/rpc',
      'https://arbitrum.meowrpc.com',
      'https://arb-pokt.nodies.app',
    ],
  },
  arb: {
    chainId: 42161,
    rpcs: [
      'https://arbitrum-one-rpc.publicnode.com',
      'https://arbitrum.drpc.org',
      'https://arb1.arbitrum.io/rpc',
      'https://arbitrum.meowrpc.com',
      'https://arb-pokt.nodies.app',
    ],
  },
};

const BUILTIN_4BYTE_SELECTORS = {
  '0xa9059cbb': 'transfer(address,uint256)',
  '0x095ea7b3': 'approve(address,uint256)',
  '0x23b872dd': 'transferFrom(address,address,uint256)',
  '0x42842e0e': 'safeTransferFrom(address,address,uint256)',
  '0xe3ee160e': 'transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)',
  '0xcf092995': 'transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)',
  '0xd0e30db0': 'deposit()',
  '0x2e1a7d4d': 'withdraw(uint256)',
  '0xac9650d8': 'multicall(bytes[])',
  '0x5ae401dc': 'multicall(uint256,bytes[])',
  '0x3593564c': 'execute(bytes,bytes[],uint256)',
  '0x38ed1739': 'swapExactTokensForTokens(uint256,uint256,address[],address,uint256)',
  '0x7ff36ab5': 'swapExactETHForTokens(uint256,address[],address,uint256)',
  '0x18cbafe5': 'swapExactTokensForETH(uint256,uint256,address[],address,uint256)',
  '0x414bf389': 'exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))',
  '0x04e45aaf': 'exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))',
  '0x6a761202': 'execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)',
  '0x40c10f19': 'mint(address,uint256)',
  '0x42966c68': 'burn(uint256)',
  '0x3ccfd60b': 'withdraw()',
};

const TOPIC0_TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const TOPIC0_APPROVAL = '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925';
const TOPIC0_DEPOSIT = '0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c';
const TOPIC0_WITHDRAWAL = '0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65';
const TOPIC0_AUTH_USED = '0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5';

const KNOWN_EVM_TOKENS = {
  '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913': { symbol: 'USDC', decimals: 6 },
  '0x4200000000000000000000000000000000000006': { symbol: 'WETH', decimals: 18 },
  '0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf': { symbol: 'cbBTC', decimals: 8 },
  '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48': { symbol: 'USDC', decimals: 6 },
  '0xdac17f958d2ee523a2206206994597c13d831ec7': { symbol: 'USDT', decimals: 6 },
  '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2': { symbol: 'WETH', decimals: 18 },
  '0x6b175474e89094c44da98b954eedeac495271d0f': { symbol: 'DAI', decimals: 18 },
  '0xaf88d065e77c8cc2239327c5edb3a432268e5831': { symbol: 'USDC', decimals: 6 },
  '0x82af49447d8a07e3bd95bd0d56f35241523fbab1': { symbol: 'WETH', decimals: 18 },
};

function topicToAddress(topicHex) {
  const clean = String(topicHex || '').replace(/^0x/i, '');
  if (clean.length !== 64) return null;
  return `0x${clean.slice(24).toLowerCase()}`;
}

export async function decodeEvmTxReceipt({ txHash, hash, tx, chain = 'base' } = {}) {
  const started = Date.now();
  const cleanHash = String(txHash ?? hash ?? tx ?? '').trim();
  if (!TX_HASH_RE.test(cleanHash)) {
    throw new InputValidationError('A valid 0x 64-hex-char EVM transaction hash is required.', 'INVALID_TX_HASH');
  }
  const chainKey = String(chain || 'base').trim().toLowerCase();
  const chainMeta = EVM_TX_RPCS[chainKey];
  if (!chainMeta) {
    throw new InputValidationError(`Unsupported chain "${chain}". Supported: base, ethereum, arbitrum.`, 'UNSUPPORTED_CHAIN');
  }
  const canonicalChain = chainMeta.chainId === 8453 ? 'base' : chainMeta.chainId === 1 ? 'ethereum' : 'arbitrum';

  return withEdgeCache(`evm-tx:${canonicalChain}:${cleanHash.toLowerCase()}`, 600, async () => {
    let txObj = null;
    let receiptObj = null;
    let usedRpc = null;

    for (const rpc of chainMeta.rpcs) {
      const res = await fetchJson(
        rpc,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'User-Agent': WEBIN_UA },
          body: JSON.stringify([
            { jsonrpc: '2.0', id: 1, method: 'eth_getTransactionByHash', params: [cleanHash] },
            { jsonrpc: '2.0', id: 2, method: 'eth_getTransactionReceipt', params: [cleanHash] },
          ]),
        },
        7000
      );
      if (res.ok && Array.isArray(res.data)) {
        txObj = res.data.find((x) => x.id === 1)?.result || null;
        receiptObj = res.data.find((x) => x.id === 2)?.result || null;
        usedRpc = rpc;
        break;
      }
    }

    if (!usedRpc) {
      throw new Error(`RPC unavailable for ${canonicalChain}.`);
    }

    if (!txObj && !receiptObj) {
      return {
        ok: true,
        tool: 'evm_tx_receipt_decode',
        provider: 'Webin Studio',
        generatedAt: new Date().toISOString(),
        latencyMs: Date.now() - started,
        chain: canonicalChain,
        chainId: chainMeta.chainId,
        txHash: cleanHash.toLowerCase(),
        found: false,
        status: 'NOT_FOUND',
        rpcUsed: usedRpc,
      };
    }

    const inputData = String(txObj?.input || '0x');
    const selector = inputData.length >= 10 ? inputData.slice(0, 10).toLowerCase() : null;
    let methodSignature = selector ? BUILTIN_4BYTE_SELECTORS[selector] || null : (inputData === '0x' ? 'ETH_NATIVE_TRANSFER' : null);
    let selectorSource = methodSignature ? 'builtin' : null;

    if (selector && !methodSignature) {
      const sigRes = await fetchJson(
        `https://api.openchain.xyz/signature-database/v1/lookup?function=${encodeURIComponent(selector)}&filter=true`,
        { headers: { 'User-Agent': WEBIN_UA } },
        4500
      );
      const matches = sigRes.ok ? sigRes.data?.result?.function?.[selector] : null;
      if (Array.isArray(matches) && matches.length > 0 && matches[0]?.name) {
        methodSignature = matches[0].name;
        selectorSource = 'openchain_4byte';
      }
    }

    const gasUsed = receiptObj?.gasUsed ? Number(hexToBigInt(receiptObj.gasUsed)) : null;
    const gasLimit = txObj?.gas ? Number(hexToBigInt(txObj.gas)) : null;
    const effGasWei = hexToBigInt(receiptObj?.effectiveGasPrice || txObj?.gasPrice || '0x0');
    const txFeeWei = gasUsed !== null ? BigInt(gasUsed) * effGasWei : 0n;
    const l1FeeWei = receiptObj?.l1Fee ? hexToBigInt(receiptObj.l1Fee) : 0n;

    const status = receiptObj
      ? receiptObj.status === '0x1'
        ? 'SUCCESS'
        : 'REVERTED'
      : 'PENDING';

    const decodedLogs = [];
    const rawLogs = Array.isArray(receiptObj?.logs) ? receiptObj.logs : [];
    for (const log of rawLogs.slice(0, 40)) {
      const topic0 = String(log.topics?.[0] || '').toLowerCase();
      const contract = String(log.address || '').toLowerCase();
      const tokenMeta = KNOWN_EVM_TOKENS[contract] || null;

      if (topic0 === TOPIC0_TRANSFER && log.topics.length >= 3) {
        const from = topicToAddress(log.topics[1]);
        const to = topicToAddress(log.topics[2]);
        const isErc721 = log.topics.length === 4;
        const rawVal = isErc721 ? hexToBigInt(log.topics[3]) : hexToBigInt(log.data);
        decodedLogs.push({
          event: isErc721 ? 'ERC721_Transfer' : 'ERC20_Transfer',
          contract,
          tokenSymbol: tokenMeta?.symbol || null,
          from,
          to,
          rawAmount: rawVal.toString(),
          formattedAmount: !isErc721 && tokenMeta ? formatUnitsBigInt(rawVal, tokenMeta.decimals, 6) : null,
          tokenId: isErc721 ? rawVal.toString() : null,
        });
      } else if (topic0 === TOPIC0_APPROVAL && log.topics.length >= 3) {
        const owner = topicToAddress(log.topics[1]);
        const spender = topicToAddress(log.topics[2]);
        const rawVal = hexToBigInt(log.data);
        const isUnlimited = rawVal >= (2n ** 255n);
        decodedLogs.push({
          event: 'ERC20_Approval',
          contract,
          tokenSymbol: tokenMeta?.symbol || null,
          owner,
          spender,
          rawAmount: rawVal.toString(),
          formattedAmount: tokenMeta && !isUnlimited ? formatUnitsBigInt(rawVal, tokenMeta.decimals, 6) : null,
          isUnlimitedApproval: isUnlimited,
        });
      } else if (topic0 === TOPIC0_DEPOSIT && log.topics.length >= 2) {
        const rawVal = hexToBigInt(log.data);
        decodedLogs.push({
          event: 'WETH_Deposit',
          contract,
          account: topicToAddress(log.topics[1]),
          amountEth: formatUnitsBigInt(rawVal, 18, 6),
        });
      } else if (topic0 === TOPIC0_WITHDRAWAL && log.topics.length >= 2) {
        const rawVal = hexToBigInt(log.data);
        decodedLogs.push({
          event: 'WETH_Withdrawal',
          contract,
          account: topicToAddress(log.topics[1]),
          amountEth: formatUnitsBigInt(rawVal, 18, 6),
        });
      } else if (topic0 === TOPIC0_AUTH_USED && log.topics.length >= 2) {
        decodedLogs.push({
          event: 'EIP3009_AuthorizationUsed',
          contract,
          tokenSymbol: tokenMeta?.symbol || null,
          authorizer: topicToAddress(log.topics[1]),
          nonce: log.topics[2] || log.data,
        });
      }
    }

    return {
      ok: true,
      tool: 'evm_tx_receipt_decode',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      chain: canonicalChain,
      chainId: chainMeta.chainId,
      txHash: cleanHash.toLowerCase(),
      found: true,
      status,
      blockNumber: receiptObj?.blockNumber ? Number(hexToBigInt(receiptObj.blockNumber)) : txObj?.blockNumber ? Number(hexToBigInt(txObj.blockNumber)) : null,
      from: txObj?.from || receiptObj?.from || null,
      to: txObj?.to || receiptObj?.to || null,
      contractCreated: receiptObj?.contractAddress || null,
      nonce: txObj?.nonce ? Number(hexToBigInt(txObj.nonce)) : null,
      valueEth: txObj?.value ? formatUnitsBigInt(hexToBigInt(txObj.value), 18, 6) : 0,
      method: {
        selector,
        signature: methodSignature,
        source: selectorSource,
        calldataBytes: inputData.length > 2 ? (inputData.length - 2) / 2 : 0,
      },
      gas: {
        gasUsed,
        gasLimit,
        utilizationPct: gasUsed && gasLimit ? roundNum((gasUsed / gasLimit) * 100, 2) : null,
        effectiveGasPriceGwei: formatUnitsBigInt(effGasWei, 9, 6),
        txFeeEth: formatUnitsBigInt(txFeeWei, 18, 8),
        ...(l1FeeWei > 0n ? { l1FeeEth: formatUnitsBigInt(l1FeeWei, 18, 8) } : {}),
      },
      logsSummary: {
        totalLogs: rawLogs.length,
        decodedCount: decodedLogs.length,
        erc20TransferCount: decodedLogs.filter((l) => l.event === 'ERC20_Transfer').length,
        approvalCount: decodedLogs.filter((l) => l.event === 'ERC20_Approval').length,
      },
      decodedLogs,
      rpcUsed: usedRpc,
    };
  });
}

// ============================================================================
// 10. /v1/github-release-pulse ($0.002) — GitHub Releases REST + Atom Fallback
// ============================================================================
const BREAKING_RE = /\b(breaking[\s_-]?change|breaking|incompatible|removed deprecated|migration required|major rewrite)\b|!:/i;
const SECURITY_RE = /\b(cve-\d{4}-\d+|ghsa-[a-z0-9-]+|security fix|vulnerability|xss|ssrf|rce|sql injection|prototype pollution)\b/i;

function parseGithubAtomReleases(xml, owner, repo, limit = 10) {
  const entries = [];
  const matches = xml.matchAll(/<entry>([\s\S]*?)<\/entry>/gi);
  for (const m of matches) {
    if (entries.length >= limit) break;
    const block = m[1];
    const title = decodeXmlEntities((block.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]);
    const updated = decodeXmlEntities((block.match(/<updated>([\s\S]*?)<\/updated>/i) || [])[1]);
    const linkMatch = block.match(/<link[^>]*href="([^"]+)"/i);
    const link = linkMatch ? linkMatch[1] : `https://github.com/${owner}/${repo}/releases`;
    const tag = link.split('/releases/tag/').pop()?.split('?')[0] || title;
    const contentRaw = decodeXmlEntities((block.match(/<content[^>]*>([\s\S]*?)<\/content>/i) || [])[1]);
    const isPrerelease = /-(alpha|beta|rc|canary|preview|next|dev)\b/i.test(tag);
    entries.push({
      tag,
      name: title || tag,
      publishedAt: updated || null,
      url: link.startsWith('http') ? link : `https://github.com${link}`,
      isPrerelease,
      isDraft: false,
      assetCount: null,
      totalDownloads: null,
      breakingChangeSignal: BREAKING_RE.test(`${title} ${contentRaw}`),
      securityFixSignal: SECURITY_RE.test(`${title} ${contentRaw}`),
      summary: contentRaw.slice(0, 320),
    });
  }
  return entries;
}

export async function getGithubReleasePulse({ repo, limit = 10, env = {} } = {}) {
  const started = Date.now();
  const { owner, repo: repoName, fullName } = validateGithubRepoSlug(repo);
  const boundedLimit = Math.min(20, Math.max(1, Number(limit) || 10));

  return withEdgeCache(`gh-releases:${fullName.toLowerCase()}:${boundedLimit}`, 300, async () => {
    const headers = {
      'User-Agent': WEBIN_UA,
      Accept: 'application/vnd.github+json',
      ...(env?.GITHUB_TOKEN ? { Authorization: `Bearer ${env.GITHUB_TOKEN}` } : {}),
    };

    const restRes = await fetchJson(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/releases?per_page=${boundedLimit}`,
      { headers },
      6500
    );

    let releases = [];
    let source = 'github_rest';

    if (restRes.ok && Array.isArray(restRes.data)) {
      releases = restRes.data.slice(0, boundedLimit).map((r) => {
        const assets = Array.isArray(r.assets) ? r.assets : [];
        const totalDownloads = assets.reduce((sum, a) => sum + Number(a.download_count || 0), 0);
        const body = String(r.body || '');
        const tag = String(r.tag_name || '');
        return {
          tag,
          name: String(r.name || tag),
          publishedAt: r.published_at || r.created_at || null,
          url: r.html_url || `https://github.com/${fullName}/releases/tag/${encodeURIComponent(tag)}`,
          isPrerelease: Boolean(r.prerelease),
          isDraft: Boolean(r.draft),
          assetCount: assets.length,
          totalDownloads,
          breakingChangeSignal: BREAKING_RE.test(`${r.name || ''} ${body}`),
          securityFixSignal: SECURITY_RE.test(`${r.name || ''} ${body}`),
          summary: body.replace(/\r\n/g, '\n').replace(/\s+/g, ' ').trim().slice(0, 320),
        };
      });
    } else {
      // Bulletproof Atom feed fallback (never blocked by GitHub 60/hr unauthenticated REST quota!)
      source = 'github_atom_fallback';
      const atomRes = await fetchText(`https://github.com/${owner}/${repoName}/releases.atom`, { headers: { 'User-Agent': WEBIN_UA } }, 7000);
      if (atomRes.ok && atomRes.text) {
        releases = parseGithubAtomReleases(atomRes.text, owner, repoName, boundedLimit);
      }
      if (releases.length === 0) {
        const tagsAtom = await fetchText(`https://github.com/${owner}/${repoName}/tags.atom`, { headers: { 'User-Agent': WEBIN_UA } }, 7000);
        if (tagsAtom.ok && tagsAtom.text) {
          source = 'github_tags_atom_fallback';
          releases = parseGithubAtomReleases(tagsAtom.text, owner, repoName, boundedLimit);
        }
      }
    }

    // If REST returned 200 with 0 formal releases, also check tags.atom so tag-only repos still give pulse!
    if (restRes.ok && releases.length === 0) {
      const tagsAtom = await fetchText(`https://github.com/${owner}/${repoName}/tags.atom`, { headers: { 'User-Agent': WEBIN_UA } }, 6500);
      if (tagsAtom.ok && tagsAtom.text) {
        const tagEntries = parseGithubAtomReleases(tagsAtom.text, owner, repoName, boundedLimit);
        if (tagEntries.length > 0) {
          releases = tagEntries;
          source = 'github_tags_atom';
        }
      }
    }

    // Compute average release cadence in days
    const timestamps = releases
      .map((r) => (r.publishedAt ? Date.parse(r.publishedAt) : NaN))
      .filter((t) => Number.isFinite(t))
      .sort((a, b) => b - a);

    let releaseCadenceDays = null;
    if (timestamps.length >= 2) {
      let totalDiff = 0;
      for (let i = 0; i < timestamps.length - 1; i += 1) {
        totalDiff += Math.max(0, timestamps[i] - timestamps[i + 1]);
      }
      releaseCadenceDays = roundNum(totalDiff / (timestamps.length - 1) / 86400000, 1);
    }

    const totalRecentDownloads = releases.reduce((sum, r) => sum + (Number.isFinite(r.totalDownloads) ? r.totalDownloads : 0), 0);

    return {
      ok: true,
      tool: 'github_release_pulse',
      provider: 'Webin Studio',
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      repo: fullName,
      releaseCount: releases.length,
      latestRelease: releases[0] || null,
      releaseCadenceDays,
      prereleaseCount: releases.filter((r) => r.isPrerelease).length,
      breakingChangeDetected: releases.some((r) => r.breakingChangeSignal),
      securityFixDetected: releases.some((r) => r.securityFixSignal),
      totalRecentDownloads: source === 'github_rest' ? totalRecentDownloads : null,
      releases,
      source,
    };
  });
}
