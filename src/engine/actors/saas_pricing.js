import * as cheerio from 'cheerio';

const USER_AGENT = 'WebinStudio-IntelBot/1.0 (+https://apps.webinstudio.co.kr/; support@webinstudio.co.kr)';

const CURRENCY_MAP = {
  '$': 'USD',
  'US$': 'USD',
  'USD': 'USD',
  '€': 'EUR',
  'EUR': 'EUR',
  '£': 'GBP',
  'GBP': 'GBP',
  '₩': 'KRW',
  'KRW': 'KRW',
};

const TIER_NAME_REGEX = /^(free|hobby|starter|basic|personal|individual|developer|standard|core|essential|essentials|plus|pro|professional|growth|team|teams|business|scale|premium|advanced|enterprise|organization|organizations|org|dedicated|custom|ultimate|unlimited|startup|agency|pay as you go|pay-as-you-go|usage[- ]based)(?:\s+(?:plan|tier|cloud|edition))?$/i;

const TIER_ORDER_HINT = [
  'free', 'hobby', 'personal', 'individual', 'developer', 'starter', 'basic',
  'standard', 'core', 'essential', 'essentials', 'plus', 'pro', 'professional',
  'growth', 'team', 'teams', 'business', 'scale', 'premium', 'advanced',
  'organization', 'organizations', 'enterprise', 'dedicated', 'custom', 'ultimate',
];

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(typeof input === 'string' ? input : JSON.stringify(input));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function fetchWithRetry(url, { timeoutMs = 15000, maxRetries = 2, headers = {} } = {}) {
  let lastError;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        redirect: 'follow',
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,application/xml,application/rss+xml,application/atom+xml,application/json;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
          ...headers,
        },
      });
      clearTimeout(timer);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText} for ${url}`);
      }
      const text = await res.text();
      return {
        status: res.status,
        finalUrl: res.url || url,
        contentType: res.headers.get('content-type') || '',
        body: text,
      };
    } catch (err) {
      clearTimeout(timer);
      lastError = err;
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
      }
    }
  }
  throw lastError;
}

function cleanText(str) {
  return String(str || '')
    .replace(/\u00a0/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizePriceNumber(raw) {
  const num = Number(String(raw).replace(/,/g, ''));
  return Number.isFinite(num) ? num : null;
}

function detectCurrency(text) {
  const m = text.match(/\b(USD|EUR|GBP|KRW)\b|(US\$|\$|€|£|₩)/);
  if (!m) return 'USD';
  const sym = m[1] || m[2];
  return CURRENCY_MAP[sym] || 'USD';
}

function detectBillingPeriod(text) {
  const lower = text.toLowerCase();
  if (/(\/\s*(yr|year)|per\s+year|annually|billed\s+yearly|billed\s+annually)/.test(lower)) return 'year';
  if (/(\/\s*(mo|month)|per\s+month|monthly|\/\s*user\s*\/\s*mo)/.test(lower)) return 'month';
  if (/(per\s+(1k|100k|1m|million|gb|tb|mau|request|email|hour|minute|credit|token|transaction))/.test(lower)) return 'usage';
  if (/(custom|contact\s+sales|talk\s+to\s+sales|let'?s\s+talk|get\s+a\s+quote)/.test(lower)) return 'custom';
  return 'month';
}

function detectBillingUnit(text) {
  const lower = text.toLowerCase();
  if (/(per\s+user|\/\s*user|per\s+seat|\/\s*seat|per\s+member|\/\s*member|per\s+editor|\/\s*editor)/.test(lower)) return 'per_seat';
  if (/(per\s+project|\/\s*project)/.test(lower)) return 'per_project';
  if (/(per\s+org|\/\s*org|per\s+workspace|per\s+team)/.test(lower)) return 'per_workspace';
  if (/(per\s+(mau|gb|tb|email|inbox|request|1k|1m|million|hour|minute|drain|domain))/.test(lower)) return 'usage_based';
  if (/(custom|contact\s+sales|talk\s+to\s+sales)/.test(lower)) return 'custom';
  return 'flat';
}

function parsePriceFromText(text) {
  const normalized = cleanText(text)
    .replace(/([\$€£₩])\s+(\d)/g, '$1$2')
    .replace(/\bUSD\s+(\d)/g, '$$$1');

  const priceRegex = /(?:US\$|\$|€|£|₩)\s?(\d{1,6}(?:,\d{3})*(?:\.\d{1,5})?)(?:\s*(?:USD|EUR|GBP|KRW))?(?:\s*(?:\/|per)\s*(?:user|seat|member|editor|project|workspace|org|team|month|mo|year|yr|gb|tb|mau|1k|100k|1m|million|hour|minute|email|inbox|drain|domain)(?:\s*\/\s*(?:month|mo|year|yr))?)?/gi;
  const matches = [];
  let match;
  while ((match = priceRegex.exec(normalized)) !== null) {
    const raw = cleanText(match[0]);
    const amount = normalizePriceNumber(match[1]);
    if (amount === null) continue;
    const surrounding = normalized.slice(Math.max(0, match.index - 24), Math.min(normalized.length, match.index + raw.length + 45));
    const beforeSnippet = normalized.slice(Math.max(0, match.index - 18), match.index);
    matches.push({
      raw,
      amount,
      currency: detectCurrency(raw),
      billingPeriod: detectBillingPeriod(surrounding),
      billingUnit: detectBillingUnit(surrounding),
      isAnnualBilled: /(billed\s+yearly|billed\s+annually|annual)/i.test(surrounding),
      isStartingFrom: /\b(from|starting\s+at)\s*$/i.test(beforeSnippet),
      surrounding,
    });
  }
  return matches;
}

function formatCleanPriceDisplay({ priceAmount, currency, billingPeriod, billingUnit, isFree, isEnterprise, isStartingFrom }) {
  if (isFree && (priceAmount === 0 || priceAmount === null)) return '$0 (Free)';
  if (priceAmount === null) return isEnterprise ? 'Custom / Contact Sales' : 'Not listed';
  const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : currency === 'KRW' ? '₩' : '$';
  const prefix = isStartingFrom ? 'From ' : '';
  const unitPart = billingUnit === 'per_seat' ? ' / seat'
    : billingUnit === 'per_project' ? ' / project'
      : billingUnit === 'per_workspace' ? ' / workspace'
        : '';
  const periodPart = billingPeriod === 'year' ? ' / year'
    : billingPeriod === 'month' ? ' / month'
      : billingPeriod === 'usage' ? ' (usage-based)'
        : '';
  return `${prefix}${sym}${priceAmount}${unitPart}${periodPart}`;
}

function extractJsonLdOffers($) {
  const offers = [];
  $('script[type="application/ld+json"]').each((_, el) => {
    try {
      const parsed = JSON.parse($(el).text());
      const nodes = Array.isArray(parsed) ? parsed : [parsed];
      for (const node of nodes) {
        const graph = Array.isArray(node?.['@graph']) ? node['@graph'] : [node];
        for (const item of graph) {
          const itemOffers = Array.isArray(item?.offers) ? item.offers : item?.offers ? [item.offers] : [];
          for (const o of itemOffers) {
            if (o && (o.price !== undefined || o.lowPrice !== undefined)) {
              offers.push({
                name: cleanText(o.name || item.name || 'Offer'),
                price: normalizePriceNumber(o.price ?? o.lowPrice),
                currency: o.priceCurrency || 'USD',
                description: cleanText(o.description || ''),
              });
            }
          }
        }
      }
    } catch {
      // ignore malformed json-ld
    }
  });
  return offers;
}

function extractUsageAndAddonMetrics(fullText) {
  const normalized = cleanText(fullText).replace(/([\$€£₩])\s+(\d)/g, '$1$2');
  const seen = new Set();
  const metrics = [];

  // 1. Transaction percentage + fixed fee (e.g., Stripe "2.9% + $0.30")
  const pctRegex = /(\d+(?:\.\d+)?%\s*\+\s*(?:\$|€|£)\d+(?:\.\d+)?(?:\s*(?:per|for)\s+[a-zA-Z0-9\s-]{2,35})?)/gi;
  let m;
  while ((m = pctRegex.exec(normalized)) !== null) {
    const snippet = cleanText(m[1]);
    if (!seen.has(snippet.toLowerCase())) {
      seen.add(snippet.toLowerCase());
      metrics.push({ type: 'transaction_fee', expression: snippet, currency: detectCurrency(snippet) });
    }
  }

  // 2. Usage / overage / add-on unit prices
  const usageRegex = /(?:\$|€|£)\d+(?:,\d{3})*(?:\.\d{1,6})?\s*(?:\/|per)\s*(?:MAU|GB|TB|MB|hour|minute|user|seat|inbox|drain|domain|project|email|request|1k|10k|100k|1M|million|credit|month|mo)\b(?:\s+of\s+[a-zA-Z0-9\s-]{2,20})?/gi;
  while ((m = usageRegex.exec(normalized)) !== null) {
    const snippet = cleanText(m[0]);
    if (snippet.length < 5 || snippet.length > 90) continue;
    const key = snippet.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      const numMatch = snippet.match(/(?:\$|€|£)(\d+(?:,\d{3})*(?:\.\d{1,6})?)/);
      metrics.push({
        type: /\/mo|month/i.test(snippet) ? 'addon_or_recurring' : 'metered_usage',
        expression: snippet,
        unitAmount: numMatch ? normalizePriceNumber(numMatch[1]) : null,
        currency: detectCurrency(snippet),
      });
    }
  }

  return metrics.slice(0, 25);
}

function extractComparisonTables($) {
  const tableFeaturesByTier = new Map();
  $('table').each((_, table) => {
    const headers = [];
    $(table).find('thead th, tr:first-child th, tr:first-child td').each((idx, th) => {
      const label = cleanText($(th).text());
      if (TIER_NAME_REGEX.test(label)) {
        headers.push({ idx, tier: label.toLowerCase() });
      }
    });
    if (headers.length < 2) return;

    $(table).find('tbody tr, tr').slice(1).each((_, tr) => {
      const cells = $(tr).find('th, td');
      if (cells.length < 2) return;
      const featureLabel = cleanText($(cells[0]).text());
      if (!featureLabel || featureLabel.length > 100) return;
      for (const h of headers) {
        const cell = cells[h.idx];
        if (!cell) continue;
        const val = cleanText($(cell).text());
        const hasCheck = /✓|✔|yes|included/i.test(val) || $(cell).find('svg, [aria-label*="included" i], [aria-label*="yes" i]').length > 0;
        const entry = val && !/^(no|-|—|×|✗|n\/a)$/i.test(val)
          ? `${featureLabel}: ${val}`
          : hasCheck ? featureLabel : null;
        if (entry) {
          if (!tableFeaturesByTier.has(h.tier)) tableFeaturesByTier.set(h.tier, []);
          const arr = tableFeaturesByTier.get(h.tier);
          if (arr.length < 20 && !arr.includes(entry)) arr.push(entry);
        }
      }
    });
  });
  return tableFeaturesByTier;
}

export async function extractPricingPage(html, url, vendorName = '') {
  const $ = cheerio.load(html);
  const pageTitle = cleanText($('title').first().text());
  const metaDescription = cleanText($('meta[name="description"]').attr('content') || '');
  const jsonLdOffers = extractJsonLdOffers($);

  // Strip non-visual / shadow-template / chrome tags to keep card extraction super clean
  $('script, style, template, noscript, svg, iframe, nav, footer').remove();

  const tableFeaturesByTier = extractComparisonTables($);
  const candidatePlans = new Map();

  const headings = $('h1, h2, h3, h4, [data-testid*="plan" i], [class*="plan-name" i], [class*="tier-name" i]');
  headings.each((_, el) => {
    const rawTitle = cleanText($(el).text());
    if (!rawTitle || rawTitle.length > 40) return;
    if (!TIER_NAME_REGEX.test(rawTitle)) return;

    const canonicalKey = rawTitle.toLowerCase().replace(/\s+(plan|tier|edition)$/i, '').trim();

    // Walk up up to 4 levels to find the smallest card container containing pricing/features without absorbing sibling tiers
    let bestCard = $(el).parent();
    let curr = $(el).parent();
    for (let depth = 0; depth < 4 && curr.length; depth++) {
      const siblingTierHeadings = curr.find('h1, h2, h3, h4').filter((__, h) => {
        const t = cleanText($(h).text());
        return TIER_NAME_REGEX.test(t);
      }).length;
      if (siblingTierHeadings > 1) break;
      bestCard = curr;
      const cardText = cleanText(curr.text());
      const hasPriceOrCta = /(?:\$|€|£|₩)\s?\d|contact\s+sales|custom|free\s+for|start\s+for\s+free|get\s+started/i.test(cardText);
      const hasList = curr.find('li').length >= 2;
      if (hasPriceOrCta && hasList && cardText.length >= 80) {
        break;
      }
      curr = curr.parent();
    }

    const cardText = cleanText(bestCard.text());
    if (cardText.length < 15 || cardText.length > 5000) return;

    const prices = parsePriceFromText(cardText);
    const isFree = canonicalKey === 'free' || canonicalKey === 'hobby' || (prices[0]?.amount === 0);
    const isEnterprise = /enterprise|dedicated|custom/i.test(canonicalKey) || (/contact\s+sales|talk\s+to\s+sales|custom\s+pricing/i.test(cardText) && prices.length === 0);
    const isPopular = /most\s+popular|recommended|best\s+value/i.test(cardText);

    // Pick primary recurring plan price (prefer non-micro overage price if plan isn't free)
    let primaryPrice = prices[0] || null;
    if (!isFree && prices.length > 1) {
      const recurringCandidate = prices.find((p) => p.amount >= 1 && p.billingPeriod !== 'usage') || prices[0];
      primaryPrice = recurringCandidate;
    }

    const features = [];
    const seenFeat = new Set();
    bestCard.find('li').each((__, li) => {
      const txt = cleanText($(li).text());
      if (txt.length >= 3 && txt.length <= 160 && !seenFeat.has(txt.toLowerCase())) {
        seenFeat.add(txt.toLowerCase());
        features.push(txt);
      }
    });

    // Merge comparison table features if card had few bullets
    const tableFeats = tableFeaturesByTier.get(canonicalKey) || [];
    for (const tf of tableFeats) {
      if (!seenFeat.has(tf.toLowerCase()) && features.length < 20) {
        seenFeat.add(tf.toLowerCase());
        features.push(tf);
      }
    }

    // Extract short description paragraph
    let description = '';
    bestCard.find('p').each((__, p) => {
      if (description) return;
      const t = cleanText($(p).text());
      if (t.length >= 12 && t.length <= 220 && !/^(\$|\d)/.test(t)) {
        description = t;
      }
    });

    const priceAmount = isFree && (!primaryPrice || primaryPrice.amount === 0)
      ? 0
      : (isEnterprise && !primaryPrice ? null : (primaryPrice ? primaryPrice.amount : null));

    const billingPeriod = isFree
      ? 'free'
      : (primaryPrice ? primaryPrice.billingPeriod : (isEnterprise ? 'custom' : 'unknown'));

    const billingUnit = isFree
      ? 'flat'
      : (primaryPrice ? primaryPrice.billingUnit : (isEnterprise ? 'custom' : 'unknown'));

    const planObj = {
      tierName: rawTitle.replace(/\b\w/g, (c) => c.toUpperCase()),
      canonicalKey,
      priceAmount,
      currency: primaryPrice ? primaryPrice.currency : 'USD',
      billingPeriod,
      billingUnit,
      isAnnualBilled: primaryPrice ? primaryPrice.isAnnualBilled : false,
      isStartingFrom: primaryPrice ? primaryPrice.isStartingFrom : false,
      isFree,
      isCustomEnterprise: isEnterprise && priceAmount === null,
      isPopular,
      priceDisplay: formatCleanPriceDisplay({
        priceAmount,
        currency: primaryPrice ? primaryPrice.currency : 'USD',
        billingPeriod,
        billingUnit,
        isFree,
        isEnterprise,
        isStartingFrom: primaryPrice ? primaryPrice.isStartingFrom : false,
      }),
      description,
      features: features.slice(0, 18),
      featureCount: features.slice(0, 18).length,
      _score: (priceAmount !== null ? 5 : 0) + Math.min(features.length, 10) + (description ? 2 : 0),
    };

    const existing = candidatePlans.get(canonicalKey);
    if (!existing || planObj._score > existing._score) {
      candidatePlans.set(canonicalKey, planObj);
    }
  });

  // Fallback to JSON-LD offers if DOM cards weren't detected (e.g. purely transaction-based page like Stripe)
  if (candidatePlans.size === 0 && jsonLdOffers.length > 0) {
    for (const o of jsonLdOffers) {
      const key = o.name.toLowerCase();
      candidatePlans.set(key, {
        tierName: o.name,
        canonicalKey: key,
        priceAmount: o.price,
        currency: o.currency,
        billingPeriod: o.price === 0 ? 'free' : 'month',
        billingUnit: 'flat',
        isAnnualBilled: false,
        isStartingFrom: false,
        isFree: o.price === 0,
        isCustomEnterprise: o.price === null,
        isPopular: false,
        priceDisplay: o.price !== null ? `${o.currency} ${o.price}` : 'Custom',
        description: o.description,
        features: [],
        featureCount: 0,
        _score: 3,
      });
    }
  }

  const plans = Array.from(candidatePlans.values())
    .sort((a, b) => {
      const ia = TIER_ORDER_HINT.indexOf(a.canonicalKey);
      const ib = TIER_ORDER_HINT.indexOf(b.canonicalKey);
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return (a.priceAmount ?? 999999) - (b.priceAmount ?? 999999);
    })
    .map(({ _score, ...rest }) => rest);

  const fullText = cleanText($('body').text());
  const usageMetrics = extractUsageAndAddonMetrics(fullText);

  const paidPrices = plans
    .filter((p) => typeof p.priceAmount === 'number' && p.priceAmount > 0)
    .map((p) => p.priceAmount);

  const billingModels = [...new Set([
    ...plans.map((p) => p.billingUnit).filter((u) => u && u !== 'unknown'),
    ...(usageMetrics.some((m) => m.type === 'metered_usage') ? ['usage_based'] : []),
    ...(usageMetrics.some((m) => m.type === 'transaction_fee') ? ['transaction_fee'] : []),
  ])];

  const fingerprintPayload = {
    plans: plans.map((p) => ({
      tier: p.canonicalKey,
      price: p.priceAmount,
      currency: p.currency,
      period: p.billingPeriod,
      unit: p.billingUnit,
      featuresCount: p.featureCount,
    })),
    usageMetrics: usageMetrics.slice(0, 10).map((u) => u.expression),
  };
  const fingerprint = await sha256Hex(fingerprintPayload);

  return {
    vendor: vendorName || new URL(url).hostname.replace(/^www\./, ''),
    pricingUrl: url,
    pageTitle,
    metaDescription,
    fingerprint,
    pricingSummary: {
      planCount: plans.length,
      hasFreeTier: plans.some((p) => p.isFree),
      hasEnterpriseTier: plans.some((p) => p.isCustomEnterprise || /enterprise/i.test(p.canonicalKey)),
      startingPaidPriceUsd: paidPrices.length > 0 ? Math.min(...paidPrices) : null,
      highestListedPriceUsd: paidPrices.length > 0 ? Math.max(...paidPrices) : null,
      currenciesDetected: [...new Set(plans.map((p) => p.currency))],
      billingModels,
      usageMetricsCount: usageMetrics.length,
    },
    plans,
    usageMetrics,
    jsonLdOffersCount: jsonLdOffers.length,
  };
}

function safeIsoDate(raw) {
  if (!raw) return null;
  const cleaned = cleanText(raw);
  const d = new Date(cleaned);
  if (!Number.isNaN(d.getTime()) && d.getFullYear() >= 2015 && d.getFullYear() <= 2035) {
    return d.toISOString();
  }
  return cleaned;
}

function resolveUrl(href, baseUrl) {
  if (!href) return baseUrl;
  try {
    return new URL(href, baseUrl).toString();
  } catch {
    return baseUrl;
  }
}

export function extractChangelog(rawBody, url, maxEntries = 10) {
  const trimmed = rawBody.trim();
  const isXml = /^<\?xml|<rss[\s>]|<feed[\s>]/i.test(trimmed.slice(0, 500));

  if (isXml) {
    const $ = cheerio.load(rawBody, { xmlMode: true });
    const entries = [];

    // RSS 2.0
    $('item').each((_, el) => {
      if (entries.length >= maxEntries) return;
      const title = cleanText($(el).find('title').first().text());
      const link = cleanText($(el).find('link').first().text());
      const pubDate = cleanText($(el).find('pubDate, dc\\:date').first().text());
      const descRaw = $(el).find('description').first().text();
      const summary = cleanText(cheerio.load(descRaw || '').text()).slice(0, 320);
      const categories = [];
      $(el).find('category').each((__, c) => {
        const cat = cleanText($(c).text());
        if (cat) categories.push(cat);
      });
      if (title) {
        entries.push({
          title,
          publishedAt: safeIsoDate(pubDate),
          url: resolveUrl(link, url),
          summary,
          categories: [...new Set(categories)].slice(0, 6),
          sourceType: 'rss',
        });
      }
    });

    // Atom
    if (entries.length === 0) {
      $('entry').each((_, el) => {
        if (entries.length >= maxEntries) return;
        const title = cleanText($(el).find('title').first().text());
        const link = $(el).find('link[rel="alternate"]').attr('href') || $(el).find('link').first().attr('href') || '';
        const pubDate = cleanText($(el).find('published, updated').first().text());
        const contentRaw = $(el).find('summary, content').first().text();
        const summary = cleanText(cheerio.load(contentRaw || '').text()).slice(0, 320);
        const categories = [];
        $(el).find('category').each((__, c) => {
          const term = cleanText($(c).attr('term') || $(c).text());
          if (term) categories.push(term);
        });
        if (title) {
          entries.push({
            title,
            publishedAt: safeIsoDate(pubDate),
            url: resolveUrl(link, url),
            summary,
            categories: [...new Set(categories)].slice(0, 6),
            sourceType: 'atom',
          });
        }
      });
    }

    return entries;
  }

  // HTML Changelog extraction
  const $ = cheerio.load(rawBody);
  $('script, style, template, noscript, svg, nav, footer').remove();
  const entries = [];
  const seenTitles = new Set();

  const containers = $('article, [class*="changelog" i] section, main section, [id*="changelog" i] > div');
  containers.each((_, el) => {
    if (entries.length >= maxEntries) return;
    const heading = $(el).find('h1, h2, h3').first();
    const title = cleanText(heading.text());
    if (!title || title.length < 4 || title.length > 160) return;
    if (/^(changelog|product updates|releases|what's new|all updates)$/i.test(title)) return;
    if (seenTitles.has(title.toLowerCase())) return;

    const timeEl = $(el).find('time').first();
    const rawDate = timeEl.attr('datetime') || cleanText(timeEl.text()) ||
      (cleanText($(el).text()).match(/\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+20\d{2}\b/i)?.[0] ?? null);

    const anchorHref = heading.find('a').attr('href') || $(el).find('a[href*="/changelog"], a[href*="/blog"], a[href*="/updates"]').first().attr('href') || '';
    const paragraphs = [];
    $(el).find('p').each((__, p) => {
      const t = cleanText($(p).text());
      if (t.length >= 20 && paragraphs.length < 2) paragraphs.push(t);
    });

    seenTitles.add(title.toLowerCase());
    entries.push({
      title,
      publishedAt: safeIsoDate(rawDate),
      url: resolveUrl(anchorHref, url),
      summary: paragraphs.join(' ').slice(0, 320),
      categories: [],
      sourceType: 'html',
    });
  });

  // Fallback: scan linked headings if site uses flat div structure
  if (entries.length === 0) {
    $('h2, h3').each((_, h) => {
      if (entries.length >= maxEntries) return;
      const title = cleanText($(h).text());
      if (!title || title.length < 8 || title.length > 140) return;
      if (/^(changelog|subscribe|get started|footer|product|company|resources)/i.test(title)) return;
      if (seenTitles.has(title.toLowerCase())) return;
      const href = $(h).find('a').attr('href') || $(h).closest('a').attr('href') || '';
      const parentText = cleanText($(h).parent().text());
      const dateMatch = parentText.match(/\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+20\d{2}\b|\b20\d{2}-\d{2}-\d{2}\b/i);
      seenTitles.add(title.toLowerCase());
      entries.push({
        title,
        publishedAt: safeIsoDate(dateMatch?.[0] || null),
        url: resolveUrl(href, url),
        summary: parentText.replace(title, '').trim().slice(0, 260),
        categories: [],
        sourceType: 'html',
      });
    });
  }

  return entries;
}

export function computePricingDrift(current, previous) {
  if (!previous || !Array.isArray(previous.plans)) {
    return {
      comparedAgainstBaseline: false,
      hasChanges: false,
      fingerprintChanged: false,
      addedPlans: [],
      removedPlans: [],
      priceChanges: [],
      featureChanges: [],
      summaryText: 'Baseline snapshot captured (no previous snapshot provided).',
    };
  }

  const prevMap = new Map(previous.plans.map((p) => [(p.canonicalKey || p.tierName.toLowerCase()), p]));
  const currMap = new Map(current.plans.map((p) => [(p.canonicalKey || p.tierName.toLowerCase()), p]));

  const addedPlans = [];
  const removedPlans = [];
  const priceChanges = [];
  const featureChanges = [];

  for (const [key, currPlan] of currMap.entries()) {
    if (!prevMap.has(key)) {
      addedPlans.push({ tierName: currPlan.tierName, priceAmount: currPlan.priceAmount, currency: currPlan.currency });
    } else {
      const prevPlan = prevMap.get(key);
      if (prevPlan.priceAmount !== currPlan.priceAmount) {
        const deltaAmount = (typeof currPlan.priceAmount === 'number' && typeof prevPlan.priceAmount === 'number')
          ? Number((currPlan.priceAmount - prevPlan.priceAmount).toFixed(4))
          : null;
        const deltaPct = (deltaAmount !== null && prevPlan.priceAmount > 0)
          ? Number(((deltaAmount / prevPlan.priceAmount) * 100).toFixed(2))
          : null;
        priceChanges.push({
          tierName: currPlan.tierName,
          oldPrice: prevPlan.priceAmount,
          newPrice: currPlan.priceAmount,
          currency: currPlan.currency,
          deltaAmount,
          deltaPct,
        });
      }
      const prevSet = new Set((prevPlan.features || []).map((f) => f.toLowerCase()));
      const currSet = new Set((currPlan.features || []).map((f) => f.toLowerCase()));
      const addedFeatures = (currPlan.features || []).filter((f) => !prevSet.has(f.toLowerCase()));
      const removedFeatures = (prevPlan.features || []).filter((f) => !currSet.has(f.toLowerCase()));
      if (addedFeatures.length || removedFeatures.length) {
        featureChanges.push({
          tierName: currPlan.tierName,
          addedFeatures: addedFeatures.slice(0, 10),
          removedFeatures: removedFeatures.slice(0, 10),
        });
      }
    }
  }

  for (const [key, prevPlan] of prevMap.entries()) {
    if (!currMap.has(key)) {
      removedPlans.push({ tierName: prevPlan.tierName, oldPrice: prevPlan.priceAmount });
    }
  }

  const fingerprintChanged = Boolean(previous.fingerprint && previous.fingerprint !== current.fingerprint);
  const hasChanges = addedPlans.length > 0 || removedPlans.length > 0 || priceChanges.length > 0 || featureChanges.length > 0 || fingerprintChanged;

  const parts = [];
  if (priceChanges.length) parts.push(`${priceChanges.length} price change(s)`);
  if (addedPlans.length) parts.push(`${addedPlans.length} added tier(s)`);
  if (removedPlans.length) parts.push(`${removedPlans.length} removed tier(s)`);
  if (featureChanges.length) parts.push(`${featureChanges.length} tier feature update(s)`);

  return {
    comparedAgainstBaseline: true,
    hasChanges,
    fingerprintChanged,
    addedPlans,
    removedPlans,
    priceChanges,
    featureChanges,
    summaryText: hasChanges ? `Drift detected: ${parts.join(', ') || 'snapshot fingerprint changed'}.` : 'No pricing or tier drift detected.',
  };
}

export async function monitorSaasTargets({
  targets = [],
  maxChangelogEntries = 10,
  previousSnapshots = {},
  requestTimeoutMs = 15000,
  concurrency = 3,
} = {}) {
  const results = [];
  const queue = [...targets];

  async function worker() {
    while (queue.length > 0) {
      const target = queue.shift();
      if (!target || !target.pricingUrl) continue;
      const started = Date.now();
      try {
        const pricingRes = await fetchWithRetry(target.pricingUrl, { timeoutMs: requestTimeoutMs });
        const pricingData = await extractPricingPage(pricingRes.body, pricingRes.finalUrl, target.vendor);

        let changelogEntries = [];
        let changelogError = null;
        if (target.changelogUrl) {
          try {
            const clRes = await fetchWithRetry(target.changelogUrl, { timeoutMs: requestTimeoutMs });
            changelogEntries = extractChangelog(clRes.body, clRes.finalUrl, maxChangelogEntries);
          } catch (err) {
            changelogError = err.message;
          }
        }

        const prevSnap = previousSnapshots[pricingData.vendor] || previousSnapshots[target.vendor] || null;
        const drift = computePricingDrift(pricingData, prevSnap);

        results.push({
          ...pricingData,
          changelogUrl: target.changelogUrl || null,
          changelogCount: changelogEntries.length,
          changelogEntries,
          changelogError,
          drift,
          extractedAt: new Date().toISOString(),
          latencyMs: Date.now() - started,
          provider: 'Webin Studio',
        });
      } catch (err) {
        results.push({
          vendor: target.vendor || target.pricingUrl,
          pricingUrl: target.pricingUrl,
          changelogUrl: target.changelogUrl || null,
          error: err.message,
          plans: [],
          usageMetrics: [],
          changelogEntries: [],
          changelogCount: 0,
          extractedAt: new Date().toISOString(),
          latencyMs: Date.now() - started,
          provider: 'Webin Studio',
        });
      }
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, Math.max(1, targets.length)) }, () => worker());
  await Promise.all(workers);
  return results;
}
