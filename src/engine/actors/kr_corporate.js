import * as cheerio from 'cheerio';

const USER_AGENT = 'WebinStudio-IntelBot/1.0 (+https://apps.webinstudio.co.kr/; support@webinstudio.co.kr)';

const FINANCIAL_KEY_MAP = {
  '매출액': 'revenue_100m_krw',
  '영업이익': 'operating_income_100m_krw',
  '당기순이익': 'net_income_100m_krw',
  '영업이익률': 'operating_margin_pct',
  '순이익률': 'net_margin_pct',
  'ROE': 'roe_pct',
  'ROE(지배주주)': 'roe_pct',
  '부채비율': 'debt_ratio_pct',
  '당좌비율': 'quick_ratio_pct',
  '유보율': 'reserve_ratio_pct',
  'EPS': 'eps_krw',
  'EPS(원)': 'eps_krw',
  'PER': 'per_x',
  'PER(배)': 'per_x',
  'BPS': 'bps_krw',
  'BPS(원)': 'bps_krw',
  'PBR': 'pbr_x',
  'PBR(배)': 'pbr_x',
  '주당배당금': 'dps_krw',
  '주당배당금(원)': 'dps_krw',
  '시가배당률': 'dividend_yield_pct',
  '시가배당률(%)': 'dividend_yield_pct',
  '배당성향': 'payout_ratio_pct',
};

const MARKET_NAME_MAP = {
  '유가': 'KOSPI',
  '코스닥': 'KOSDAQ',
  '코넥스': 'KONEX',
};

function cleanText(str) {
  return String(str || '').replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim();
}

function decodeHtmlEntities(str) {
  if (!str) return '';
  return cleanText(cheerio.load(`<span>${str}</span>`)('span').text());
}

function parseKoreanNumber(raw) {
  if (raw === null || raw === undefined) return null;
  const cleaned = String(raw).replace(/[,%\s원배]/g, '');
  if (!cleaned || cleaned === '-' || cleaned === 'N/A') return null;
  const num = Number(cleaned);
  return Number.isFinite(num) ? num : null;
}

async function fetchJson(url, timeoutMs = 12000) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'application/json, text/plain, */*',
        },
      });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
      return await res.json();
    } catch (err) {
      clearTimeout(timer);
      lastErr = err;
      if (attempt < 2) await new Promise((r) => setTimeout(r, 350 * (attempt + 1)));
    }
  }
  throw lastErr;
}

async function fetchBuffer(url, timeoutMs = 15000) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: '*/*',
        },
      });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
      const arrayBuf = await res.arrayBuffer();
      return new Uint8Array(arrayBuf);
    } catch (err) {
      clearTimeout(timer);
      lastErr = err;
      if (attempt < 2) await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
    }
  }
  throw lastErr;
}

export async function fetchMarketOverview(leadersLimit = 5) {
  const [kospiBasic, kosdaqBasic, kospiLeaders, kosdaqLeaders] = await Promise.all([
    fetchJson('https://m.stock.naver.com/api/index/KOSPI/basic'),
    fetchJson('https://m.stock.naver.com/api/index/KOSDAQ/basic'),
    fetchJson(`https://m.stock.naver.com/api/stocks/marketValue/KOSPI?page=1&pageSize=${leadersLimit}`),
    fetchJson(`https://m.stock.naver.com/api/stocks/marketValue/KOSDAQ?page=1&pageSize=${leadersLimit}`),
  ]);

  const formatIndex = (idx) => ({
    code: idx.itemCode,
    name: idx.stockName,
    closePrice: parseKoreanNumber(idx.closePrice),
    closePriceDisplay: idx.closePrice,
    change: parseKoreanNumber(idx.compareToPreviousClosePrice),
    changePct: parseKoreanNumber(idx.fluctuationsRatio),
    direction: idx.compareToPreviousPrice?.name || null,
    marketStatus: idx.marketStatus || null,
    localTradedAt: idx.localTradedAt || null,
  });

  const formatLeader = (s, exchange) => ({
    ticker: s.itemCode,
    companyNameKo: s.stockName,
    exchange,
    closePriceKrw: parseKoreanNumber(s.closePrice),
    changeKrw: parseKoreanNumber(s.compareToPreviousClosePrice),
    changePct: parseKoreanNumber(s.fluctuationsRatio),
    marketCapDisplay: s.marketValueHangeul || s.marketValue || null,
    tradingVolume: parseKoreanNumber(s.accumulatedTradingVolume),
    tradingValueDisplay: s.accumulatedTradingValueKrwHangeul || null,
    localTradedAt: s.localTradedAt || null,
  });

  return {
    indices: {
      KOSPI: formatIndex(kospiBasic),
      KOSDAQ: formatIndex(kosdaqBasic),
    },
    marketCapLeaders: {
      KOSPI: (kospiLeaders.stocks || []).map((s) => formatLeader(s, 'KOSPI')),
      KOSDAQ: (kosdaqLeaders.stocks || []).map((s) => formatLeader(s, 'KOSDAQ')),
    },
  };
}

export async function fetchKrxMasterRegistry({ tickers = [], keyword = '', limit = 20 } = {}) {
  const url = 'https://kind.krx.co.kr/corpgeneral/corpList.do?method=download&searchType=13';
  const bytes = await fetchBuffer(url, 20000);
  const html = new TextDecoder('euc-kr').decode(bytes);
  const $ = cheerio.load(html);

  const allCompanies = [];
  $('table tr').slice(1).each((_, tr) => {
    const tds = $(tr).find('td');
    if (tds.length < 9) return;
    const companyNameKo = cleanText($(tds[0]).text());
    const marketKo = cleanText($(tds[1]).text());
    const ticker = cleanText($(tds[2]).text()).padStart(6, '0');
    const sectorKo = cleanText($(tds[3]).text());
    const majorProductsKo = cleanText($(tds[4]).text());
    const listedDate = cleanText($(tds[5]).text());
    const fiscalMonth = cleanText($(tds[6]).text());
    const ceoName = cleanText($(tds[7]).text());
    const homepage = cleanText($(tds[8]).text());
    const region = tds.length > 9 ? cleanText($(tds[9]).text()) : '';
    if (!companyNameKo || !ticker) return;

    allCompanies.push({
      ticker,
      companyNameKo,
      market: MARKET_NAME_MAP[marketKo] || marketKo,
      marketKo,
      sectorKo,
      majorProductsKo,
      listedDate,
      fiscalMonth,
      ceoName,
      homepage: homepage || null,
      region: region || null,
    });
  });

  const tickerSet = new Set(tickers.map((t) => String(t).padStart(6, '0')));
  const kw = cleanText(keyword).toLowerCase();

  const matchedTickers = allCompanies.filter((c) => tickerSet.has(c.ticker));
  let filtered = allCompanies;
  if (kw) {
    filtered = allCompanies.filter((c) =>
      `${c.companyNameKo} ${c.ticker} ${c.sectorKo} ${c.majorProductsKo} ${c.market}`.toLowerCase().includes(kw)
    );
  }

  // Always include explicitly requested tickers at the top, followed by keyword-filtered/recent listings
  const combined = [];
  const seen = new Set();
  for (const c of [...matchedTickers, ...filtered]) {
    if (seen.has(c.ticker)) continue;
    seen.add(c.ticker);
    combined.push(c);
    if (combined.length >= limit) break;
  }

  const marketBreakdown = {};
  for (const c of allCompanies) {
    marketBreakdown[c.market] = (marketBreakdown[c.market] || 0) + 1;
  }

  return {
    sourceUrl: url,
    totalListedCompanies: allCompanies.length,
    marketBreakdown,
    filterKeyword: keyword || null,
    returnedCount: combined.length,
    companies: combined,
    byTickerMap: Object.fromEntries(matchedTickers.map((c) => [c.ticker, c])),
  };
}

export async function fetchDartTodayRss(maxItems = 25) {
  const url = 'https://dart.fss.or.kr/api/todayRSS.xml';
  const bytes = await fetchBuffer(url, 12000);
  const xml = new TextDecoder('utf-8').decode(bytes);
  const $ = cheerio.load(xml, { xmlMode: true });

  const channelTitle = cleanText($('channel > title').first().text());
  const filings = [];
  $('item').each((_, el) => {
    if (filings.length >= maxItems) return;
    const title = cleanText($(el).find('title').first().text());
    const link = cleanText($(el).find('link').first().text());
    const pubDate = cleanText($(el).find('pubDate').first().text());
    const creator = cleanText($(el).find('dc\\:creator, creator').first().text());
    const category = cleanText($(el).find('category').first().text());
    if (title) {
      filings.push({
        title,
        companyOrFiler: creator || null,
        marketCategory: category || null,
        publishedAt: pubDate || null,
        url: link || null,
        source: 'FSS OpenDART RSS',
      });
    }
  });

  return {
    sourceUrl: url,
    channelTitle,
    filingCount: filings.length,
    note: filings.length === 0 ? 'No same-day DART filings published yet (e.g., weekend/KRX market holiday).' : null,
    filings,
  };
}

export async function fetchKoreanTechSignals(maxItems = 12) {
  const url = 'https://feeds.feedburner.com/geeknews-feed';
  const bytes = await fetchBuffer(url, 12000);
  const xml = new TextDecoder('utf-8').decode(bytes);
  const $ = cheerio.load(xml, { xmlMode: true });

  const entries = [];
  $('entry').each((_, el) => {
    if (entries.length >= maxItems) return;
    const title = cleanText($(el).find('title').first().text());
    const link = $(el).find('link[rel="alternate"]').attr('href') || $(el).find('link').first().attr('href') || '';
    const published = cleanText($(el).find('published, updated').first().text());
    const contentRaw = $(el).find('content, summary').first().text();
    const summary = cleanText(cheerio.load(contentRaw || '').text()).slice(0, 280);
    if (title) {
      entries.push({
        title,
        publishedAt: published || null,
        url: link,
        summary,
        source: 'GeekNews Korea',
      });
    }
  });

  return {
    sourceUrl: url,
    signalCount: entries.length,
    signals: entries,
  };
}

export async function fetchCompanyDeepProfile(ticker, { disclosuresLimit = 8, newsLimit = 5, registryMeta = null } = {}) {
  const code = String(ticker).padStart(6, '0');
  const [basic, integration, financeAnnual, disclosuresRaw, newsRaw] = await Promise.all([
    fetchJson(`https://m.stock.naver.com/api/stock/${code}/basic`),
    fetchJson(`https://m.stock.naver.com/api/stock/${code}/integration`),
    fetchJson(`https://m.stock.naver.com/api/stock/${code}/finance/annual`).catch(() => null),
    fetchJson(`https://m.stock.naver.com/api/stock/${code}/disclosure?page=1&pageSize=${disclosuresLimit}`).catch(() => []),
    newsLimit > 0
      ? fetchJson(`https://m.stock.naver.com/api/news/stock/${code}?pageSize=${newsLimit}&page=1`).catch(() => [])
      : Promise.resolve([]),
  ]);

  const infoMap = {};
  for (const item of integration?.totalInfos || []) {
    infoMap[item.code] = item.value;
  }

  // Parse multi-year annual financials into bilingual schema
  const periods = (financeAnnual?.financeInfo?.trTitleList || []).map((t) => ({
    key: t.key,
    label: t.title,
    isConsensus: t.isConsensus === 'Y',
  }));

  const financialRows = {};
  for (const row of financeAnnual?.financeInfo?.rowList || []) {
    const koTitle = cleanText(row.title);
    const enKey = FINANCIAL_KEY_MAP[koTitle] || koTitle;
    const byPeriod = {};
    for (const p of periods) {
      const val = row.columns?.[p.key]?.value ?? null;
      byPeriod[p.key] = {
        raw: val,
        numeric: parseKoreanNumber(val),
        isConsensus: p.isConsensus,
      };
    }
    financialRows[enKey] = {
      labelKo: koTitle,
      valuesByPeriod: byPeriod,
    };
  }

  const disclosures = (Array.isArray(disclosuresRaw) ? disclosuresRaw : []).map((d) => ({
    disclosureId: d.disclosureId,
    titleKo: cleanText(d.title),
    publishedAtKst: d.datetime || null,
    sourceAgency: d.author || 'KRX/KOSCOM',
    url: d.disclosureId
      ? `https://m.stock.naver.com/domestic/stock/${code}/notice/${d.disclosureId}`
      : null,
  }));

  const newsItems = [];
  if (Array.isArray(newsRaw)) {
    for (const group of newsRaw) {
      for (const n of group.items || []) {
        if (newsItems.length >= newsLimit) break;
        newsItems.push({
          titleKo: decodeHtmlEntities(n.titleFull || n.title),
          publisher: n.officeName || null,
          publishedAtRaw: n.datetime || null,
          snippetKo: decodeHtmlEntities(n.body || '').slice(0, 220),
          url: n.officeId && n.articleId
            ? `https://n.news.naver.com/mnews/article/${n.officeId}/${n.articleId}`
            : null,
        });
      }
    }
  }

  return {
    recordType: 'kr_corporate_profile',
    ticker: code,
    companyNameKo: basic?.stockName || integration?.stockName || registryMeta?.companyNameKo || code,
    market: basic?.stockExchangeType?.nameEng || registryMeta?.market || basic?.stockExchangeName || 'KRX',
    sectorKo: integration?.industryName || registryMeta?.sectorKo || null,
    majorProductsKo: registryMeta?.majorProductsKo || null,
    ceoName: registryMeta?.ceoName || null,
    listedDate: registryMeta?.listedDate || null,
    homepage: registryMeta?.homepage || null,
    region: registryMeta?.region || null,
    valuation: {
      closePriceKrw: parseKoreanNumber(basic?.closePrice),
      closePriceDisplay: basic?.closePrice || null,
      changeKrw: parseKoreanNumber(basic?.compareToPreviousClosePrice),
      changePct: parseKoreanNumber(basic?.fluctuationsRatio),
      direction: basic?.compareToPreviousPrice?.name || null,
      marketCapDisplay: infoMap.marketValue || null,
      per: infoMap.per || null,
      pbr: infoMap.pbr || null,
      epsKrw: parseKoreanNumber(infoMap.eps),
      bpsKrw: parseKoreanNumber(infoMap.bps),
      dividendYieldPct: infoMap.dividendYieldRatio || null,
      foreignOwnershipPct: infoMap.foreignRate || null,
      high52WeekKrw: parseKoreanNumber(infoMap.highPriceOf52Weeks),
      low52WeekKrw: parseKoreanNumber(infoMap.lowPriceOf52Weeks),
      tradingVolume: parseKoreanNumber(infoMap.accumulatedTradingVolume),
      consensusTargetPriceKrw: parseKoreanNumber(integration?.consensusInfo?.priceTargetMean),
      consensusRating: integration?.consensusInfo?.recommMean || null,
      localTradedAt: basic?.localTradedAt || null,
    },
    annualFinancials: {
      unitNote: 'Revenue/Operating Income/Net Income in 100M KRW (억원); EPS/BPS/DPS in KRW.',
      periods,
      metrics: financialRows,
    },
    disclosureCount: disclosures.length,
    disclosures,
    newsCount: newsItems.length,
    news: newsItems,
    extractedAt: new Date().toISOString(),
    provider: 'Webin Studio',
  };
}

export async function collectKoreaCorporateSignals({
  tickers = ['005930', '000660', '035420'],
  includeMarketOverview = true,
  marketLeadersLimit = 5,
  includeKrxRegistry = true,
  registryKeyword = '',
  registryLimit = 20,
  includeDartTodayRss = true,
  includeKrTechSignals = true,
  disclosuresPerTicker = 8,
  newsPerTicker = 5,
} = {}) {
  const started = Date.now();
  const [marketOverview, krxRegistry, dartTodayRss, krTechSignals] = await Promise.all([
    includeMarketOverview ? fetchMarketOverview(marketLeadersLimit).catch((e) => ({ error: e.message })) : null,
    includeKrxRegistry ? fetchKrxMasterRegistry({ tickers, keyword: registryKeyword, limit: registryLimit }).catch((e) => ({ error: e.message })) : null,
    includeDartTodayRss ? fetchDartTodayRss(25).catch((e) => ({ error: e.message })) : null,
    includeKrTechSignals ? fetchKoreanTechSignals(12).catch((e) => ({ error: e.message })) : null,
  ]);

  const byTickerMeta = krxRegistry?.byTickerMap || {};
  const companyProfiles = await Promise.all(
    tickers.map((t) =>
      fetchCompanyDeepProfile(t, {
        disclosuresLimit: disclosuresPerTicker,
        newsLimit: newsPerTicker,
        registryMeta: byTickerMeta[String(t).padStart(6, '0')] || null,
      }).catch((err) => ({
        recordType: 'kr_corporate_profile',
        ticker: String(t).padStart(6, '0'),
        error: err.message,
        disclosures: [],
        disclosureCount: 0,
        extractedAt: new Date().toISOString(),
        provider: 'Webin Studio',
      }))
    )
  );

  // Strip helper lookup map before returning serializable output
  let cleanRegistry = null;
  if (krxRegistry) {
    const { byTickerMap, ...rest } = krxRegistry;
    cleanRegistry = rest;
  }

  return {
    actor: 'kr-corporate-public-signals',
    provider: 'Webin Studio',
    support: 'support@webinstudio.co.kr',
    generatedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    marketOverview,
    krxRegistry: cleanRegistry,
    dartTodayRss,
    krTechSignals,
    companyProfiles,
  };
}
