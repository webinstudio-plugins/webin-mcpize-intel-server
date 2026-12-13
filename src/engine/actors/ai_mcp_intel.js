const USER_AGENT = 'WebinStudio-IntelBot/1.0 (+https://apps.webinstudio.co.kr/; support@webinstudio.co.kr)';

export const DEFAULT_AUDIT_PACKAGES = [
  { name: '@modelcontextprotocol/sdk', ecosystem: 'npm' },
  { name: 'mcp', ecosystem: 'PyPI' },
  { name: 'fastmcp', ecosystem: 'PyPI' },
  { name: 'langchain', ecosystem: 'PyPI' },
  { name: 'langchain-core', ecosystem: 'PyPI' },
  { name: 'litellm', ecosystem: 'PyPI' },
  { name: 'openai', ecosystem: 'PyPI' },
  { name: 'chromadb', ecosystem: 'PyPI' },
];

async function fetchJson(url, options = {}, timeoutMs = 15000) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        ...options,
        signal: controller.signal,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'application/json',
          ...(options.headers || {}),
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

function toPerMillion(rawPerToken) {
  const n = Number(rawPerToken);
  if (!Number.isFinite(n) || n < 0) return null;
  return Number((n * 1_000_000).toFixed(4));
}

export async function fetchOpenRouterModelCatalog({
  providerFilter = [],
  minContextLength = 0,
  maxPromptUsdPer1M = null,
  topModelsLimit = 30,
} = {}) {
  const payload = await fetchJson('https://openrouter.ai/api/v1/models');
  const rawModels = Array.isArray(payload?.data) ? payload.data : [];

  const providerSet = new Set((providerFilter || []).map((p) => String(p).toLowerCase()));

  const normalized = rawModels.map((m) => {
    const provider = String(m.id || '').includes('/') ? m.id.split('/')[0] : 'unknown';
    const promptUsdPer1M = toPerMillion(m.pricing?.prompt);
    const completionUsdPer1M = toPerMillion(m.pricing?.completion);
    const blendedUsdPer1M = (promptUsdPer1M !== null && completionUsdPer1M !== null)
      ? Number(((promptUsdPer1M * 0.75) + (completionUsdPer1M * 0.25)).toFixed(4))
      : null;

    return {
      id: m.id,
      name: m.name || m.id,
      provider,
      canonicalSlug: m.canonical_slug || null,
      contextLength: Number(m.context_length) || 0,
      maxCompletionTokens: Number(m.top_provider?.max_completion_tokens) || null,
      isOpenWeight: Boolean(m.is_open_weight || m.hugging_face_id),
      huggingFaceId: m.hugging_face_id || null,
      promptUsdPer1M,
      completionUsdPer1M,
      blendedUsdPer1M,
      isFree: promptUsdPer1M === 0 && completionUsdPer1M === 0,
      inputModalities: m.architecture?.input_modalities || [],
      outputModalities: m.architecture?.output_modalities || [],
      createdAt: m.created ? new Date(m.created * 1000).toISOString() : null,
      createdEpoch: m.created || 0,
    };
  });

  const filtered = normalized.filter((m) => {
    if (providerSet.size > 0 && !providerSet.has(m.provider.toLowerCase())) return false;
    if (minContextLength > 0 && m.contextLength < minContextLength) return false;
    if (typeof maxPromptUsdPer1M === 'number' && Number.isFinite(maxPromptUsdPer1M)) {
      if (m.promptUsdPer1M === null || m.promptUsdPer1M > maxPromptUsdPer1M) return false;
    }
    return true;
  });

  const providerCounts = {};
  for (const m of filtered) {
    providerCounts[m.provider] = (providerCounts[m.provider] || 0) + 1;
  }

  const newestReleases = [...filtered]
    .sort((a, b) => b.createdEpoch - a.createdEpoch)
    .slice(0, topModelsLimit)
    .map(({ createdEpoch, ...rest }) => rest);

  const cheapestPaidModels = [...filtered]
    .filter((m) => typeof m.blendedUsdPer1M === 'number' && m.blendedUsdPer1M > 0)
    .sort((a, b) => a.blendedUsdPer1M - b.blendedUsdPer1M)
    .slice(0, 10)
    .map(({ createdEpoch, ...rest }) => rest);

  const longestContextModels = [...filtered]
    .sort((a, b) => b.contextLength - a.contextLength)
    .slice(0, 10)
    .map(({ createdEpoch, ...rest }) => rest);

  return {
    sourceUrl: 'https://openrouter.ai/api/v1/models',
    totalCatalogModels: rawModels.length,
    matchedModelsCount: filtered.length,
    openWeightCount: filtered.filter((m) => m.isOpenWeight).length,
    freeModelsCount: filtered.filter((m) => m.isFree).length,
    topProviders: Object.entries(providerCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 15)
      .map(([provider, modelCount]) => ({ provider, modelCount })),
    newestReleases,
    cheapestPaidModels,
    longestContextModels,
  };
}

export async function fetchMcpEcosystem(serversLimit = 15) {
  const [registryRes, npmSearchRes, sdkDownloadsRes, pypiSnapshots] = await Promise.all([
    fetchJson(`https://registry.modelcontextprotocol.io/v0/servers?limit=${serversLimit}`).catch((e) => ({ error: e.message })),
    fetchJson('https://registry.npmjs.org/-/v1/search?text=modelcontextprotocol&size=10').catch((e) => ({ error: e.message })),
    fetchJson('https://api.npmjs.org/downloads/point/last-week/@modelcontextprotocol/sdk').catch(() => null),
    Promise.all(
      ['mcp', 'fastmcp', 'openai', 'anthropic'].map(async (pkg) => {
        try {
          const data = await fetchJson(`https://pypi.org/pypi/${pkg}/json`);
          const latestVersion = data.info?.version || null;
          const releaseFiles = latestVersion ? (data.releases?.[latestVersion] || []) : [];
          return {
            package: pkg,
            ecosystem: 'PyPI',
            latestVersion,
            summary: data.info?.summary || null,
            requiresPython: data.info?.requires_python || null,
            latestReleaseUploadAt: releaseFiles[0]?.upload_time_iso_8601 || null,
            homePage: data.info?.project_urls?.Homepage || data.info?.home_page || `https://pypi.org/project/${pkg}/`,
          };
        } catch (err) {
          return { package: pkg, ecosystem: 'PyPI', error: err.message };
        }
      })
    ),
  ]);

  const officialServers = Array.isArray(registryRes?.servers)
    ? registryRes.servers.map((entry) => {
        const srv = entry.server || entry;
        const meta = entry._meta?.['io.modelcontextprotocol.registry/official'] || {};
        return {
          name: srv.name,
          title: srv.title || srv.name,
          version: srv.version || null,
          description: srv.description || '',
          websiteUrl: srv.websiteUrl || null,
          transports: (srv.remotes || []).map((r) => ({ type: r.type, url: r.url })),
          packages: (srv.packages || []).map((p) => ({
            registryType: p.registryType || p.registry_name || null,
            identifier: p.identifier || p.name || null,
            version: p.version || null,
          })),
          status: meta.status || null,
          publishedAt: meta.publishedAt || null,
          updatedAt: meta.updatedAt || null,
        };
      })
    : [];

  const npmPackages = Array.isArray(npmSearchRes?.objects)
    ? npmSearchRes.objects.map((obj) => ({
        name: obj.package?.name,
        version: obj.package?.version,
        description: obj.package?.description || '',
        weeklyDownloads: obj.downloads?.weekly ?? null,
        monthlyDownloads: obj.downloads?.monthly ?? null,
        dependents: obj.dependents ? Number(obj.dependents) : null,
        publishedAt: obj.package?.date || null,
        npmUrl: obj.package?.links?.npm || null,
      }))
    : [];

  return {
    officialRegistryUrl: 'https://registry.modelcontextprotocol.io/v0/servers',
    officialServersCount: officialServers.length,
    officialServers,
    coreSdkTelemetry: {
      npmSdkWeeklyDownloads: sdkDownloadsRes?.downloads ?? null,
      npmSdkPeriod: sdkDownloadsRes ? `${sdkDownloadsRes.start} to ${sdkDownloadsRes.end}` : null,
      topNpmMcpPackages: npmPackages,
      corePypiAiSdks: pypiSnapshots,
    },
  };
}

function classifyVulnSeverity(vuln) {
  const dbSeverity = String(vuln.database_specific?.severity || '').toUpperCase();
  if (['CRITICAL', 'HIGH', 'MODERATE', 'MEDIUM', 'LOW'].includes(dbSeverity)) {
    return dbSeverity === 'MODERATE' ? 'MEDIUM' : dbSeverity;
  }
  const scores = (vuln.severity || []).map((s) => String(s.score || ''));
  for (const sc of scores) {
    const num = Number(sc);
    if (Number.isFinite(num)) {
      if (num >= 9.0) return 'CRITICAL';
      if (num >= 7.0) return 'HIGH';
      if (num >= 4.0) return 'MEDIUM';
      return 'LOW';
    }
  }
  return 'UNKNOWN';
}

function extractFixedVersions(vuln) {
  const fixed = new Set();
  for (const aff of vuln.affected || []) {
    for (const rng of aff.ranges || []) {
      for (const ev of rng.events || []) {
        if (ev.fixed) fixed.add(ev.fixed);
      }
    }
  }
  return [...fixed].slice(0, 6);
}

export async function fetchAiMcpSecurityAudit(auditPackages = DEFAULT_AUDIT_PACKAGES) {
  const [packageAudits, recentGithubAdvisories] = await Promise.all([
    Promise.all(
      auditPackages.map(async (pkg) => {
        try {
          const data = await fetchJson('https://api.osv.dev/v1/query', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ package: { name: pkg.name, ecosystem: pkg.ecosystem } }),
          });
          const rawVulns = Array.isArray(data?.vulns) ? data.vulns : [];
          const sorted = [...rawVulns].sort((a, b) =>
            String(b.modified || b.published || '').localeCompare(String(a.modified || a.published || ''))
          );

          const normalizedVulns = sorted.map((v) => ({
            id: v.id,
            cveIds: (v.aliases || []).filter((a) => a.startsWith('CVE-')),
            severity: classifyVulnSeverity(v),
            summary: v.summary || (v.details || '').split('\n')[0].slice(0, 180),
            publishedAt: v.published || null,
            modifiedAt: v.modified || null,
            fixedVersions: extractFixedVersions(v),
            advisoryUrl: v.references?.[0]?.url || `https://osv.dev/vulnerability/${v.id}`,
          }));

          const countsBySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
          for (const v of normalizedVulns) {
            countsBySeverity[v.severity] = (countsBySeverity[v.severity] || 0) + 1;
          }

          const riskLevel = countsBySeverity.CRITICAL > 0
            ? 'CRITICAL'
            : countsBySeverity.HIGH > 0
              ? 'HIGH'
              : countsBySeverity.MEDIUM > 0
                ? 'MEDIUM'
                : normalizedVulns.length > 0
                  ? 'LOW'
                  : 'CLEAN';

          return {
            package: pkg.name,
            ecosystem: pkg.ecosystem,
            vulnerabilityCount: normalizedVulns.length,
            riskLevel,
            countsBySeverity,
            latestVulnerabilities: normalizedVulns.slice(0, 6),
          };
        } catch (err) {
          return {
            package: pkg.name,
            ecosystem: pkg.ecosystem,
            error: err.message,
            vulnerabilityCount: 0,
            riskLevel: 'ERROR',
            latestVulnerabilities: [],
          };
        }
      })
    ),
    fetchJson('https://api.github.com/advisories?per_page=8&ecosystem=npm', {
      headers: { Accept: 'application/vnd.github+json' },
    })
      .then((arr) =>
        (Array.isArray(arr) ? arr : []).map((a) => ({
          ghsaId: a.ghsa_id,
          cveId: a.cve_id || null,
          severity: String(a.severity || 'unknown').toUpperCase(),
          summary: a.summary || '',
          publishedAt: a.published_at || null,
          htmlUrl: a.html_url || null,
          packages: (a.vulnerabilities || []).map((v) => v.package?.name).filter(Boolean),
        }))
      )
      .catch(() => []),
  ]);

  const totalVulnerabilities = packageAudits.reduce((sum, p) => sum + (p.vulnerabilityCount || 0), 0);
  const criticalPackages = packageAudits.filter((p) => p.riskLevel === 'CRITICAL').map((p) => p.package);

  return {
    osvApiUrl: 'https://api.osv.dev/v1/query',
    packagesAudited: packageAudits.length,
    totalVulnerabilitiesFound: totalVulnerabilities,
    criticalRiskPackages: criticalPackages,
    packageAudits,
    recentNpmGithubAdvisories: recentGithubAdvisories,
  };
}

export async function fetchHuggingFaceTrending(limit = 12) {
  const url = `https://huggingface.co/api/models?sort=trendingScore&direction=-1&limit=${limit}`;
  const raw = await fetchJson(url);
  const models = (Array.isArray(raw) ? raw : []).map((m) => ({
    id: m.id,
    pipelineTag: m.pipeline_tag || null,
    libraryName: m.library_name || null,
    likes: m.likes ?? 0,
    downloads: m.downloads ?? 0,
    trendingScore: m.trendingScore ?? null,
    createdAt: m.createdAt || null,
    url: `https://huggingface.co/${m.id}`,
  }));
  return {
    sourceUrl: url,
    count: models.length,
    models,
  };
}

export async function collectAiModelMcpSecurityIntel({
  includeModelPricing = true,
  providerFilter = [],
  minContextLength = 0,
  maxPromptUsdPer1M = null,
  topModelsLimit = 30,
  includeMcpEcosystem = true,
  mcpServersLimit = 15,
  includeSecurityAudit = true,
  auditPackages = DEFAULT_AUDIT_PACKAGES,
  includeHuggingFaceTrending = true,
  huggingFaceLimit = 12,
} = {}) {
  const started = Date.now();
  const [modelCatalog, mcpEcosystem, securityAudit, huggingFaceTrending] = await Promise.all([
    includeModelPricing
      ? fetchOpenRouterModelCatalog({ providerFilter, minContextLength, maxPromptUsdPer1M, topModelsLimit }).catch((e) => ({ error: e.message }))
      : null,
    includeMcpEcosystem
      ? fetchMcpEcosystem(mcpServersLimit).catch((e) => ({ error: e.message }))
      : null,
    includeSecurityAudit
      ? fetchAiMcpSecurityAudit(auditPackages).catch((e) => ({ error: e.message }))
      : null,
    includeHuggingFaceTrending
      ? fetchHuggingFaceTrending(huggingFaceLimit).catch((e) => ({ error: e.message }))
      : null,
  ]);

  return {
    actor: 'ai-model-mcp-security-intel',
    provider: 'Webin Studio',
    support: 'support@webinstudio.co.kr',
    generatedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    modelCatalog,
    mcpEcosystem,
    securityAudit,
    huggingFaceTrending,
  };
}
