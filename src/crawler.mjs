/**
 * Zero-browser BFS Technical SEO Crawler:
 * - Obeys robots.txt & seeds from sitemap.xml
 * - Per-host throttling & bounded concurrency
 * - Strict SSRF protection on every request & redirect hop
 * - Cross-page duplicate Title / Meta Description & orphan page detection
 * - Optional HEAD (+ GET fallback) broken link & redirect chain auditor
 * - Site-level summary with 0-100 score & LLM-ready Markdown digest
 */

import { safeFetch, createHostRateLimiter, assertSafePublicUrl } from "./security.mjs";
import { normalizeUrl, isSameSite, isLikelyAssetUrl, isHtmlContentType } from "./url-utils.mjs";
import { fetchRobotsAndSitemaps, isAllowedByRobots } from "./robots-sitemap.mjs";
import { parsePageSeo, computePageSeoScore, buildPageMarkdownDigest } from "./html-seo-parser.mjs";

export async function mapWithConcurrency(items, concurrency, fn) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const workerCount = Math.max(1, Math.min(concurrency, items.length || 1));

  async function worker() {
    while (true) {
      const idx = nextIdx;
      nextIdx += 1;
      if (idx >= items.length) return;
      results[idx] = await fn(items[idx], idx);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

function clampInt(val, min, max, fallback) {
  const num = Number(val);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.round(num)));
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

function findDuplicates(pages, selector) {
  const byVal = new Map();
  for (const p of pages) {
    if (p.status !== "ok" || p.robotsMeta?.noindex) continue;
    const raw = selector(p);
    if (!raw) continue;
    const key = raw.trim().toLowerCase().replace(/\s+/g, " ");
    if (!key) continue;
    if (!byVal.has(key)) byVal.set(key, { value: raw.trim(), urls: [] });
    byVal.get(key).urls.push(p.url);
  }
  const dups = [];
  for (const entry of byVal.values()) {
    if (entry.urls.length > 1) {
      dups.push(entry);
    }
  }
  return dups;
}

async function probeSingleLink(url, options) {
  const tryFetch = async (method) => {
    return await safeFetch(url, {
      ...options,
      method,
      readBody: false,
      maxRedirects: 5,
    });
  };

  try {
    let res = await tryFetch("HEAD");
    if ([400, 403, 405, 501].includes(res.status)) {
      res = await tryFetch("GET");
    }
    return {
      url,
      status: res.status,
      ok: res.status >= 200 && res.status < 400,
      broken: res.status >= 400 || res.status === 0,
      finalUrl: res.url,
      redirectChain: res.redirectChain,
      error: null,
      ssrfBlocked: false,
    };
  } catch (err) {
    const isSsrf = err?.code === "SSRF_BLOCKED";
    return {
      url,
      status: 0,
      ok: false,
      broken: !isSsrf,
      finalUrl: null,
      redirectChain: err?.redirectChain || [],
      error: err?.message || String(err),
      ssrfBlocked: isSsrf,
    };
  }
}

export async function crawlSiteTechnicalSeo(rawInput, deps = {}) {
  const rawStartUrls = Array.isArray(rawInput?.startUrls)
    ? rawInput.startUrls
    : typeof rawInput?.startUrls === "string"
      ? [rawInput.startUrls]
      : [];

  if (rawStartUrls.length === 0) {
    throw new Error("Provide at least one HTTP/HTTPS URL in 'startUrls'.");
  }

  const maxPages = clampInt(rawInput?.maxPages, 1, 200, 25);
  const maxDepth = clampInt(rawInput?.maxDepth, 0, 10, 3);
  const includeSubdomains = Boolean(rawInput?.includeSubdomains);
  const respectRobotsTxt = rawInput?.respectRobotsTxt !== false;
  const useSitemapSeeds = rawInput?.useSitemapSeeds !== false;
  const checkBrokenLinks = rawInput?.checkBrokenLinks !== false;
  const checkExternalLinks = Boolean(rawInput?.checkExternalLinks);
  const maxLinksToCheck = clampInt(rawInput?.maxLinksToCheck, 0, 500, 100);
  const concurrency = clampInt(rawInput?.concurrency, 1, 12, 4);
  const crawlDelayMs = clampInt(rawInput?.crawlDelayMs, 0, 5000, 100);
  const timeoutMs = clampInt(rawInput?.timeoutMs, 1000, 25_000, 10_000);
  const userAgent = String(rawInput?.userAgent || "AideaFutureSEOBot/1.0 (+https://apify.com)").trim();
  const includeMarkdownSummary = rawInput?.includeMarkdownSummary !== false;

  const rateLimiter = createHostRateLimiter(crawlDelayMs);
  const fetchOpts = {
    fetchImpl: deps.fetchImpl,
    dnsLookup: deps.dnsLookup,
    resolveDns: deps.resolveDns,
    timeoutMs,
    userAgent,
    rateLimiter,
    maxBytes: deps.maxBytes || 2 * 1024 * 1024,
  };

  const warnings = [];
  const primarySeeds = new Set();
  const seedList = [];
  const seenSeed = new Set();

  for (const raw of rawStartUrls) {
    const norm = normalizeUrl(raw);
    if (!norm) {
      warnings.push(`Skipped invalid startUrl: ${raw}`);
      continue;
    }
    try {
      await assertSafePublicUrl(norm, { dnsLookup: deps.dnsLookup, resolveDns: deps.resolveDns });
    } catch (err) {
      warnings.push(`Blocked startUrl ${norm}: ${err?.message || err}`);
      continue;
    }
    if (!seenSeed.has(norm)) {
      seenSeed.add(norm);
      seedList.push(norm);
      primarySeeds.add(norm);
    }
  }

  if (seedList.length === 0) {
    throw new Error(
      warnings.length > 0
        ? `No safe public HTTP/HTTPS startUrls available. ${warnings.join("; ")}`
        : "No valid HTTP/HTTPS startUrls provided.",
    );
  }

  // 1. Fetch robots.txt & sitemap.xml once per distinct seed origin
  const origins = [...new Set(seedList.map((u) => new URL(u).origin))];
  const robotsByOrigin = new Map();
  let robotsTxtFound = false;
  const sitemapsFetched = [];
  const sitemapDiscoveredSet = new Set();

  const queue = seedList.map((url) => ({ url, depth: 0, source: "seed" }));
  const enqueued = new Set(seedList);

  for (const origin of origins) {
    const meta = await fetchRobotsAndSitemaps(origin, {
      ...fetchOpts,
      respectRobotsTxt,
      useSitemapSeeds,
      includeSubdomains,
      maxUrls: Math.min(200, maxPages * 4),
    });
    robotsByOrigin.set(origin, meta.robots);
    if (meta.robotsFound) {
      robotsTxtFound = true;
      if (meta.robots.crawlDelaySec !== null) {
        const host = new URL(origin).host;
        rateLimiter.setHostDelay(host, Math.max(crawlDelayMs, Math.round(meta.robots.crawlDelaySec * 1000)));
      }
    }
    sitemapsFetched.push(...meta.sitemapsFetched);
    for (const smEntry of meta.sitemapUrls) {
      sitemapDiscoveredSet.add(smEntry.url);
      if (!enqueued.has(smEntry.url) && !isLikelyAssetUrl(smEntry.url)) {
        enqueued.add(smEntry.url);
        queue.push({ url: smEntry.url, depth: 1, source: "sitemap" });
      }
    }
    for (const e of meta.errors) {
      warnings.push(`${origin} ${e.stage}: ${e.message}`);
    }
  }

  const isSameCrawlSite = (candidateUrl) =>
    origins.some((origin) => isSameSite(candidateUrl, origin, { includeSubdomains }));

  const isRobotsAllowed = (candidateUrl) => {
    if (!respectRobotsTxt) return true;
    const origin = new URL(candidateUrl).origin;
    const robots = robotsByOrigin.get(origin);
    return isAllowedByRobots(robots, candidateUrl);
  };

  // 2. Bounded BFS crawl with concurrency
  const pageRecords = [];
  const errors = [];
  const crawledStatusByUrl = new Map(); // normalizedUrl -> { status, finalUrl, redirectChain }
  const inlinkSources = new Map(); // targetUrl -> Set<sourceUrl>
  const attempted = new Set();

  let auditedCount = 0;

  while (queue.length > 0 && auditedCount < maxPages) {
    const remainingBudget = maxPages - auditedCount;
    const batch = [];
    while (queue.length > 0 && batch.length < Math.min(concurrency, remainingBudget)) {
      const item = queue.shift();
      if (attempted.has(item.url)) continue;
      attempted.add(item.url);

      if (!isRobotsAllowed(item.url)) {
        errors.push({
          url: item.url,
          status: "blocked_robots",
          errorCode: "ROBOTS_DISALLOWED",
          errorMessage: "Disallowed by robots.txt",
        });
        continue;
      }
      batch.push(item);
    }

    if (batch.length === 0) break;

    const batchResults = await Promise.all(
      batch.map(async (item) => {
        try {
          const res = await safeFetch(item.url, fetchOpts);
          return { item, ok: true, res };
        } catch (err) {
          return { item, ok: false, err };
        }
      }),
    );

    for (const outcome of batchResults) {
      const { item } = outcome;
      if (!outcome.ok) {
        const isSsrf = outcome.err?.code === "SSRF_BLOCKED";
        errors.push({
          url: item.url,
          status: isSsrf ? "blocked_ssrf" : "error",
          errorCode: outcome.err?.code || "FETCH_ERROR",
          errorMessage: outcome.err?.message || String(outcome.err),
        });
        continue;
      }

      const { res } = outcome;
      const finalNorm = normalizeUrl(res.url) || res.url;
      crawledStatusByUrl.set(item.url, {
        status: res.status,
        finalUrl: finalNorm,
        redirectChain: res.redirectChain,
      });
      crawledStatusByUrl.set(finalNorm, {
        status: res.status,
        finalUrl: finalNorm,
        redirectChain: res.redirectChain,
      });

      if (!isHtmlContentType(res.contentType)) {
        errors.push({
          url: item.url,
          status: "skipped_non_html",
          errorCode: "NON_HTML",
          errorMessage: `Skipped non-HTML Content-Type: ${res.contentType}`,
        });
        continue;
      }

      const parsed = parsePageSeo({
        url: finalNorm,
        html: res.body,
        httpStatus: res.status,
        headers: res.headers,
        depth: item.depth,
        redirectChain: res.redirectChain,
        durationMs: res.durationMs,
        includeSubdomains,
      });
      parsed.source = item.source;
      pageRecords.push(parsed);
      auditedCount += 1;

      // Record internal link graph and enqueue newly discovered URLs
      for (const link of parsed.links.internal) {
        if (!inlinkSources.has(link.url)) inlinkSources.set(link.url, new Set());
        if (link.url !== parsed.url) {
          inlinkSources.get(link.url).add(parsed.url);
        }

        if (
          item.depth < maxDepth &&
          isSameCrawlSite(link.url) &&
          !isLikelyAssetUrl(link.url) &&
          !enqueued.has(link.url)
        ) {
          enqueued.add(link.url);
          queue.push({ url: link.url, depth: item.depth + 1, source: "link" });
        }
      }
    }
  }

  // 3. Orphan page detection + cross-page duplicate metadata analysis
  const rootSeedUrls = new Set(primarySeeds.size === 1 ? [...primarySeeds] : [...primarySeeds].filter((u) => new URL(u).pathname === "/"));
  for (const page of pageRecords) {
    const sources = inlinkSources.get(page.url);
    page.inlinkCount = sources ? sources.size : 0;
    const isRoot = rootSeedUrls.has(page.url) || new URL(page.url).pathname === "/";
    page.isOrphan = page.inlinkCount === 0 && !isRoot;
  }

  const duplicateTitles = findDuplicates(pageRecords, (p) => p.title.text);
  const duplicateDescriptions = findDuplicates(pageRecords, (p) => p.metaDescription.text);

  const pageByUrl = new Map(pageRecords.map((p) => [p.url, p]));
  for (const dup of duplicateTitles) {
    for (const u of dup.urls) {
      const p = pageByUrl.get(u);
      if (p) p.duplicateTitleOf = dup.urls.filter((x) => x !== u);
    }
  }
  for (const dup of duplicateDescriptions) {
    for (const u of dup.urls) {
      const p = pageByUrl.get(u);
      if (p) p.duplicateDescriptionOf = dup.urls.filter((x) => x !== u);
    }
  }

  // 4. Optional Broken Link Checker (internal prioritized over external)
  const linkProbeCache = new Map();
  let linksChecked = 0;

  if (checkBrokenLinks && maxLinksToCheck > 0) {
    const internalTargets = new Set();
    const externalTargets = new Set();
    for (const p of pageRecords) {
      for (const l of p.links.internal) internalTargets.add(l.url);
      if (checkExternalLinks) {
        for (const l of p.links.external) externalTargets.add(l.url);
      }
    }

    const toProbe = [];
    const consider = (url) => {
      if (crawledStatusByUrl.has(url)) {
        const known = crawledStatusByUrl.get(url);
        linkProbeCache.set(url, {
          url,
          status: known.status,
          ok: known.status >= 200 && known.status < 400,
          broken: known.status >= 400 || known.status === 0,
          finalUrl: known.finalUrl,
          redirectChain: known.redirectChain,
          error: null,
          ssrfBlocked: false,
        });
        return;
      }
      if (toProbe.length < maxLinksToCheck) {
        toProbe.push(url);
      }
    };

    for (const u of internalTargets) consider(u);
    if (checkExternalLinks) {
      for (const u of externalTargets) consider(u);
    }

    const probed = await mapWithConcurrency(toProbe, concurrency, async (url) => {
      return await probeSingleLink(url, fetchOpts);
    });
    for (const pr of probed) {
      linkProbeCache.set(pr.url, pr);
    }
    linksChecked = probed.length;

    for (const p of pageRecords) {
      const broken = [];
      const redirected = [];
      const annotate = (linkObj, internal) => {
        const info = linkProbeCache.get(linkObj.url);
        if (!info) return;
        if (info.broken) {
          broken.push({
            url: linkObj.url,
            internal,
            status: info.status,
            error: info.error,
          });
        } else if (info.redirectChain.length > 0) {
          redirected.push({
            url: linkObj.url,
            internal,
            status: info.redirectChain[0].status,
            finalUrl: info.finalUrl,
            hops: info.redirectChain.length,
          });
        }
      };

      for (const l of p.links.internal) annotate(l, true);
      if (checkExternalLinks) {
        for (const l of p.links.external) annotate(l, false);
      }
      p.links.broken = broken;
      p.links.redirected = redirected;
    }
  }

  // 5. Recompute final scores & Markdown digests after duplicate/orphan/broken-link passes
  const issueCounts = new Map();
  let brokenLinksTotal = 0;
  let scoreSum = 0;
  const orphanPages = [];
  const brokenLinksSummary = [];
  const seenBroken = new Set();

  for (const p of pageRecords) {
    computePageSeoScore(p);
    if (includeMarkdownSummary) {
      p.tokenOptimizedMarkdown = buildPageMarkdownDigest(p);
    }
    scoreSum += p.seoScore;
    if (p.isOrphan) orphanPages.push(p.url);
    for (const issue of p.issues) {
      if (issue.severity === "info") continue;
      issueCounts.set(issue.code, (issueCounts.get(issue.code) || 0) + 1);
    }
    for (const b of p.links.broken) {
      brokenLinksTotal += 1;
      const key = `${b.url}|${b.status}`;
      if (!seenBroken.has(key)) {
        seenBroken.add(key);
        brokenLinksSummary.push({ url: b.url, status: b.status, internal: b.internal, foundOn: p.url });
      }
    }
  }

  const avgScore = pageRecords.length > 0 ? Math.round(scoreSum / pageRecords.length) : 0;
  const sitePenalty = Math.min(20, duplicateTitles.length * 3 + duplicateDescriptions.length * 2 + Math.min(10, orphanPages.length * 2));
  const siteSeoScore = pageRecords.length > 0 ? Math.max(0, Math.min(100, avgScore - (pageRecords.length > 1 ? Math.round(sitePenalty / 2) : 0))) : 0;
  const siteGrade = gradeFromScore(siteSeoScore);

  const topIssues = [...issueCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([code, count]) => ({ code, count }));

  const summaryRecord = {
    recordType: "site-summary",
    url: origins[0],
    status: pageRecords.length > 0 ? "ok" : "error",
    origins,
    seoScore: siteSeoScore,
    grade: siteGrade,
    averagePageScore: avgScore,
    pagesAudited: pageRecords.length,
    pagesErrored: errors.length,
    robotsTxtFound,
    sitemapsFetched,
    sitemapUrlsDiscovered: sitemapDiscoveredSet.size,
    linksChecked,
    brokenLinksTotal,
    brokenLinksUnique: brokenLinksSummary,
    duplicateTitles,
    duplicateDescriptions,
    orphanPages,
    topIssues,
    errors,
    warnings,
    tokenOptimizedMarkdown: "",
  };

  if (includeMarkdownSummary) {
    const issueLine = topIssues.length > 0
      ? topIssues.slice(0, 5).map((i) => `\`${i.code}\`(${i.count})`).join(", ")
      : "none";
    summaryRecord.tokenOptimizedMarkdown = [
      `## Technical SEO Summary — ${origins.join(", ")}`,
      `- **Site Score**: \`${siteSeoScore}/100 (${siteGrade})\` | Avg Page: \`${avgScore}\``,
      `- **Pages Audited**: ${pageRecords.length} (errors/skipped: ${errors.length}) | **robots.txt**: ${robotsTxtFound ? "found" : "missing"} | **Sitemap URLs**: ${sitemapDiscoveredSet.size}`,
      `- **Cross-Page**: Duplicate Titles=${duplicateTitles.length}, Duplicate Descriptions=${duplicateDescriptions.length}, Orphans=${orphanPages.length}, Broken Links=${brokenLinksTotal} (unique=${brokenLinksSummary.length}, checked=${linksChecked})`,
      `- **Top Issues**: ${issueLine}`,
    ].join("\n");
  }

  return { pageRecords, summaryRecord, errors, warnings };
}
