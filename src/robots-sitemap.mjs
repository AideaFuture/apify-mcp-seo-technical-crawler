/**
 * RFC 9309-inspired robots.txt parser and XML sitemap / sitemapindex parser.
 * Zero external dependencies.
 */

import { safeFetch } from "./security.mjs";
import { normalizeUrl, isSameSite } from "./url-utils.mjs";

function decodeXmlEntities(str) {
  return String(str || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'");
}

function robotsPatternToRegex(pattern) {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  const hasEndAnchor = pattern.endsWith("$");
  const core = hasEndAnchor ? escaped.slice(0, -2) + "$" : escaped;
  return new RegExp(`^${core}`);
}

/**
 * Parses robots.txt text and selects the best matching rule group for `userAgent`.
 * Specific agent prefix matches take priority over `*`.
 */
export function parseRobotsTxt(text, userAgent = "AideaFutureSEOBot") {
  const productToken = String(userAgent || "*").split("/")[0].trim().toLowerCase();
  const lines = String(text || "").split(/\r?\n/);

  const groups = [];
  const sitemaps = [];
  let currentGroup = null;
  let lastWasUserAgent = false;

  for (const rawLine of lines) {
    const hashIdx = rawLine.indexOf("#");
    const line = (hashIdx >= 0 ? rawLine.slice(0, hashIdx) : rawLine).trim();
    if (!line) continue;

    const colonIdx = line.indexOf(":");
    if (colonIdx === -1) continue;
    const directive = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();

    if (directive === "sitemap") {
      if (value) sitemaps.push(value);
      continue;
    }

    if (directive === "user-agent") {
      const agent = value.toLowerCase();
      if (!currentGroup || !lastWasUserAgent) {
        currentGroup = { agents: [], rules: [], crawlDelaySec: null };
        groups.push(currentGroup);
      }
      if (agent) currentGroup.agents.push(agent);
      lastWasUserAgent = true;
      continue;
    }

    lastWasUserAgent = false;
    if (!currentGroup) continue;

    if (directive === "allow" || directive === "disallow") {
      if (value === "") {
        // Empty Disallow allows everything (RFC 9309 no-op).
        continue;
      }
      currentGroup.rules.push({
        type: directive,
        pattern: value,
        regex: robotsPatternToRegex(value),
        length: value.replace(/\*|\$/g, "").length,
      });
    } else if (directive === "crawl-delay") {
      const parsedDelay = Number.parseFloat(value);
      if (Number.isFinite(parsedDelay) && parsedDelay >= 0) {
        currentGroup.crawlDelaySec = parsedDelay;
      }
    }
  }

  let bestSpecificLen = -1;
  const matchedSpecific = [];
  const wildcardGroups = [];

  for (const g of groups) {
    if (g.agents.includes("*")) {
      wildcardGroups.push(g);
    }
    for (const a of g.agents) {
      if (a === "*") continue;
      if (productToken && (productToken === a || productToken.startsWith(a) || a.startsWith(productToken))) {
        if (a.length > bestSpecificLen) {
          bestSpecificLen = a.length;
          matchedSpecific.length = 0;
          matchedSpecific.push(g);
        } else if (a.length === bestSpecificLen) {
          matchedSpecific.push(g);
        }
      }
    }
  }

  const activeGroups = matchedSpecific.length > 0 ? matchedSpecific : wildcardGroups;
  const rules = activeGroups.flatMap((g) => g.rules);
  let crawlDelaySec = null;
  for (const g of activeGroups) {
    if (g.crawlDelaySec !== null) {
      crawlDelaySec = crawlDelaySec === null ? g.crawlDelaySec : Math.max(crawlDelaySec, g.crawlDelaySec);
    }
  }

  return {
    found: true,
    rules,
    crawlDelaySec,
    sitemaps: [...new Set(sitemaps)],
  };
}

/**
 * Evaluates a URL path (including optional `?query`) against parsed robots.txt rules.
 * Longest matching pattern wins; `Allow` wins ties (Google/RFC 9309 semantics).
 */
export function isAllowedByRobots(robots, urlOrPath) {
  if (!robots || !Array.isArray(robots.rules) || robots.rules.length === 0) {
    return true;
  }

  let pathWithQuery = String(urlOrPath || "/");
  if (/^https?:\/\//i.test(pathWithQuery)) {
    try {
      const u = new URL(pathWithQuery);
      pathWithQuery = `${u.pathname}${u.search}`;
    } catch {
      return true;
    }
  }
  if (!pathWithQuery.startsWith("/")) {
    pathWithQuery = `/${pathWithQuery}`;
  }

  let winner = null;
  for (const rule of robots.rules) {
    if (!rule.regex.test(pathWithQuery)) continue;
    if (!winner) {
      winner = rule;
      continue;
    }
    if (rule.length > winner.length) {
      winner = rule;
    } else if (rule.length === winner.length && rule.type === "allow" && winner.type === "disallow") {
      winner = rule;
    }
  }

  return winner ? winner.type === "allow" : true;
}

/**
 * Parses an XML sitemap (`<urlset>`) or sitemap index (`<sitemapindex>`).
 */
export function parseSitemapXml(xmlText) {
  const xml = String(xmlText || "").replace(/<!--[\s\S]*?-->/g, "");
  const isIndex = /<sitemapindex\b/i.test(xml);
  const urls = [];
  const childSitemaps = [];

  if (isIndex) {
    const smRe = /<sitemap\b[^>]*>([\s\S]*?)<\/sitemap>/gi;
    let m;
    while ((m = smRe.exec(xml)) !== null) {
      const locMatch = m[1].match(/<loc\b[^>]*>([\s\S]*?)<\/loc>/i);
      if (locMatch) {
        const loc = decodeXmlEntities(locMatch[1]).trim();
        if (loc) childSitemaps.push(loc);
      }
    }
    return { type: "sitemapindex", urls: [], childSitemaps: [...new Set(childSitemaps)] };
  }

  const urlRe = /<url\b[^>]*>([\s\S]*?)<\/url>/gi;
  let m;
  while ((m = urlRe.exec(xml)) !== null) {
    const locMatch = m[1].match(/<loc\b[^>]*>([\s\S]*?)<\/loc>/i);
    if (!locMatch) continue;
    const loc = decodeXmlEntities(locMatch[1]).trim();
    if (!loc) continue;
    const lastmodMatch = m[1].match(/<lastmod\b[^>]*>([\s\S]*?)<\/lastmod>/i);
    urls.push({
      loc,
      lastmod: lastmodMatch ? decodeXmlEntities(lastmodMatch[1]).trim() : null,
    });
  }

  return { type: "urlset", urls, childSitemaps: [] };
}

/**
 * Fetches `/robots.txt` and optionally expands declared sitemaps (or `/sitemap.xml`).
 */
export async function fetchRobotsAndSitemaps(origin, options = {}) {
  const maxSitemaps = Math.max(1, Math.min(10, Number(options.maxSitemaps) || 5));
  const maxUrls = Math.max(1, Math.min(500, Number(options.maxUrls) || 200));
  const result = {
    robotsFound: false,
    robotsStatus: null,
    robots: { found: false, rules: [], crawlDelaySec: null, sitemaps: [] },
    sitemapUrls: [],
    sitemapsFetched: [],
    errors: [],
  };

  if (options.respectRobotsTxt !== false || options.useSitemapSeeds !== false) {
    try {
      const res = await safeFetch(`${origin}/robots.txt`, {
        ...options,
        accept: "text/plain,*/*;q=0.8",
        maxBytes: 512 * 1024,
      });
      result.robotsStatus = res.status;
      if (res.ok && res.body) {
        result.robotsFound = true;
        result.robots = parseRobotsTxt(res.body, options.userAgent);
      }
    } catch (err) {
      result.errors.push({ stage: "robots.txt", message: err?.message || String(err) });
    }
  }

  if (options.useSitemapSeeds !== false) {
    const queue = result.robots.sitemaps.length > 0
      ? [...result.robots.sitemaps]
      : [`${origin}/sitemap.xml`];
    const seenSitemaps = new Set();
    const seenUrls = new Set();

    while (queue.length > 0 && seenSitemaps.size < maxSitemaps && seenUrls.size < maxUrls) {
      const rawSmUrl = queue.shift();
      const smUrl = normalizeUrl(rawSmUrl, origin, { stripTrackingParams: false, stripTrailingSlash: false });
      if (!smUrl || seenSitemaps.has(smUrl)) continue;
      if (!isSameSite(smUrl, origin, { includeSubdomains: options.includeSubdomains })) continue;
      seenSitemaps.add(smUrl);

      try {
        const res = await safeFetch(smUrl, {
          ...options,
          accept: "application/xml,text/xml,*/*;q=0.8",
          maxBytes: 2 * 1024 * 1024,
        });
        if (!res.ok || !res.body) continue;
        result.sitemapsFetched.push({ url: smUrl, status: res.status });
        const parsed = parseSitemapXml(res.body);
        if (parsed.type === "sitemapindex") {
          for (const child of parsed.childSitemaps) {
            if (!seenSitemaps.has(child)) queue.push(child);
          }
        } else {
          for (const entry of parsed.urls) {
            const norm = normalizeUrl(entry.loc, origin);
            if (!norm || seenUrls.has(norm)) continue;
            if (!isSameSite(norm, origin, { includeSubdomains: options.includeSubdomains })) continue;
            seenUrls.add(norm);
            result.sitemapUrls.push({ url: norm, lastmod: entry.lastmod });
            if (seenUrls.size >= maxUrls) break;
          }
        }
      } catch (err) {
        result.errors.push({ stage: `sitemap:${smUrl}`, message: err?.message || String(err) });
      }
    }
  }

  return result;
}
