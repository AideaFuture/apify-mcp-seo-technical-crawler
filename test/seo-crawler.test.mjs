import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  isPrivateIp,
  isBlockedHostname,
  parseIpv4Literal,
  assertSafePublicUrl,
  safeFetch,
  SsrfBlockedError,
} from "../src/security.mjs";
import {
  normalizeUrl,
  isSameSite,
  isLikelyAssetUrl,
  isHtmlContentType,
} from "../src/url-utils.mjs";
import {
  parseRobotsTxt,
  isAllowedByRobots,
  parseSitemapXml,
} from "../src/robots-sitemap.mjs";
import {
  parsePageSeo,
  decodeHtmlEntities,
} from "../src/html-seo-parser.mjs";
import { crawlSiteTechnicalSeo } from "../src/crawler.mjs";
import {
  runSeoCrawler,
  createApifyRestClient,
  CHARGE_EVENT_NAME,
} from "../src/main.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

const PUBLIC_DNS = async () => ["93.184.216.34"];

function makeResponse({ status = 200, body = "", contentType = "text/html; charset=utf-8", headers = {} }) {
  const hdrs = new Headers({
    ...(contentType ? { "content-type": contentType } : {}),
    ...headers,
  });
  return new Response(status === 204 || status === 304 ? null : body, {
    status,
    headers: hdrs,
  });
}

function makeMockSite(routes, extra = {}) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const method = (init.method || "GET").toUpperCase();
    calls.push({ url, method });
    if (extra.onRequest) {
      const custom = await extra.onRequest(url, method, init);
      if (custom) return custom;
    }
    const handler = routes[url];
    if (!handler) {
      return makeResponse({ status: 404, body: "Not found", contentType: "text/plain" });
    }
    if (typeof handler === "function") return await handler(url, method, init);
    return makeResponse(handler);
  };
  return { fetchImpl, calls };
}

function buildHealthyHtml({ title, desc, url, h1, bodyExtra = "", links = "", hreflang = "", jsonLd = "" }) {
  const filler = "Search engine optimization helps users discover structured technical content efficiently across modern websites. ".repeat(35);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${title}</title>
  <meta name="description" content="${desc}" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="index, follow" />
  <link rel="canonical" href="${url}" />
  ${hreflang}
  <meta property="og:title" content="${title}" />
  <meta property="og:description" content="${desc}" />
  <meta property="og:image" content="https://seo-demo.example/og.png" />
  <meta property="og:url" content="${url}" />
  <meta property="og:type" content="website" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${title}" />
  <meta name="twitter:description" content="${desc}" />
  ${jsonLd}
</head>
<body>
  <h1>${h1}</h1>
  <h2>Overview</h2>
  <p>${filler} ${bodyExtra}</p>
  <img src="/hero.png" alt="Hero diagram" width="800" height="400" />
  <img src="/decor.png" alt="" width="24" height="24" />
  ${links}
</body>
</html>`;
}

// ---------- 1. SSRF Security Tests ----------

test("SSRF blocks private, loopback, link-local, metadata, and obfuscated IPv4 literals", () => {
  const blocked = [
    "127.0.0.1",
    "127.255.255.254",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.10",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "0177.0.0.1",
    "0x7f000001",
    "2130706433",
    "127.1",
  ];
  for (const ip of blocked) {
    assert.equal(isPrivateIp(ip), true, `Expected ${ip} to be blocked as private`);
  }

  assert.equal(isPrivateIp("93.184.216.34"), false);
  assert.equal(isPrivateIp("8.8.8.8"), false);
  assert.equal(isPrivateIp("172.32.0.1"), false);
  assert.equal(parseIpv4Literal("example.com"), null);
});

test("SSRF blocks private IPv6 literals, mapped IPv4, NAT64, and reserved hostnames", () => {
  const blockedIps = [
    "::1",
    "::",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:169.254.169.254",
    "64:ff9b::10.0.0.1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1%eth0",
    "ff02::1",
    "2001:db8::1",
  ];
  for (const ip of blockedIps) {
    assert.equal(isPrivateIp(ip), true, `Expected IPv6 ${ip} to be blocked`);
  }
  assert.equal(isPrivateIp("2606:2800:220:1:248:1893:25c8:1946"), false);

  for (const host of ["localhost", "sub.localhost", "printer.local", "db.internal", "metadata.google.internal", "intranet"]) {
    assert.equal(isBlockedHostname(host), true, `Expected hostname ${host} to be blocked`);
  }
  assert.equal(isBlockedHostname("seo-demo.example"), false);
});

test("assertSafePublicUrl blocks non-HTTP schemes, userinfo, and DNS rebinding to private IPs", async () => {
  await assert.rejects(() => assertSafePublicUrl("file:///etc/passwd", { dnsLookup: PUBLIC_DNS }), SsrfBlockedError);
  await assert.rejects(() => assertSafePublicUrl("javascript:alert(1)", { dnsLookup: PUBLIC_DNS }), SsrfBlockedError);
  await assert.rejects(() => assertSafePublicUrl("https://user:pass@seo-demo.example/", { dnsLookup: PUBLIC_DNS }), SsrfBlockedError);
  await assert.rejects(
    () => assertSafePublicUrl("https://rebind.example/", { dnsLookup: async () => ["93.184.216.34", "10.0.0.8"] }),
    SsrfBlockedError,
  );
  const safe = await assertSafePublicUrl("https://seo-demo.example/page", { dnsLookup: PUBLIC_DNS });
  assert.equal(safe.href, "https://seo-demo.example/page");
});

test("safeFetch rejects redirects targeting private IP / metadata endpoints", async () => {
  const { fetchImpl } = makeMockSite({
    "https://seo-demo.example/bounce": () =>
      makeResponse({
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
      }),
  });
  await assert.rejects(
    () => safeFetch("https://seo-demo.example/bounce", { fetchImpl, dnsLookup: PUBLIC_DNS }),
    SsrfBlockedError,
  );
});

test("safeFetch follows public redirect chain and respects maxBytes cap", async () => {
  const { fetchImpl } = makeMockSite({
    "https://seo-demo.example/old": () =>
      makeResponse({ status: 301, headers: { location: "/new" } }),
    "https://seo-demo.example/new": { body: "<html>ok</html>" },
    "https://seo-demo.example/huge": { body: "a".repeat(4096) },
  });

  const res = await safeFetch("https://seo-demo.example/old", { fetchImpl, dnsLookup: PUBLIC_DNS });
  assert.equal(res.status, 200);
  assert.equal(res.url, "https://seo-demo.example/new");
  assert.equal(res.redirectChain.length, 1);
  assert.equal(res.redirectChain[0].status, 301);

  await assert.rejects(
    () => safeFetch("https://seo-demo.example/huge", { fetchImpl, dnsLookup: PUBLIC_DNS, maxBytes: 1024 }),
    (err) => err.code === "RESPONSE_TOO_LARGE",
  );
});

// ---------- 2. URL Utilities ----------

test("normalizeUrl strips fragments, default ports, tracking params, sorts query, and drops non-HTTP", () => {
  assert.equal(
    normalizeUrl("https://EXAMPLE.com:443/blog/?utm_source=x&b=2&fbclid=abc&a=1#top"),
    "https://example.com/blog?a=1&b=2",
  );
  assert.equal(normalizeUrl("http://example.com:80/"), "http://example.com/");
  assert.equal(normalizeUrl("/docs/guide/?gclid=99", "https://example.com/start"), "https://example.com/docs/guide");
  assert.equal(normalizeUrl("mailto:hi@example.com"), null);
  assert.equal(normalizeUrl("tel:+1234567890"), null);
  assert.equal(normalizeUrl("#section"), null);
});

test("isSameSite, isLikelyAssetUrl, and isHtmlContentType behave accurately", () => {
  assert.equal(isSameSite("https://blog.example.com/", "https://example.com/", { includeSubdomains: false }), false);
  assert.equal(isSameSite("https://blog.example.com/", "https://example.com/", { includeSubdomains: true }), true);
  assert.equal(isSameSite("https://example.co.uk/", "https://shop.example.co.uk/", { includeSubdomains: true }), true);
  assert.equal(isSameSite("https://other.co.uk/", "https://example.co.uk/", { includeSubdomains: true }), false);

  assert.equal(isLikelyAssetUrl("https://example.com/logo.svg"), true);
  assert.equal(isLikelyAssetUrl("https://example.com/report.pdf?v=2"), true);
  assert.equal(isLikelyAssetUrl("https://example.com/blog/v1.0-release"), false);
  assert.equal(isHtmlContentType("text/html; charset=utf-8"), true);
  assert.equal(isHtmlContentType("application/pdf"), false);
});

// ---------- 3. robots.txt & sitemap.xml ----------

test("parseRobotsTxt handles specific user-agent priority, wildcards, anchors, Allow tie-break, Crawl-delay, and Sitemap", () => {
  const robotsTxt = `
User-agent: *
Disallow: /admin
Disallow: /tmp/
Allow: /tmp/public$
Crawl-delay: 2

User-agent: AideaFutureSEOBot
Disallow: /private/
Allow: /private/open
Disallow: /*.json$
Crawl-delay: 0.5

Sitemap: https://seo-demo.example/sitemap-index.xml
Sitemap: https://seo-demo.example/sitemap-extra.xml
`;
  const parsed = parseRobotsTxt(robotsTxt, "AideaFutureSEOBot/1.0 (+https://apify.com)");
  assert.equal(parsed.crawlDelaySec, 0.5);
  assert.deepEqual(parsed.sitemaps, [
    "https://seo-demo.example/sitemap-index.xml",
    "https://seo-demo.example/sitemap-extra.xml",
  ]);
  assert.equal(isAllowedByRobots(parsed, "/admin"), true, "Specific group overrides wildcard");
  assert.equal(isAllowedByRobots(parsed, "/private/secret"), false);
  assert.equal(isAllowedByRobots(parsed, "/private/open"), true, "Longer Allow overrides shorter Disallow");
  assert.equal(isAllowedByRobots(parsed, "/api/data.json"), false, "Wildcard and $ anchor enforced");

  const wildcard = parseRobotsTxt(robotsTxt, "RandomBot/1.0");
  assert.equal(isAllowedByRobots(wildcard, "/tmp/secret"), false);
  assert.equal(isAllowedByRobots(wildcard, "/tmp/public"), true);
  assert.equal(isAllowedByRobots(wildcard, "/tmp/public/more"), false, "$ anchor stops prefix match");
});

test("parseSitemapXml parses both sitemapindex and urlset with CDATA and entities", () => {
  const indexXml = `<?xml version="1.0"?>
  <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <sitemap><loc>https://seo-demo.example/sitemap-1.xml</loc></sitemap>
    <!-- ignored comment -->
    <sitemap><loc><![CDATA[https://seo-demo.example/sitemap-2.xml]]></loc></sitemap>
  </sitemapindex>`;
  const idx = parseSitemapXml(indexXml);
  assert.equal(idx.type, "sitemapindex");
  assert.equal(idx.childSitemaps.length, 2);

  const urlsetXml = `<urlset>
    <url>
      <loc>https://seo-demo.example/a?x=1&amp;y=2</loc>
      <lastmod>2026-12-01</lastmod>
    </url>
    <url>
      <loc><![CDATA[https://seo-demo.example/b]]></loc>
    </url>
  </urlset>`;
  const set = parseSitemapXml(urlsetXml);
  assert.equal(set.type, "urlset");
  assert.equal(set.urls.length, 2);
  assert.equal(set.urls[0].loc, "https://seo-demo.example/a?x=1&y=2");
  assert.equal(set.urls[0].lastmod, "2026-12-01");
  assert.equal(set.urls[1].loc, "https://seo-demo.example/b");
});

// ---------- 4. HTML SEO Parser & Scoring ----------

test("decodeHtmlEntities decodes named, decimal, and hex entities", () => {
  assert.equal(decodeHtmlEntities('AT&amp;T &mdash; &#65; &#x42; &quot;OK&quot;'), 'AT&T — A B "OK"');
});

test("parsePageSeo scores an optimized page with A grade and parses JSON-LD @graph + hreflang", () => {
  const url = "https://seo-demo.example/guide";
  const html = buildHealthyHtml({
    title: "Complete Technical SEO Audit Guide for Modern Sites",
    desc: "Learn how to inspect titles, meta descriptions, canonical tags, hreflang clusters, structured data JSON-LD, and broken links quickly.",
    url,
    h1: "Technical SEO Audit Guide",
    hreflang: `
      <link rel="alternate" hreflang="en" href="${url}" />
      <link rel="alternate" hreflang="es" href="https://seo-demo.example/es/guide" />
      <link rel="alternate" hreflang="x-default" href="${url}" />
    `,
    jsonLd: `
      <script type="application/ld+json">
      {"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Acme"},{"@type":"Article","headline":"SEO Guide"}]}
      </script>
    `,
    links: `<a href="/about">About</a><a href="https://external.example/ref" rel="nofollow">External</a><a href="mailto:hello@seo-demo.example">Email</a>`,
  });

  const page = parsePageSeo({ url, html, httpStatus: 200 });
  assert.equal(page.seoScore, 100);
  assert.equal(page.grade, "A");
  assert.equal(page.title.status, "optimal");
  assert.equal(page.metaDescription.status, "optimal");
  assert.equal(page.canonical.matchesUrl, true);
  assert.equal(page.social.openGraph.complete, true);
  assert.equal(page.social.twitter.complete, true);
  assert.equal(page.jsonLd.validCount, 1);
  assert.deepEqual(page.jsonLd.types, ["Organization", "Article"]);
  assert.equal(page.images.total, 2);
  assert.equal(page.images.missingAlt, 0);
  assert.equal(page.images.emptyAlt, 1);
  assert.equal(page.hreflang.length, 3);
  assert.equal(page.hreflang.some((h) => h.selfReferenced), true);
  assert.equal(page.links.internalCount, 1);
  assert.equal(page.links.externalCount, 1);
  assert.equal(page.links.nofollowCount, 1);
  assert.equal(page.links.skippedCount, 1);
});

test("parsePageSeo catches missing/duplicate/conflicting SEO tags, bad hreflang, skipped headings, and invalid JSON-LD", () => {
  const html = `<!doctype html>
  <html>
    <head>
      <title>Short</title>
      <title>Duplicate Title Tag On Same Page</title>
      <meta name="robots" content="index, noindex, follow, nofollow" />
      <link rel="canonical" href="http://seo-demo.example/other" />
      <link rel="canonical" href="https://seo-demo.example/second" />
      <link rel="alternate" hreflang="invalid_lang" href="https://seo-demo.example/x" />
      <link rel="alternate" hreflang="en" href="https://seo-demo.example/en1" />
      <link rel="alternate" hreflang="en" href="https://seo-demo.example/en2" />
      <script type="application/ld+json">{broken json</script>
      <script type="application/ld+json">{"foo":"bar"}</script>
    </head>
    <body>
      <h1></h1>
      <h3>Skipped from H1</h3>
      <img src="/a.png" />
      <img src="/b.png" />
      <p>Tiny page.</p>
    </body>
  </html>`;

  const page = parsePageSeo({ url: "https://seo-demo.example/bad", html, httpStatus: 200 });
  const codes = new Set(page.issues.map((i) => i.code));

  for (const expected of [
    "MISSING_HTML_LANG",
    "MULTIPLE_TITLES",
    "TITLE_TOO_SHORT",
    "MISSING_META_DESCRIPTION",
    "MISSING_VIEWPORT",
    "ROBOTS_META_CONFLICT",
    "NOINDEX_CANONICAL_CONFLICT",
    "MULTIPLE_CANONICALS",
    "CANONICAL_PROTOCOL_DOWNGRADE",
    "INVALID_HREFLANG",
    "DUPLICATE_HREFLANG",
    "HREFLANG_MISSING_SELF",
    "EMPTY_H1",
    "HEADING_LEVEL_SKIP",
    "IMAGE_MISSING_ALT",
    "INCOMPLETE_OPENGRAPH",
    "INCOMPLETE_TWITTER_CARD",
    "INVALID_JSON_LD",
  ]) {
    assert.equal(codes.has(expected), true, `Expected issue ${expected}, got: ${[...codes].join(", ")}`);
  }
  assert.equal(page.jsonLd.invalidCount, 2);
  assert.equal(page.grade, "F");
  assert.ok(page.seoScore < 40);
});

test("parsePageSeo detects X-Robots-Tag HTTP header directives", () => {
  const page = parsePageSeo({
    url: "https://seo-demo.example/header-noindex",
    html: "<html><head><title>Valid Page Title That Fits Within Best Length</title></head><body><h1>Hi</h1></body></html>",
    headers: { "x-robots-tag": "googlebot: noindex, nofollow" },
  });
  assert.equal(page.robotsMeta.noindex, true);
  assert.equal(page.robotsMeta.nofollow, true);
  assert.equal(page.issues.some((i) => i.code === "THIN_CONTENT"), false, "Noindex pages skip thin content penalty");
});

// ---------- 5. Full BFS Crawler Integration ----------

test("crawlSiteTechnicalSeo obeys robots.txt, seeds from sitemap, detects duplicates, orphans, and broken links with HEAD->GET fallback", async () => {
  const dupTitle = "Identical Duplicate Title Across Two Pages Here";
  const dupDesc = "This exact meta description is intentionally duplicated across two pages to verify cross-page duplicate detection accurately.";

  const { fetchImpl, calls } = makeMockSite({
    "https://seo-demo.example/robots.txt": {
      contentType: "text/plain",
      body: "User-agent: *\nDisallow: /secret/\nSitemap: https://seo-demo.example/sitemap.xml\n",
    },
    "https://seo-demo.example/sitemap.xml": {
      contentType: "application/xml",
      body: `<urlset>
        <url><loc>https://seo-demo.example/orphan</loc></url>
        <url><loc>https://seo-demo.example/secret/hidden</loc></url>
      </urlset>`,
    },
    "https://seo-demo.example/": {
      body: buildHealthyHtml({
        title: dupTitle,
        desc: dupDesc,
        url: "https://seo-demo.example/",
        h1: "Home",
        links: `<a href="/about">About</a><a href="/missing">Missing</a><a href="/head-blocked">HeadBlocked</a><a href="/secret/hidden">Secret</a><a href="/old-redir">Old</a><a href="https://ext.example/dead">DeadExt</a>`,
      }),
    },
    "https://seo-demo.example/about": {
      body: buildHealthyHtml({
        title: dupTitle,
        desc: dupDesc,
        url: "https://seo-demo.example/about",
        h1: "About",
        links: `<a href="/">Home</a>`,
      }),
    },
    "https://seo-demo.example/orphan": {
      body: buildHealthyHtml({
        title: "Unique Orphan Page Discovered Via Sitemap Only",
        desc: "This orphan page is only referenced inside sitemap.xml and receives zero internal links from crawled pages.",
        url: "https://seo-demo.example/orphan",
        h1: "Orphan",
      }),
    },
    "https://seo-demo.example/old-redir": () =>
      makeResponse({ status: 301, headers: { location: "https://seo-demo.example/about" } }),
    "https://seo-demo.example/head-blocked": (_url, method) => {
      if (method === "HEAD") return makeResponse({ status: 405, contentType: "text/plain" });
      return makeResponse({ status: 200, body: buildHealthyHtml({ title: "Head Blocked Page That Works On GET Request", desc: "This page returns HTTP 405 for HEAD requests and HTTP 200 for GET requests to test broken link fallback logic.", url: "https://seo-demo.example/head-blocked", h1: "HeadBlocked" }) });
    },
    "https://seo-demo.example/missing": { status: 404, body: "nope" },
    "https://ext.example/dead": { status: 410, body: "gone" },
  });

  const out = await crawlSiteTechnicalSeo(
    {
      startUrls: ["https://seo-demo.example/"],
      maxPages: 10,
      maxDepth: 2,
      respectRobotsTxt: true,
      useSitemapSeeds: true,
      checkBrokenLinks: true,
      checkExternalLinks: true,
      crawlDelayMs: 0,
    },
    { fetchImpl, dnsLookup: PUBLIC_DNS },
  );

  // /secret/hidden must be blocked by robots.txt
  assert.equal(out.errors.some((e) => e.url === "https://seo-demo.example/secret/hidden" && e.status === "blocked_robots"), true);
  assert.equal(out.pageRecords.some((p) => p.url === "https://seo-demo.example/secret/hidden"), false);

  // Duplicate title & description detected on / and /about
  assert.equal(out.summaryRecord.duplicateTitles.length, 1);
  assert.equal(out.summaryRecord.duplicateDescriptions.length, 1);

  // Orphan detected
  assert.equal(out.summaryRecord.orphanPages.includes("https://seo-demo.example/orphan"), true);
  const orphanRec = out.pageRecords.find((p) => p.url === "https://seo-demo.example/orphan");
  assert.equal(orphanRec.issues.some((i) => i.code === "ORPHAN_PAGE"), true);

  // Broken links captured on home page: /missing (404) & https://ext.example/dead (410)
  const home = out.pageRecords.find((p) => p.url === "https://seo-demo.example/");
  assert.equal(home.links.broken.some((b) => b.url === "https://seo-demo.example/missing" && b.status === 404 && b.internal), true);
  assert.equal(home.links.broken.some((b) => b.url === "https://ext.example/dead" && b.status === 410 && !b.internal), true);
  assert.equal(home.links.redirected.some((r) => r.url === "https://seo-demo.example/old-redir" && r.status === 301), true);

  // Ensure external dead link was probed via HEAD
  assert.equal(calls.some((c) => c.url === "https://ext.example/dead" && c.method === "HEAD"), true);

  // Verify summary markdown digest
  assert.equal(out.summaryRecord.robotsTxtFound, true);
  assert.equal(out.summaryRecord.sitemapUrlsDiscovered, 2);
  assert.match(out.summaryRecord.tokenOptimizedMarkdown, /Technical SEO Summary/);
});

test("crawlSiteTechnicalSeo falls back to GET on HEAD 405 for un-crawled link targets", async () => {
  const { fetchImpl, calls } = makeMockSite({
    "https://seo-demo.example/": {
      body: buildHealthyHtml({
        title: "Root Page For Broken Link HEAD Fallback Check",
        desc: "Root page linking to an un-crawled endpoint that rejects HEAD with HTTP 405 and returns HTTP 200 on GET.",
        url: "https://seo-demo.example/",
        h1: "Root",
        links: `<a href="https://partner.example/resource">Partner</a>`,
      }),
    },
    "https://partner.example/resource": (_u, method) =>
      method === "HEAD"
        ? makeResponse({ status: 405, contentType: "text/plain" })
        : makeResponse({ status: 200, body: "ok", contentType: "text/plain" }),
  });

  const out = await crawlSiteTechnicalSeo(
    {
      startUrls: ["https://seo-demo.example/"],
      maxPages: 1,
      useSitemapSeeds: false,
      respectRobotsTxt: false,
      checkBrokenLinks: true,
      checkExternalLinks: true,
      crawlDelayMs: 0,
    },
    { fetchImpl, dnsLookup: PUBLIC_DNS },
  );

  assert.equal(out.summaryRecord.brokenLinksTotal, 0);
  const partnerMethods = calls.filter((c) => c.url === "https://partner.example/resource").map((c) => c.method);
  assert.deepEqual(partnerMethods, ["HEAD", "GET"]);
});

test("crawlSiteTechnicalSeo enforces maxPages and maxDepth limits", async () => {
  const { fetchImpl } = makeMockSite({
    "https://seo-demo.example/": { body: `<html><head><title>Page Zero Seed Root Document For Depth Tests</title></head><body><h1>0</h1><a href="/p1">1</a></body></html>` },
    "https://seo-demo.example/p1": { body: `<html><head><title>Page One Child Document For Depth Tests Here</title></head><body><h1>1</h1><a href="/p2">2</a></body></html>` },
    "https://seo-demo.example/p2": { body: `<html><head><title>Page Two Grandchild Document For Depth Tests</title></head><body><h1>2</h1><a href="/p3">3</a></body></html>` },
    "https://seo-demo.example/p3": { body: `<html><head><title>Page Three Too Deep Document Should Not Crawl</title></head><body><h1>3</h1></body></html>` },
  });

  const depthOut = await crawlSiteTechnicalSeo(
    { startUrls: ["https://seo-demo.example/"], maxPages: 10, maxDepth: 1, useSitemapSeeds: false, respectRobotsTxt: false, checkBrokenLinks: false, crawlDelayMs: 0 },
    { fetchImpl, dnsLookup: PUBLIC_DNS },
  );
  assert.deepEqual(depthOut.pageRecords.map((p) => p.url).sort(), [
    "https://seo-demo.example/",
    "https://seo-demo.example/p1",
  ]);

  const pageOut = await crawlSiteTechnicalSeo(
    { startUrls: ["https://seo-demo.example/"], maxPages: 2, maxDepth: 5, useSitemapSeeds: false, respectRobotsTxt: false, checkBrokenLinks: false, crawlDelayMs: 0 },
    { fetchImpl, dnsLookup: PUBLIC_DNS },
  );
  assert.equal(pageOut.pageRecords.length, 2);
});

test("crawlSiteTechnicalSeo rejects all-SSRF startUrls cleanly", async () => {
  await assert.rejects(
    () => crawlSiteTechnicalSeo({ startUrls: ["http://127.0.0.1/", "http://169.254.169.254/"] }, { dnsLookup: PUBLIC_DNS }),
    /No safe public HTTP\/HTTPS startUrls/,
  );
});

// ---------- 6. Honest PPE Billing & Apify REST Client ----------

test("runSeoCrawler charges only ok page-audit records, never site-summary or errors", async () => {
  const pushed = [];
  const charged = [];

  const mockCrawl = async () => ({
    pageRecords: [
      { recordType: "page-audit", url: "https://seo-demo.example/a", status: "ok" },
      { recordType: "page-audit", url: "https://seo-demo.example/b", status: "error" },
      { recordType: "page-audit", url: "https://seo-demo.example/c", status: "ok" },
    ],
    summaryRecord: { recordType: "site-summary", url: "https://seo-demo.example", status: "ok", seoScore: 88 },
    errors: [{ url: "https://seo-demo.example/b", status: "error" }],
    warnings: [],
  });

  const out = await runSeoCrawler(
    { startUrls: ["https://seo-demo.example/"] },
    {
      crawlSiteTechnicalSeo: mockCrawl,
      pushData: async (item) => pushed.push(item),
      charge: async (ev) => {
        charged.push(ev);
        return { eventChargeLimitReached: false };
      },
    },
  );

  assert.equal(out.chargedCount, 2);
  assert.equal(charged.length, 2);
  assert.equal(charged.every((c) => c.eventName === CHARGE_EVENT_NAME && c.count === 1), true);
  assert.equal(pushed.length, 4, "3 pages + 1 free site-summary");
  assert.equal(pushed[pushed.length - 1].recordType, "site-summary");
});

test("runSeoCrawler halts charging immediately on eventChargeLimitReached and still emits free site-summary", async () => {
  const pushed = [];
  let chargeCalls = 0;

  const mockCrawl = async () => ({
    pageRecords: [
      { recordType: "page-audit", url: "https://seo-demo.example/1", status: "ok" },
      { recordType: "page-audit", url: "https://seo-demo.example/2", status: "ok" },
      { recordType: "page-audit", url: "https://seo-demo.example/3", status: "ok" },
    ],
    summaryRecord: { recordType: "site-summary", url: "https://seo-demo.example", status: "ok", seoScore: 90 },
    errors: [],
    warnings: [],
  });

  const out = await runSeoCrawler(
    { startUrls: ["https://seo-demo.example/"] },
    {
      crawlSiteTechnicalSeo: mockCrawl,
      pushData: async (item) => pushed.push(item),
      charge: async () => {
        chargeCalls += 1;
        return { eventChargeLimitReached: chargeCalls === 1 };
      },
    },
  );

  assert.equal(out.limitReached, true);
  assert.equal(out.chargedCount, 1);
  assert.equal(pushed.length, 2, "1 charged page + 1 free site-summary");
});

test("createApifyRestClient sends Bearer auth and idempotency-key on charge calls", async () => {
  const recorded = [];
  const client = createApifyRestClient(
    {
      APIFY_API_BASE_URL: "https://api.apify.test/",
      APIFY_TOKEN: "tok_secret",
      APIFY_DEFAULT_KEY_VALUE_STORE_ID: "kvs_1",
      APIFY_DEFAULT_DATASET_ID: "ds_1",
      APIFY_ACTOR_RUN_ID: "run_1",
    },
    async (url, init = {}) => {
      recorded.push({ url, init });
      if (url.endsWith("/records/INPUT")) {
        return makeResponse({ status: 200, body: JSON.stringify({ startUrls: ["https://seo-demo.example/"] }), contentType: "application/json" });
      }
      if (url.endsWith("/items")) {
        return makeResponse({ status: 201, body: "{}", contentType: "application/json" });
      }
      if (url.endsWith("/charge")) {
        return makeResponse({ status: 200, body: JSON.stringify({ data: { eventChargeLimitReached: true, chargedCount: 1 } }), contentType: "application/json" });
      }
      return makeResponse({ status: 404 });
    },
  );

  assert.equal(client.isCloud, true);
  const input = await client.getInput();
  assert.deepEqual(input, { startUrls: ["https://seo-demo.example/"] });
  await client.pushData({ recordType: "page-audit" });
  const chargeRes = await client.charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
  assert.equal(chargeRes.eventChargeLimitReached, true);

  const chargeCall = recorded.find((r) => r.url.endsWith("/charge"));
  assert.equal(chargeCall.init.headers.Authorization, "Bearer tok_secret");
  assert.ok(chargeCall.init.headers["idempotency-key"]);
});

test("All .actor/*, mcp-manifest.json, and package.json schemas are valid and agree on PPE event name", () => {
  const files = [
    ".actor/actor.json",
    ".actor/input_schema.json",
    ".actor/dataset_schema.json",
    ".actor/pay_per_event.json",
    "mcp-manifest.json",
    "package.json",
  ];
  const parsed = {};
  for (const rel of files) {
    parsed[rel] = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, rel), "utf8"));
  }

  assert.equal(parsed["package.json"].name, parsed[".actor/actor.json"].name);
  assert.equal(parsed["package.json"].name, parsed["mcp-manifest.json"].name);
  assert.equal(parsed["package.json"].dependencies, undefined, "Must remain zero-dependency");

  const ppeNames = parsed[".actor/pay_per_event.json"].map((e) => Object.keys(e)[0]);
  assert.equal(ppeNames.includes(CHARGE_EVENT_NAME), true);
  const mcpNames = parsed["mcp-manifest.json"].pricing.events.map((e) => e.name);
  assert.equal(mcpNames.includes(CHARGE_EVENT_NAME), true);
  const pageEv = parsed["mcp-manifest.json"].pricing.events.find((e) => e.name === CHARGE_EVENT_NAME);
  assert.equal(pageEv.priceUsd, 0.01);
});

test("crawlSiteTechnicalSeo skips non-HTML resources and emits structured site-summary even with 0 HTML pages", async () => {
  const { fetchImpl } = makeMockSite({
    "https://seo-demo.example/doc": { contentType: "application/pdf", body: "%PDF-1.7" },
  });
  const out = await crawlSiteTechnicalSeo(
    { startUrls: ["https://seo-demo.example/doc"], respectRobotsTxt: false, useSitemapSeeds: false, crawlDelayMs: 0 },
    { fetchImpl, dnsLookup: PUBLIC_DNS },
  );
  assert.equal(out.pageRecords.length, 0);
  assert.equal(out.errors.length, 1);
  assert.equal(out.errors[0].status, "skipped_non_html");
  assert.equal(out.summaryRecord.status, "error");
});
