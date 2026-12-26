# MCP Technical SEO Crawler, Schema Validator & Broken Link Auditor

**Zero-browser, zero-dependency** Apify Actor & MCP tool built for AI marketing agents, SEO automation workflows, and web engineering teams. Runs on pure Node.js 20+ ESM with instant cold starts and near-zero compute overhead.

## What It Does

1. **Polite BFS Site Crawler (`robots.txt` + `sitemap.xml`)**
   - Parses `robots.txt` (`User-agent`, `Allow`/`Disallow` longest-match precedence, wildcards `*` and `$`, `Crawl-delay`, `Sitemap:` directives).
   - Discovers URLs from `<urlset>` and nested `<sitemapindex>` files to catch orphan pages.
   - Normalizes URLs (strips `#hash`, default ports, `utm_*`, `fbclid`, `gclid`, and sorts query params).
   - Enforces concurrency caps, per-host rate limiting, timeouts, and strict **SSRF protection** (blocks private/loopback/link-local/metadata IPs, obfuscated IPv4 literals, private IPv6 ranges, DNS rebinding, and unsafe redirects).

2. **Full On-Page Technical SEO Audit**
   - `<html lang>`, `<title>` (30–60 chars optimal, uniqueness, multiple tags)
   - `<meta name="description">` (70–160 chars optimal, uniqueness)
   - `<meta name="viewport">` mobile readiness
   - `<meta name="robots">` / `X-Robots-Tag` (`noindex`/`nofollow` and conflicting directive detection)
   - `<link rel="canonical">` (self-referencing vs cross-page, multiple canonicals, HTTPS → HTTP downgrade)
   - `<link rel="alternate" hreflang="...">` (BCP-47 validation, duplicates, self-reference check)
   - Heading hierarchy (`H1` uniqueness, empty `H1`, skipped levels e.g. `H1 -> H3`)
   - Image audit (missing `alt` vs decorative `alt=""`, missing `width`/`height`)
   - **OpenGraph** & **Twitter Card** completeness
   - **JSON-LD (`application/ld+json`)** syntax & `@context`/`@type` validator (supports `@graph`)
   - Thin content word count check (`< 300` words on indexable pages)

3. **Broken Link & Redirect Chain Checker**
   - Checks unique internal links (and optional external links) with `HEAD`, falling back automatically to `GET` on `400`/`403`/`405`/`501`.
   - Captures `4xx`/`5xx` broken targets and multi-hop redirect chains.

4. **Site-Wide Summary & `0–100` SEO Score (`A–F`)**
   - Flags cross-page **duplicate `<title>`**, **duplicate meta descriptions**, and **orphan pages**.
   - Emits compact `tokenOptimizedMarkdown` digests ready for LLM / MCP context windows.

## Pricing (Pay-Per-Event)

| Event | Price | Notes |
| --- | --- | --- |
| `actor-start` | `$0.001` | Flat runtime initialization fee |
| `page-audited` | `$0.01` | Charged once per successfully audited HTML page (`status === "ok"`). The `site-summary` record, SSRF blocks, robots skips, and network errors are **free**. |

## Quick Input Example

```json
{
  "startUrls": ["https://example.com/"],
  "maxPages": 25,
  "maxDepth": 3,
  "respectRobotsTxt": true,
  "useSitemapSeeds": true,
  "checkBrokenLinks": true,
  "checkExternalLinks": false,
  "includeMarkdownSummary": true
}
```

## MCP Tool Schema

- Tool name: `audit_site_technical_seo` (see [mcp-manifest.json](./mcp-manifest.json))

## Local Development & Verification

```bash
npm run check
npm test
npm run local -- --input='{"startUrls":["https://example.com/"],"maxPages":5}'
```

## License

MIT — © 2026 AideaFuture
