/**
 * Zero-dependency HTML technical SEO parser, JSON-LD validator, and 0-100 scorer.
 */

import { normalizeUrl, isSameSite } from "./url-utils.mjs";

const NAMED_ENTITIES = Object.freeze({
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  mdash: "—",
  ndash: "–",
  hellip: "…",
  copy: "©",
  reg: "®",
  trade: "™",
  lsquo: "'",
  rsquo: "'",
  ldquo: '"',
  rdquo: '"',
});

export function decodeHtmlEntities(input) {
  return String(input || "").replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, entity) => {
    const lower = entity.toLowerCase();
    if (lower.startsWith("#x")) {
      const code = Number.parseInt(lower.slice(2), 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    if (lower.startsWith("#")) {
      const code = Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, lower) ? NAMED_ENTITIES[lower] : match;
  });
}

function collapseWhitespace(str) {
  return String(str || "").replace(/\s+/g, " ").trim();
}

function stripTags(html) {
  return collapseWhitespace(decodeHtmlEntities(String(html || "").replace(/<[^>]+>/g, " ")));
}

/**
 * Parses HTML tag attributes into a lowercase-keyed map.
 * Supports double-quoted, single-quoted, unquoted, and boolean attributes.
 */
export function parseAttributes(attrString) {
  const attrs = {};
  const re = /([a-zA-Z_:][\w:.-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\`]+)))?/g;
  let m;
  while ((m = re.exec(String(attrString || ""))) !== null) {
    const key = m[1].toLowerCase();
    const rawVal = m[2] ?? m[3] ?? m[4] ?? "";
    if (!Object.prototype.hasOwnProperty.call(attrs, key)) {
      attrs[key] = decodeHtmlEntities(rawVal).trim();
    }
  }
  return attrs;
}

function isValidHreflangCode(code) {
  const val = String(code || "").trim().toLowerCase();
  if (val === "x-default") return true;
  // Simplified BCP-47: language (2-3 letters), optional script (4 letters), optional region (2 letters or 3 digits).
  return /^[a-z]{2,3}(?:-[a-z]{4})?(?:-(?:[a-z]{2}|\d{3}))?$/.test(val);
}

function extractJsonLdTypes(node, outSet) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) extractJsonLdTypes(item, outSet);
    return;
  }
  const t = node["@type"];
  if (typeof t === "string" && t.trim()) {
    outSet.add(t.trim());
  } else if (Array.isArray(t)) {
    for (const entry of t) {
      if (typeof entry === "string" && entry.trim()) outSet.add(entry.trim());
    }
  }
  if (Array.isArray(node["@graph"])) {
    for (const g of node["@graph"]) extractJsonLdTypes(g, outSet);
  }
}

function extractHeaderValue(headers, targetName) {
  if (!headers) return "";
  if (typeof headers.get === "function") return headers.get(targetName) || "";
  const lower = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return String(v ?? "");
  }
  return "";
}

function parseRobotsDirectives(rawParts) {
  const tokens = [];
  for (const raw of rawParts) {
    for (const part of String(raw || "").split(",")) {
      const token = part.trim().toLowerCase();
      if (token) {
        // Handle optional bot prefix such as "googlebot: noindex"
        const colonIdx = token.indexOf(":");
        tokens.push(colonIdx >= 0 ? token.slice(colonIdx + 1).trim() : token);
      }
    }
  }
  const unique = [...new Set(tokens.filter(Boolean))];
  const hasIndex = unique.includes("index") || unique.includes("all");
  const hasNoindex = unique.includes("noindex") || unique.includes("none");
  const hasFollow = unique.includes("follow") || unique.includes("all");
  const hasNofollow = unique.includes("nofollow") || unique.includes("none");
  const conflict = (hasIndex && hasNoindex) || (hasFollow && hasNofollow);
  return {
    raw: unique.join(", "),
    directives: unique,
    noindex: hasNoindex,
    nofollow: hasNofollow,
    conflict,
  };
}

function parseJsonLdBlocks(htmlNoComments) {
  const blocks = [];
  const errors = [];
  const typesSet = new Set();
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  let idx = 0;
  while ((m = re.exec(htmlNoComments)) !== null) {
    const attrs = parseAttributes(m[1]);
    const typeVal = (attrs.type || "").split(";")[0].trim().toLowerCase();
    if (typeVal !== "application/ld+json") continue;
    idx += 1;
    const raw = String(m[2] || "").trim();
    if (!raw) {
      errors.push({ index: idx, message: "Empty JSON-LD script block" });
      blocks.push({ index: idx, valid: false, types: [], hasContext: false });
      continue;
    }
    try {
      const parsed = JSON.parse(raw);
      const localTypes = new Set();
      extractJsonLdTypes(parsed, localTypes);
      for (const t of localTypes) typesSet.add(t);
      const hasContext = Array.isArray(parsed)
        ? parsed.some((item) => Boolean(item && typeof item === "object" && item["@context"]))
        : Boolean(parsed && typeof parsed === "object" && parsed["@context"]);
      const blockErrors = [];
      if (!hasContext) blockErrors.push("Missing @context");
      if (localTypes.size === 0) blockErrors.push("Missing @type");
      if (blockErrors.length > 0) {
        errors.push({ index: idx, message: blockErrors.join("; ") });
      }
      blocks.push({
        index: idx,
        valid: blockErrors.length === 0,
        types: [...localTypes],
        hasContext,
      });
    } catch (err) {
      errors.push({ index: idx, message: `Invalid JSON: ${err?.message || err}` });
      blocks.push({ index: idx, valid: false, types: [], hasContext: false });
    }
  }

  return {
    blockCount: blocks.length,
    validCount: blocks.filter((b) => b.valid).length,
    invalidCount: blocks.filter((b) => !b.valid).length,
    types: [...typesSet],
    errors,
    blocks,
  };
}

function getGrade(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

/**
 * Evaluates a parsed page audit object and assigns `seoScore` (0-100), `grade`,
 * `issues[]`, and `recommendations[]`.
 */
export function computePageSeoScore(page) {
  let score = 100;
  const issues = [];
  const recs = new Set();

  const addIssue = (code, severity, penalty, message, recommendation) => {
    score -= penalty;
    issues.push({ code, severity, message });
    if (recommendation) recs.add(recommendation);
  };

  if (page.httpStatus >= 400) {
    addIssue("HTTP_ERROR", "critical", 60, `Page returned HTTP ${page.httpStatus}`, "Fix server route or redirect removed pages with HTTP 301.");
  }

  if (!page.htmlLang) {
    addIssue("MISSING_HTML_LANG", "low", 3, "Missing lang attribute on <html>", "Add a valid BCP-47 lang attribute (e.g. <html lang=\"en\">).");
  }

  // Title
  if (page.title.count === 0) {
    addIssue("MISSING_TITLE", "critical", 18, "Missing <title> tag", "Add a unique, descriptive <title> between 30 and 60 characters.");
  } else {
    if (page.title.count > 1) {
      addIssue("MULTIPLE_TITLES", "medium", 8, `Found ${page.title.count} <title> tags`, "Keep exactly one <title> element in <head>.");
    }
    if (page.title.length < 30) {
      addIssue("TITLE_TOO_SHORT", "medium", 6, `Title length is ${page.title.length} chars (< 30)`, "Expand <title> to 30-60 characters with primary keywords.");
    } else if (page.title.length > 60) {
      addIssue("TITLE_TOO_LONG", "low", 4, `Title length is ${page.title.length} chars (> 60)`, "Shorten <title> to <= 60 characters to avoid SERP truncation.");
    }
  }

  // Meta description
  if (page.metaDescription.count === 0) {
    addIssue("MISSING_META_DESCRIPTION", "high", 12, "Missing meta description", "Add a unique <meta name=\"description\"> between 70 and 160 characters.");
  } else {
    if (page.metaDescription.count > 1) {
      addIssue("MULTIPLE_META_DESCRIPTIONS", "medium", 5, `Found ${page.metaDescription.count} meta descriptions`, "Keep a single meta description tag.");
    }
    if (page.metaDescription.length < 70) {
      addIssue("META_DESCRIPTION_TOO_SHORT", "low", 4, `Meta description length is ${page.metaDescription.length} chars (< 70)`, "Expand meta description to 70-160 characters.");
    } else if (page.metaDescription.length > 160) {
      addIssue("META_DESCRIPTION_TOO_LONG", "low", 3, `Meta description length is ${page.metaDescription.length} chars (> 160)`, "Trim meta description to <= 160 characters.");
    }
  }

  // Viewport
  if (!page.viewport.present) {
    addIssue("MISSING_VIEWPORT", "medium", 6, "Missing <meta name=\"viewport\">", "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">.");
  }

  // Meta robots
  if (page.robotsMeta.conflict) {
    addIssue("ROBOTS_META_CONFLICT", "high", 12, `Conflicting robots directives: ${page.robotsMeta.raw}`, "Remove contradictory index/noindex or follow/nofollow directives.");
  }
  if (page.robotsMeta.noindex && page.canonical.href && !page.canonical.matchesUrl) {
    addIssue("NOINDEX_CANONICAL_CONFLICT", "high", 10, "Page is marked noindex while pointing canonical to another URL", "Avoid combining noindex with a cross-page canonical tag.");
  }

  // Canonical
  if (page.canonical.count === 0) {
    addIssue("MISSING_CANONICAL", "medium", 8, "Missing rel=\"canonical\" link tag", "Add a self-referencing <link rel=\"canonical\" href=\"...\">.");
  } else {
    if (page.canonical.count > 1) {
      addIssue("MULTIPLE_CANONICALS", "high", 10, `Found ${page.canonical.count} canonical link tags`, "Output exactly one canonical URL per page.");
    }
    if (page.canonical.protocolDowngrade) {
      addIssue("CANONICAL_PROTOCOL_DOWNGRADE", "high", 10, "HTTPS page specifies HTTP canonical URL", "Update canonical URL to HTTPS.");
    }
    if (page.canonical.href && !page.canonical.matchesUrl && page.canonical.crossOrigin) {
      addIssue("CANONICAL_CROSS_ORIGIN", "info", 0, `Canonical points to another origin: ${page.canonical.href}`, "Confirm cross-domain canonical is intentional.");
    }
  }

  // Hreflang
  if (page.hreflang.length > 0) {
    const invalidLangs = page.hreflang.filter((h) => !h.validLang);
    if (invalidLangs.length > 0) {
      addIssue("INVALID_HREFLANG", "medium", 6, `Invalid hreflang code(s): ${invalidLangs.map((x) => x.lang).join(", ")}`, "Use valid BCP-47 language-region codes or x-default.");
    }
    const dupLangs = page.hreflang.filter((h) => h.duplicate);
    if (dupLangs.length > 0) {
      addIssue("DUPLICATE_HREFLANG", "medium", 5, `Duplicate hreflang tag(s): ${[...new Set(dupLangs.map((x) => x.lang))].join(", ")}`, "Keep one hreflang alternate entry per language.");
    }
    if (!page.hreflang.some((h) => h.selfReferenced)) {
      addIssue("HREFLANG_MISSING_SELF", "low", 3, "Hreflang cluster does not include a self-referencing link for this URL", "Include a self-referencing hreflang link matching the page URL.");
    }
  }

  // Headings
  if (page.headings.counts.h1 === 0) {
    addIssue("MISSING_H1", "high", 10, "Missing <h1> heading", "Add exactly one descriptive <h1> heading summarizing the page topic.");
  } else if (page.headings.counts.h1 > 1) {
    addIssue("MULTIPLE_H1", "low", 4, `Found ${page.headings.counts.h1} <h1> headings`, "Prefer a single primary <h1> per page.");
  }
  if (page.headings.emptyH1Count > 0) {
    addIssue("EMPTY_H1", "medium", 5, `Found ${page.headings.emptyH1Count} empty <h1> heading(s)`, "Populate empty <h1> elements with descriptive text.");
  }
  if (page.headings.skippedLevels.length > 0) {
    addIssue("HEADING_LEVEL_SKIP", "low", 2, `Skipped heading levels: ${page.headings.skippedLevels.join(", ")}`, "Follow sequential heading hierarchy (H1 -> H2 -> H3).");
  }

  // Images
  if (page.images.missingAlt > 0) {
    const penalty = Math.min(8, page.images.missingAlt * 2);
    addIssue("IMAGE_MISSING_ALT", "medium", penalty, `${page.images.missingAlt} image(s) missing alt attribute`, "Add descriptive alt text to content images (or alt=\"\" for purely decorative images).");
  }

  // Social metadata
  if (!page.social.openGraph.complete) {
    addIssue("INCOMPLETE_OPENGRAPH", "low", 4, `Missing OpenGraph tag(s): ${page.social.openGraph.missing.join(", ")}`, "Add og:title, og:description, og:image, and og:url for rich link previews.");
  }
  if (!page.social.twitter.complete) {
    addIssue("INCOMPLETE_TWITTER_CARD", "low", 2, `Missing Twitter Card tag(s): ${page.social.twitter.missing.join(", ")}`, "Add twitter:card, twitter:title, and twitter:description tags.");
  }

  // Structured data JSON-LD
  if (page.jsonLd.blockCount === 0) {
    addIssue("MISSING_JSON_LD", "info", 0, "No JSON-LD structured data found", "Consider adding Schema.org JSON-LD (e.g. Article, Product, Organization, FAQPage).");
  } else if (page.jsonLd.invalidCount > 0) {
    addIssue("INVALID_JSON_LD", "high", 10, `${page.jsonLd.invalidCount} invalid JSON-LD block(s)`, "Fix JSON syntax errors and ensure @context and @type are present.");
  }

  // Content depth (skip for noindex pages)
  if (!page.robotsMeta.noindex && page.wordCount < 300) {
    addIssue("THIN_CONTENT", "low", 4, `Low visible word count (${page.wordCount} words < 300)`, "Add substantive, unique body content if this page targets organic search.");
  }

  // Cross-page duplicate metadata flags (attached by crawler)
  if (page.duplicateTitleOf && page.duplicateTitleOf.length > 0) {
    addIssue("DUPLICATE_TITLE", "medium", 8, `Title duplicated on ${page.duplicateTitleOf.length} other page(s)`, "Write a unique <title> for each indexable URL.");
  }
  if (page.duplicateDescriptionOf && page.duplicateDescriptionOf.length > 0) {
    addIssue("DUPLICATE_META_DESCRIPTION", "low", 5, `Meta description duplicated on ${page.duplicateDescriptionOf.length} other page(s)`, "Write a unique meta description for each indexable URL.");
  }

  // Orphan page flag (attached by crawler)
  if (page.isOrphan) {
    addIssue("ORPHAN_PAGE", "medium", 6, "Page has zero internal inlinks from crawled pages", "Link to this page from navigation, hubs, or related content.");
  }

  // Broken links (attached by crawler)
  const brokenInternal = (page.links?.broken || []).filter((b) => b.internal);
  const brokenExternal = (page.links?.broken || []).filter((b) => !b.internal);
  if (brokenInternal.length > 0) {
    addIssue("BROKEN_INTERNAL_LINK", "high", Math.min(18, brokenInternal.length * 6), `${brokenInternal.length} broken internal link(s)`, "Fix or remove broken internal href targets.");
  }
  if (brokenExternal.length > 0) {
    addIssue("BROKEN_EXTERNAL_LINK", "medium", Math.min(10, brokenExternal.length * 3), `${brokenExternal.length} broken external link(s)`, "Update or remove dead outbound links.");
  }

  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  page.seoScore = clamped;
  page.grade = getGrade(clamped);
  page.issues = issues;
  page.recommendations = [...recs];
  return page;
}

export function buildPageMarkdownDigest(page) {
  const issueCodes = page.issues.filter((i) => i.severity !== "info").map((i) => i.code);
  const ldSummary = page.jsonLd.blockCount === 0
    ? "none"
    : `${page.jsonLd.validCount}/${page.jsonLd.blockCount} valid (${page.jsonLd.types.join(",") || "untyped"})`;
  return `**${page.url}** | Score: \`${page.seoScore}/100 (${page.grade})\` | HTTP ${page.httpStatus} | Title: ${page.title.length}c | Desc: ${page.metaDescription.length}c | H1: ${page.headings.counts.h1} | JSON-LD: ${ldSummary} | Broken: ${page.links.broken.length} | Issues: ${issueCodes.length > 0 ? issueCodes.join(", ") : "none"}`;
}

/**
 * Parses raw HTML and HTTP response metadata into a structured technical SEO audit object.
 */
export function parsePageSeo({ url, html, httpStatus = 200, headers = null, depth = 0, redirectChain = [], durationMs = 0, includeSubdomains = false }) {
  const normUrl = normalizeUrl(url) || String(url);
  const rawHtml = String(html || "");
  const htmlNoComments = rawHtml.replace(/<!--[\s\S]*?-->/g, "");

  // 1. Extract JSON-LD before removing script tags
  const jsonLd = parseJsonLdBlocks(htmlNoComments);

  // 2. Remove non-rendered executable/style containers for clean DOM regex extraction
  const stripped = htmlNoComments
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<template\b[^>]*>[\s\S]*?<\/template>/gi, " ");

  // 3. <html lang="...">
  const htmlTagMatch = stripped.match(/<html\b([^>]*)>/i);
  const htmlAttrs = htmlTagMatch ? parseAttributes(htmlTagMatch[1]) : {};
  const htmlLang = htmlAttrs.lang || null;

  // 4. <title>
  const titles = [];
  const titleRe = /<title\b[^>]*>([\s\S]*?)<\/title>/gi;
  let tm;
  while ((tm = titleRe.exec(stripped)) !== null) {
    titles.push(collapseWhitespace(decodeHtmlEntities(tm[1])));
  }
  const titleText = titles[0] || "";
  const titleStatus = titles.length === 0
    ? "missing"
    : titles.length > 1
      ? "multiple"
      : titleText.length < 30
        ? "too_short"
        : titleText.length > 60
          ? "too_long"
          : "optimal";

  // 5. <meta> tags (description, viewport, robots, googlebot, OpenGraph, Twitter Card)
  const descriptions = [];
  const robotsRawParts = [];
  let viewportContent = "";
  const og = {};
  const twitter = {};

  const metaRe = /<meta\b([^>]*?)\/?>/gi;
  let mm;
  while ((mm = metaRe.exec(stripped)) !== null) {
    const attrs = parseAttributes(mm[1]);
    const name = (attrs.name || "").toLowerCase();
    const property = (attrs.property || "").toLowerCase();
    const content = attrs.content || "";

    if (name === "description") descriptions.push(collapseWhitespace(content));
    if (name === "viewport" && !viewportContent) viewportContent = content;
    if (name === "robots" || name === "googlebot") robotsRawParts.push(content);

    if (property.startsWith("og:")) {
      const k = property.slice(3);
      if (k && !og[k]) og[k] = content;
    }
    if (name.startsWith("twitter:") || property.startsWith("twitter:")) {
      const k = (name.startsWith("twitter:") ? name : property).slice(8);
      if (k && !twitter[k]) twitter[k] = content;
    }
  }

  const xRobotsHeader = extractHeaderValue(headers, "x-robots-tag");
  if (xRobotsHeader) robotsRawParts.push(xRobotsHeader);
  const robotsMeta = parseRobotsDirectives(robotsRawParts);

  const descText = descriptions[0] || "";
  const descStatus = descriptions.length === 0
    ? "missing"
    : descriptions.length > 1
      ? "multiple"
      : descText.length < 70
        ? "too_short"
        : descText.length > 160
          ? "too_long"
          : "optimal";

  // 6. <link> tags (canonical, hreflang)
  const canonicals = [];
  const hreflangEntries = [];
  const linkRe = /<link\b([^>]*?)\/?>/gi;
  let lm;
  while ((lm = linkRe.exec(stripped)) !== null) {
    const attrs = parseAttributes(lm[1]);
    const relTokens = (attrs.rel || "").toLowerCase().split(/\s+/).filter(Boolean);
    if (relTokens.includes("canonical") && attrs.href) {
      canonicals.push(attrs.href);
    }
    if (relTokens.includes("alternate") && attrs.hreflang && attrs.href) {
      const lang = attrs.hreflang.trim().toLowerCase();
      const resolvedHref = normalizeUrl(attrs.href, normUrl);
      hreflangEntries.push({
        lang,
        href: resolvedHref || attrs.href,
        validLang: isValidHreflangCode(lang),
        selfReferenced: Boolean(resolvedHref && resolvedHref === normUrl),
        duplicate: false,
      });
    }
  }

  const langCounts = new Map();
  for (const h of hreflangEntries) langCounts.set(h.lang, (langCounts.get(h.lang) || 0) + 1);
  for (const h of hreflangEntries) {
    if ((langCounts.get(h.lang) || 0) > 1) h.duplicate = true;
  }

  const firstCanonicalRaw = canonicals[0] || null;
  const resolvedCanonical = firstCanonicalRaw ? normalizeUrl(firstCanonicalRaw, normUrl) : null;
  let canonicalProtocolDowngrade = false;
  let canonicalCrossOrigin = false;
  if (resolvedCanonical) {
    try {
      const pageU = new URL(normUrl);
      const canonU = new URL(resolvedCanonical);
      canonicalProtocolDowngrade = pageU.protocol === "https:" && canonU.protocol === "http:";
      canonicalCrossOrigin = pageU.origin !== canonU.origin;
    } catch {
      // ignore invalid URL
    }
  }

  // 7. Headings H1-H6
  const headingCounts = { h1: 0, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0 };
  const h1Texts = [];
  let emptyH1Count = 0;
  const skippedLevels = new Set();
  let prevLevel = 0;
  const headingRe = /<(h[1-6])\b[^>]*>([\s\S]*?)<\/\1>/gi;
  let hm;
  while ((hm = headingRe.exec(stripped)) !== null) {
    const tag = hm[1].toLowerCase();
    const level = Number(tag[1]);
    const text = stripTags(hm[2]);
    headingCounts[tag] += 1;
    if (level === 1) {
      if (text) h1Texts.push(text);
      else emptyH1Count += 1;
    }
    if (prevLevel > 0 && level > prevLevel + 1) {
      skippedLevels.add(`h${prevLevel}->h${level}`);
    }
    prevLevel = level;
  }

  // 8. Images
  let imgTotal = 0;
  let imgMissingAlt = 0;
  let imgEmptyAlt = 0;
  let imgMissingDimensions = 0;
  const imgRe = /<img\b([^>]*?)\/?>/gi;
  let im;
  while ((im = imgRe.exec(stripped)) !== null) {
    imgTotal += 1;
    const attrs = parseAttributes(im[1]);
    if (!Object.prototype.hasOwnProperty.call(attrs, "alt")) {
      imgMissingAlt += 1;
    } else if (attrs.alt === "") {
      imgEmptyAlt += 1;
    }
    if (!attrs.width || !attrs.height) {
      imgMissingDimensions += 1;
    }
  }

  // 9. Links
  const internalLinks = [];
  const externalLinks = [];
  let nofollowCount = 0;
  let emptyAnchorCount = 0;
  let skippedLinkCount = 0;
  const seenInternal = new Set();
  const seenExternal = new Set();
  const anchorRe = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  let am;
  while ((am = anchorRe.exec(stripped)) !== null) {
    const attrs = parseAttributes(am[1]);
    if (!Object.prototype.hasOwnProperty.call(attrs, "href") || !attrs.href) continue;
    const resolved = normalizeUrl(attrs.href, normUrl);
    if (!resolved) {
      skippedLinkCount += 1;
      continue;
    }
    const relTokens = (attrs.rel || "").toLowerCase().split(/\s+/).filter(Boolean);
    const isNofollow = relTokens.includes("nofollow") || relTokens.includes("sponsored") || relTokens.includes("ugc");
    if (isNofollow) nofollowCount += 1;
    const anchorText = stripTags(am[2]);
    if (!anchorText && !/<img\b/i.test(am[2])) emptyAnchorCount += 1;

    const internal = isSameSite(resolved, normUrl, { includeSubdomains });
    if (internal) {
      if (!seenInternal.has(resolved)) {
        seenInternal.add(resolved);
        internalLinks.push({ url: resolved, anchorText: anchorText.slice(0, 120), nofollow: isNofollow });
      }
    } else {
      if (!seenExternal.has(resolved)) {
        seenExternal.add(resolved);
        externalLinks.push({ url: resolved, anchorText: anchorText.slice(0, 120), nofollow: isNofollow });
      }
    }
  }

  // 10. OpenGraph & Twitter completeness
  const requiredOg = ["title", "description", "image", "url"];
  const missingOg = requiredOg.filter((k) => !og[k]);
  const requiredTwitter = ["card", "title", "description"];
  const missingTwitter = requiredTwitter.filter((k) => !twitter[k]);

  // 11. Word count from body visible text
  const bodyMatch = stripped.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  const bodyText = stripTags(bodyMatch ? bodyMatch[1] : stripped);
  const wordCount = bodyText ? bodyText.split(/\s+/).filter((w) => /[a-z0-9]/i.test(w)).length : 0;

  const page = {
    recordType: "page-audit",
    url: normUrl,
    status: "ok",
    httpStatus,
    depth,
    durationMs,
    redirectCount: redirectChain.length,
    redirectChain,
    htmlLang,
    wordCount,
    title: {
      text: titleText,
      length: titleText.length,
      count: titles.length,
      status: titleStatus,
    },
    metaDescription: {
      text: descText,
      length: descText.length,
      count: descriptions.length,
      status: descStatus,
    },
    viewport: {
      present: Boolean(viewportContent),
      content: viewportContent || null,
    },
    canonical: {
      href: resolvedCanonical || firstCanonicalRaw,
      count: canonicals.length,
      matchesUrl: Boolean(resolvedCanonical && resolvedCanonical === normUrl),
      protocolDowngrade: canonicalProtocolDowngrade,
      crossOrigin: canonicalCrossOrigin,
    },
    robotsMeta,
    hreflang: hreflangEntries,
    headings: {
      counts: headingCounts,
      h1Texts,
      emptyH1Count,
      skippedLevels: [...skippedLevels],
    },
    images: {
      total: imgTotal,
      missingAlt: imgMissingAlt,
      emptyAlt: imgEmptyAlt,
      missingDimensions: imgMissingDimensions,
    },
    social: {
      openGraph: {
        ...og,
        complete: missingOg.length === 0,
        missing: missingOg,
      },
      twitter: {
        ...twitter,
        complete: missingTwitter.length === 0,
        missing: missingTwitter,
      },
    },
    jsonLd,
    links: {
      internalCount: internalLinks.length,
      externalCount: externalLinks.length,
      nofollowCount,
      emptyAnchorCount,
      skippedCount: skippedLinkCount,
      internal: internalLinks,
      external: externalLinks,
      broken: [],
      redirected: [],
    },
    inlinkCount: 0,
    isOrphan: false,
    duplicateTitleOf: [],
    duplicateDescriptionOf: [],
    seoScore: 100,
    grade: "A",
    issues: [],
    recommendations: [],
    tokenOptimizedMarkdown: "",
  };

  return computePageSeoScore(page);
}
