/**
 * URL normalization, tracking-parameter stripping, same-site matching, and asset filtering.
 */

const DEFAULT_TRACKING_PARAMS = new Set([
  "fbclid",
  "gclid",
  "dclid",
  "msclkid",
  "mc_cid",
  "mc_eid",
  "yclid",
  "twclid",
  "_ga",
  "_gl",
  "_hsenc",
  "_hsmi",
  "igshid",
  "ref_src",
  "ref_url",
  "spm",
]);

const NON_HTML_EXTENSIONS = new Set([
  "jpg", "jpeg", "png", "gif", "webp", "avif", "svg", "ico", "bmp", "tif", "tiff",
  "mp4", "webm", "mov", "avi", "mkv", "mp3", "wav", "ogg", "m4a", "flac",
  "pdf", "zip", "tar", "gz", "bz2", "7z", "rar", "dmg", "exe", "msi",
  "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv",
  "css", "js", "mjs", "cjs", "map", "json", "xml", "rss", "atom", "txt",
  "woff", "woff2", "ttf", "otf", "eot", "wasm",
]);

const MULTI_PART_TLDS = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.au", "net.au", "org.au",
  "co.jp", "ne.jp", "or.jp",
  "co.nz", "co.za", "com.br", "com.mx", "com.sg", "com.hk", "co.in", "co.kr",
]);

export function getRegistrableDomain(hostname) {
  const clean = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function isTrackingParam(name) {
  const lower = String(name || "").toLowerCase();
  return lower.startsWith("utm_") || DEFAULT_TRACKING_PARAMS.has(lower);
}

/**
 * Resolves and normalizes an HTTP/HTTPS URL:
 * - Returns null for non-HTTP(S) schemes (`mailto:`, `tel:`, `javascript:`, `data:`, etc.)
 * - Strips `#fragment`, default ports, tracking query params
 * - Sorts remaining query params deterministically
 * - Collapses redundant trailing slash on non-root paths when `stripTrailingSlash !== false`
 */
export function normalizeUrl(rawUrl, baseUrl = undefined, options = {}) {
  if (rawUrl === null || rawUrl === undefined) return null;
  const trimmed = String(rawUrl).trim();
  if (!trimmed || trimmed.startsWith("#")) return null;

  let parsed;
  try {
    parsed = baseUrl ? new URL(trimmed, baseUrl) : new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  parsed.protocol = parsed.protocol.toLowerCase();
  parsed.hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (
    (parsed.protocol === "http:" && parsed.port === "80") ||
    (parsed.protocol === "https:" && parsed.port === "443")
  ) {
    parsed.port = "";
  }
  parsed.hash = "";

  if (options.stripTrackingParams !== false && parsed.search) {
    const entries = [];
    for (const [k, v] of parsed.searchParams.entries()) {
      if (!isTrackingParam(k)) {
        entries.push([k, v]);
      }
    }
    entries.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
    const rebuilt = new URLSearchParams();
    for (const [k, v] of entries) rebuilt.append(k, v);
    const qs = rebuilt.toString();
    parsed.search = qs ? `?${qs}` : "";
  }

  if (options.stripTrailingSlash !== false && parsed.pathname.length > 1 && parsed.pathname.endsWith("/")) {
    parsed.pathname = parsed.pathname.replace(/\/+$/, "") || "/";
  }

  return parsed.href;
}

export function isSameSite(urlA, urlB, options = {}) {
  let a;
  let b;
  try {
    a = new URL(urlA);
    b = new URL(urlB);
  } catch {
    return false;
  }
  const hostA = a.hostname.toLowerCase().replace(/\.$/, "");
  const hostB = b.hostname.toLowerCase().replace(/\.$/, "");
  if (hostA === hostB) return true;
  if (options.includeSubdomains) {
    return getRegistrableDomain(hostA) === getRegistrableDomain(hostB);
  }
  return false;
}

export function isLikelyAssetUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const pathname = parsed.pathname.toLowerCase();
    const lastDot = pathname.lastIndexOf(".");
    const lastSlash = pathname.lastIndexOf("/");
    if (lastDot <= lastSlash) return false;
    const ext = pathname.slice(lastDot + 1);
    return NON_HTML_EXTENSIONS.has(ext);
  } catch {
    return false;
  }
}

export function isHtmlContentType(contentType) {
  if (!contentType) return true; // allow fallback sniffing when header omitted
  const mime = String(contentType).split(";")[0].trim().toLowerCase();
  return mime === "text/html" || mime === "application/xhtml+xml";
}
