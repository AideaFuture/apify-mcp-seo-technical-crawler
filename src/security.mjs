/**
 * Strict SSRF guard, per-host rate limiter, and bounded redirect-safe HTTP client.
 * Zero external dependencies (Node.js 20+ built-ins only).
 */

import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".localdomain",
];

export class SsrfBlockedError extends Error {
  constructor(message, target) {
    super(message);
    this.name = "SsrfBlockedError";
    this.code = "SSRF_BLOCKED";
    this.target = target;
  }
}

export class HttpTimeoutError extends Error {
  constructor(message) {
    super(message);
    this.name = "HttpTimeoutError";
    this.code = "TIMEOUT";
  }
}

function parseIpv4Part(part) {
  if (/^0x[0-9a-f]+$/i.test(part)) return Number.parseInt(part, 16);
  if (/^0[0-7]+$/.test(part)) return Number.parseInt(part, 8);
  if (/^\d+$/.test(part)) return Number.parseInt(part, 10);
  return NaN;
}

/**
 * Parses standard and obfuscated IPv4 literals (decimal, octal, hex, shorthand)
 * into a 32-bit unsigned integer, or returns null if hostname is not an IPv4 literal.
 */
export function parseIpv4Literal(hostname) {
  const host = String(hostname || "").trim();
  if (!host || net.isIPv6(host)) return null;
  if (!/^[0-9a-fx.]+$/i.test(host)) return null;

  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4) return null;

  const nums = parts.map(parseIpv4Part);
  if (nums.some((n) => !Number.isFinite(n) || n < 0)) return null;

  if (nums.length === 1) {
    return nums[0] <= 0xffffffff ? nums[0] >>> 0 : null;
  }
  if (nums.length === 2) {
    if (nums[0] > 0xff || nums[1] > 0xffffff) return null;
    return ((nums[0] << 24) | nums[1]) >>> 0;
  }
  if (nums.length === 3) {
    if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff) return null;
    return ((nums[0] << 24) | (nums[1] << 16) | nums[2]) >>> 0;
  }
  if (nums.some((n) => n > 0xff)) return null;
  return (((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0);
}

export function isPrivateIpv4Int(ipInt) {
  const a = (ipInt >>> 24) & 0xff;
  const b = (ipInt >>> 16) & 0xff;
  const c = (ipInt >>> 8) & 0xff;

  if (a === 0) return true; // 0.0.0.0/8 ("this host")
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

function expandIpv6(rawIp) {
  const ip = rawIp.split("%")[0].toLowerCase();
  const hasMappedDot = ip.includes(".");
  let working = ip;
  let tailIpv4 = null;

  if (hasMappedDot) {
    const lastColon = working.lastIndexOf(":");
    if (lastColon === -1) return null;
    const v4Part = working.slice(lastColon + 1);
    const v4Int = parseIpv4Literal(v4Part);
    if (v4Int === null) return null;
    tailIpv4 = [(v4Int >>> 16) & 0xffff, v4Int & 0xffff];
    working = `${working.slice(0, lastColon)}:0:0`;
  }

  const sides = working.split("::");
  if (sides.length > 2) return null;

  const parseGroups = (seg) => {
    if (!seg) return [];
    const tokens = seg.split(":");
    const vals = [];
    for (const t of tokens) {
      if (!/^[0-9a-f]{1,4}$/i.test(t)) return null;
      vals.push(Number.parseInt(t, 16));
    }
    return vals;
  };

  const left = parseGroups(sides[0]);
  if (!left) return null;

  let groups;
  if (sides.length === 2) {
    const right = parseGroups(sides[1]);
    if (!right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }

  if (tailIpv4) {
    groups[6] = tailIpv4[0];
    groups[7] = tailIpv4[1];
  }
  return groups;
}

export function isPrivateIp(ipRaw) {
  const ip = String(ipRaw || "").trim().replace(/^\[|\]$/g, "");
  const v4Int = parseIpv4Literal(ip);
  if (v4Int !== null) return isPrivateIpv4Int(v4Int);

  const v6 = expandIpv6(ip);
  if (!v6) return true; // fail closed on unparseable literal

  const isAllZero = v6.slice(0, 7).every((g) => g === 0);
  if (isAllZero && (v6[7] === 0 || v6[7] === 1)) return true; // :: and ::1

  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (v6.slice(0, 5).every((g) => g === 0) && v6[5] === 0xffff) {
    const mappedV4 = (((v6[6] << 16) | v6[7]) >>> 0);
    return isPrivateIpv4Int(mappedV4);
  }
  // ::/96 deprecated IPv4-compatible IPv6
  if (v6.slice(0, 6).every((g) => g === 0)) {
    const compatV4 = (((v6[6] << 16) | v6[7]) >>> 0);
    return isPrivateIpv4Int(compatV4);
  }
  // 64:ff9b::/96 NAT64 well-known prefix
  if (v6[0] === 0x0064 && v6[1] === 0xff9b && v6.slice(2, 6).every((g) => g === 0)) {
    const natV4 = (((v6[6] << 16) | v6[7]) >>> 0);
    return isPrivateIpv4Int(natV4);
  }
  // 2002::/16 6to4
  if (v6[0] === 0x2002) {
    const sixToFourV4 = (((v6[1] << 16) | v6[2]) >>> 0);
    if (isPrivateIpv4Int(sixToFourV4)) return true;
  }

  if ((v6[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((v6[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((v6[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (v6[0] === 0x2001 && v6[1] === 0x0db8) return true; // 2001:db8::/32 documentation
  if (v6[0] === 0x0100 && v6.slice(1, 4).every((g) => g === 0)) return true; // 100::/64 discard
  return false;
}

export function isBlockedHostname(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host) return true;
  if (BLOCKED_HOSTNAMES.has(host)) return true;
  if (BLOCKED_HOSTNAME_SUFFIXES.some((s) => host.endsWith(s))) return true;
  if (parseIpv4Literal(host) !== null || net.isIPv6(host) || host.includes(":")) {
    return isPrivateIp(host);
  }
  if (!host.includes(".")) return true; // single-label internal hostnames
  return false;
}

async function defaultDnsLookup(hostname) {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => r.address);
}

/**
 * Validates that a URL is HTTP/HTTPS, has no userinfo, is not targeting a private
 * hostname/IP, and resolves exclusively to public IPs.
 */
export async function assertSafePublicUrl(rawUrl, options = {}) {
  let parsed;
  try {
    parsed = rawUrl instanceof URL ? new URL(rawUrl.href) : new URL(String(rawUrl));
  } catch {
    throw new SsrfBlockedError(`Invalid URL: ${rawUrl}`, String(rawUrl));
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(`Blocked non-HTTP protocol: ${parsed.protocol}`, parsed.href);
  }
  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError("Blocked URL containing embedded credentials", parsed.href);
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  if (isBlockedHostname(host)) {
    throw new SsrfBlockedError(`Blocked private or reserved host: ${host}`, parsed.href);
  }

  const isIpLiteral = parseIpv4Literal(host) !== null || net.isIPv6(host);
  if (!isIpLiteral && options.resolveDns !== false) {
    const dnsLookup = options.dnsLookup || defaultDnsLookup;
    let ips;
    try {
      ips = await dnsLookup(host);
    } catch (err) {
      const e = new Error(`DNS resolution failed for ${host}: ${err?.message || err}`);
      e.code = "DNS_FAILED";
      throw e;
    }
    if (!Array.isArray(ips) || ips.length === 0) {
      const e = new Error(`DNS returned no addresses for ${host}`);
      e.code = "DNS_FAILED";
      throw e;
    }
    for (const ip of ips) {
      if (isPrivateIp(ip)) {
        throw new SsrfBlockedError(`Blocked host ${host} resolving to private/reserved IP ${ip}`, parsed.href);
      }
    }
  }

  return parsed;
}

/**
 * Per-host rate limiter enforcing at least `delayMs` between sequential dispatches.
 */
export function createHostRateLimiter(defaultDelayMs = 100) {
  const nextAllowed = new Map();
  const hostDelays = new Map();

  return {
    setHostDelay(host, delayMs) {
      const clamped = Math.max(0, Math.min(5000, Number(delayMs) || 0));
      hostDelays.set(String(host || "").toLowerCase(), clamped);
    },
    async wait(host) {
      const key = String(host || "").toLowerCase();
      const delay = hostDelays.has(key) ? hostDelays.get(key) : Math.max(0, defaultDelayMs);
      if (delay <= 0) return;

      const now = Date.now();
      const scheduled = Math.max(now, nextAllowed.get(key) || 0);
      nextAllowed.set(key, scheduled + delay);
      const waitMs = scheduled - now;
      if (waitMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, waitMs));
      }
    },
  };
}

export async function readBodyLimited(response, maxBytes = 2 * 1024 * 1024) {
  if (!response?.body) {
    if (typeof response?.text === "function") {
      const text = await response.text();
      if (Buffer.byteLength(text, "utf8") > maxBytes) {
        const err = new Error(`Response exceeded max size of ${maxBytes} bytes`);
        err.code = "RESPONSE_TOO_LARGE";
        throw err;
      }
      return text;
    }
    return "";
  }

  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : Buffer.from(value);
      total += chunk.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        const err = new Error(`Response exceeded max size of ${maxBytes} bytes`);
        err.code = "RESPONSE_TOO_LARGE";
        throw err;
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock?.();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
}

function getHeader(headers, name) {
  if (!headers) return "";
  if (typeof headers.get === "function") return headers.get(name) || "";
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return String(v ?? "");
  }
  return "";
}

/**
 * Fetches a public HTTP/HTTPS URL safely with SSRF checks on every redirect hop,
 * strict timeout, optional per-host throttling, and bounded response size.
 */
export async function safeFetch(rawUrl, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const method = (options.method || "GET").toUpperCase();
  const timeoutMs = Math.max(500, Math.min(25_000, Number(options.timeoutMs) || 10_000));
  const maxRedirects = Math.max(0, Math.min(10, options.maxRedirects ?? 5));
  const maxBytes = Math.max(1024, Number(options.maxBytes) || 2 * 1024 * 1024);
  const userAgent = options.userAgent || "AideaFutureSEOBot/1.0 (+https://apify.com)";
  const rateLimiter = options.rateLimiter || null;
  const dnsLookup = options.dnsLookup;
  const resolveDns = options.resolveDns;
  const readBody = options.readBody !== false && method !== "HEAD";

  let currentUrl = String(rawUrl);
  const redirectChain = [];
  const startMs = Date.now();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const parsed = await assertSafePublicUrl(currentUrl, { dnsLookup, resolveDns });
    if (rateLimiter) {
      await rateLimiter.wait(parsed.host);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    try {
      response = await fetchImpl(parsed.href, {
        method,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": userAgent,
          Accept: options.accept || "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
          "Accept-Language": "en-US,en;q=0.9",
          ...(options.headers || {}),
        },
      });
    } catch (err) {
      clearTimeout(timer);
      if (err?.name === "AbortError") {
        throw new HttpTimeoutError(`Request timed out after ${timeoutMs}ms: ${parsed.href}`);
      }
      throw err;
    }

    const status = Number(response.status) || 0;
    const location = getHeader(response.headers, "location");

    if ([301, 302, 303, 307, 308].includes(status) && location) {
      clearTimeout(timer);
      response.body?.cancel?.().catch(() => {});
      let nextUrl;
      try {
        nextUrl = new URL(location, parsed.href).href;
      } catch {
        throw new SsrfBlockedError(`Invalid redirect location: ${location}`, parsed.href);
      }
      redirectChain.push({ url: parsed.href, status, location: nextUrl });
      if (hop === maxRedirects) {
        const err = new Error(`Too many redirects (>${maxRedirects}) starting at ${rawUrl}`);
        err.code = "TOO_MANY_REDIRECTS";
        err.redirectChain = redirectChain;
        throw err;
      }
      // Validate next hop before following.
      await assertSafePublicUrl(nextUrl, { dnsLookup, resolveDns });
      currentUrl = nextUrl;
      continue;
    }

    let body = "";
    const contentType = getHeader(response.headers, "content-type");
    try {
      if (readBody) {
        body = await readBodyLimited(response, maxBytes);
      } else {
        response.body?.cancel?.().catch(() => {});
      }
    } finally {
      clearTimeout(timer);
    }

    return {
      url: parsed.href,
      originalUrl: String(rawUrl),
      status,
      ok: status >= 200 && status < 300,
      contentType,
      headers: response.headers,
      body,
      redirectChain,
      durationMs: Date.now() - startMs,
    };
  }

  throw new Error(`Unexpected redirect loop exit for ${rawUrl}`);
}
