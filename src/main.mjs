/**
 * Zero-dependency Apify Actor entrypoint for `apify-mcp-seo-technical-crawler`.
 *
 * Talks directly to Apify REST API v2 via native Node.js `fetch`:
 * - GET  /v2/key-value-stores/:id/records/INPUT
 * - POST /v2/datasets/:id/items
 * - POST /v2/actor-runs/:runId/charge (with mandatory `idempotency-key`)
 *
 * Honest Pay-Per-Event billing:
 * - Only `page-audit` records with `status === "ok"` trigger `page-audited` ($0.01).
 * - The final `site-summary` record, SSRF blocks, robots skips, and fetch errors are FREE.
 */

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { crawlSiteTechnicalSeo } from "./crawler.mjs";

export const CHARGE_EVENT_NAME = "page-audited";
export const DEFAULT_LOCAL_INPUT = Object.freeze({
  startUrls: ["https://example.com/"],
  maxPages: 10,
  maxDepth: 2,
  includeSubdomains: false,
  respectRobotsTxt: true,
  useSitemapSeeds: true,
  checkBrokenLinks: true,
  checkExternalLinks: false,
  maxLinksToCheck: 50,
  concurrency: 4,
  crawlDelayMs: 100,
  timeoutMs: 10000,
  userAgent: "AideaFutureSEOBot/1.0 (+https://apify.com)",
  includeMarkdownSummary: true,
});

export function createApifyRestClient(env = process.env, fetchImpl = globalThis.fetch) {
  const apiBase = (env.APIFY_API_BASE_URL || "https://api.apify.com").replace(/\/+$/, "");
  const token = env.APIFY_TOKEN || "";
  const kvsId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || "";
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || "";
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || "";
  const isCloud = Boolean(token && datasetId);

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  });

  return {
    isCloud,
    async getInput() {
      if (!isCloud || !kvsId) return null;
      const res = await fetchImpl(
        `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvsId)}/records/INPUT`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Failed to fetch INPUT (HTTP ${res.status})`);
      return await res.json();
    },

    async pushData(item) {
      if (!isCloud) return;
      const items = Array.isArray(item) ? item : [item];
      const res = await fetchImpl(
        `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`,
        {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(items),
        },
      );
      if (!res.ok) throw new Error(`Failed to push dataset item (HTTP ${res.status})`);
    },

    async charge({ eventName = CHARGE_EVENT_NAME, count = 1 }) {
      if (!isCloud || !runId) return { eventChargeLimitReached: false, chargedEventCount: 0 };
      const idempotencyKey = `${new Date().toISOString()}-${crypto.randomUUID()}`;
      const res = await fetchImpl(
        `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`,
        {
          method: "POST",
          headers: {
            ...authHeaders(),
            "idempotency-key": idempotencyKey,
          },
          body: JSON.stringify({ eventName, count }),
        },
      );
      if (!res.ok) throw new Error(`PPE charge failed (HTTP ${res.status})`);
      const payload = await res.json().catch(() => ({}));
      return {
        eventChargeLimitReached: Boolean(payload?.data?.eventChargeLimitReached),
        chargedEventCount: payload?.data?.chargedCount ?? count,
      };
    },
  };
}

export async function runSeoCrawler(rawInput, deps = {}) {
  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const crawlFn = deps.crawlSiteTechnicalSeo || crawlSiteTechnicalSeo;
  const log = deps.log || console;

  const { pageRecords, summaryRecord, errors, warnings } = await crawlFn(rawInput || {}, {
    fetchImpl: deps.fetchImpl,
    dnsLookup: deps.dnsLookup,
    resolveDns: deps.resolveDns,
    maxBytes: deps.maxBytes,
  });

  for (const w of warnings) {
    log.warn?.(`[seo-crawler] ${w}`);
  }

  const results = [];
  let chargedCount = 0;
  let limitReached = false;

  for (const page of pageRecords) {
    await pushData(page);
    results.push(page);

    if (page.recordType === "page-audit" && page.status === "ok") {
      const chargeRes = await charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
      chargedCount += 1;
      if (chargeRes?.eventChargeLimitReached) {
        limitReached = true;
        log.info?.(`[seo-crawler] Charge limit reached after ${chargedCount} audited page(s); stopping billing loop.`);
        break;
      }
    }
  }

  // Always emit site-level summary for free (zero extra charge event).
  await pushData(summaryRecord);

  return {
    results,
    summary: summaryRecord,
    errors,
    warnings,
    chargedCount,
    limitReached,
  };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const out = await runSeoCrawler(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] pagesAudited=${out.results.length} errors=${out.errors.length} charged=${out.chargedCount} siteScore=${out.summary.seoScore}`,
    );
    if (out.results.length === 0 && out.errors.length > 0) process.exitCode = 1;
    return;
  }

  const client = createApifyRestClient(process.env);
  const input = (await client.getInput()) || DEFAULT_LOCAL_INPUT;
  const out = await runSeoCrawler(input, {
    pushData: (item) => client.pushData(item),
    charge: (ev) => client.charge(ev),
    log: {
      info: (m) => console.log(m),
      warn: (m) => console.warn(m),
    },
  });
  console.log(
    `[done] pagesAudited=${out.results.length} errors=${out.errors.length} charged=${out.chargedCount} limitReached=${out.limitReached} siteScore=${out.summary.seoScore}`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
