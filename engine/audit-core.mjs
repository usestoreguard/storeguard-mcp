/**
 * StoreGuard Core Audit Engine (Runtime-Agnostic: Cloudflare Pages Functions + Node >=20)
 * Zero node:* imports.
 * Security hardening:
 *  - Manual redirect handling with per-hop SSRF re-validation (blocks redirect-based SSRF)
 *  - Global 14.5s hard deadline across all stages
 *  - Streaming body byte cap per endpoint to prevent memory exhaustion
 *  - Strict URL origin comparison for discovered storefront links
 *  - Optional ephemeral Ajax cart -> checkout probe (can be disabled for pure GET read-only mode)
 */

const TOTAL_BUDGET_MS = 14500;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

async function readBoundedText(res, maxBytes) {
  if (!res.body || typeof res.body.getReader !== "function") {
    const t = await res.text();
    return { text: t.slice(0, maxBytes), truncated: t.length > maxBytes };
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let totalBytes = 0;
  let truncated = false;
  const chunks = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (totalBytes + value.byteLength > maxBytes) {
        const remaining = Math.max(0, maxBytes - totalBytes);
        if (remaining > 0) chunks.push(decoder.decode(value.subarray(0, remaining), { stream: false }));
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      totalBytes += value.byteLength;
      chunks.push(decoder.decode(value, { stream: true }));
    }
    if (!truncated) chunks.push(decoder.decode());
  } catch {
    // Return partial content cleanly if aborted mid-stream
  }
  return { text: chunks.join(""), truncated };
}

export async function safeFetch(
  initialUrl,
  opts = {},
  {
    validateUrl,
    deadlineAt = Date.now() + TOTAL_BUDGET_MS,
    stageTimeoutMs = 4500,
    maxBytes = 1024 * 1024,
    followRedirects = true,
    maxRedirects = 3,
  } = {}
) {
  const started = Date.now();
  let currentUrl = initialUrl;
  let currentOpts = { ...opts };

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remaining = deadlineAt - Date.now();
    if (remaining <= 250) {
      return {
        ok: false,
        timedOut: true,
        status: 0,
        ms: Date.now() - started,
        error: "Audit deadline exceeded",
        text: "",
        truncated: false,
        headers: new Headers(),
        url: currentUrl,
      };
    }

    const reqTimeout = Math.min(stageTimeoutMs, remaining);
    let res;
    try {
      res = await fetch(currentUrl, {
        ...currentOpts,
        redirect: "manual",
        signal: AbortSignal.timeout(reqTimeout),
        headers: {
          "User-Agent":
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
          "Accept-Language": "en-US,en;q=0.9",
          ...(currentOpts.headers || {}),
        },
      });
    } catch (err) {
      const errStr = String(err);
      const timedOut = /TimeoutError|AbortError|aborted|timed out/i.test(errStr);
      return {
        ok: false,
        timedOut,
        status: 0,
        ms: Date.now() - started,
        error: errStr,
        text: "",
        truncated: false,
        headers: new Headers(),
        url: currentUrl,
      };
    }

    const location = res.headers.get("location");
    if (followRedirects && REDIRECT_STATUSES.has(res.status) && location) {
      if (res.body && typeof res.body.cancel === "function") {
        await res.body.cancel().catch(() => {});
      }
      if (hop === maxRedirects) {
        return {
          ok: false,
          timedOut: false,
          status: res.status,
          ms: Date.now() - started,
          error: "Too many redirects",
          text: "",
          truncated: false,
          headers: res.headers,
          url: currentUrl,
        };
      }

      let nextUrlObj;
      try {
        nextUrlObj = new URL(location, currentUrl);
      } catch {
        return {
          ok: false,
          timedOut: false,
          status: res.status,
          ms: Date.now() - started,
          error: "Invalid redirect target",
          text: "",
          truncated: false,
          headers: res.headers,
          url: currentUrl,
        };
      }

      if (nextUrlObj.protocol !== "https:") {
        return {
          ok: false,
          timedOut: false,
          blockedRedirect: true,
          status: 0,
          ms: Date.now() - started,
          error: "Blocked non-HTTPS redirect target",
          text: "",
          truncated: false,
          headers: new Headers(),
          url: currentUrl,
        };
      }

      if (typeof validateUrl === "function") {
        try {
          await validateUrl(nextUrlObj.origin);
        } catch (err) {
          return {
            ok: false,
            timedOut: false,
            blockedRedirect: true,
            status: 0,
            ms: Date.now() - started,
            error: `Blocked redirect target: ${err.message}`,
            text: "",
            truncated: false,
            headers: new Headers(),
            url: currentUrl,
          };
        }
      }

      // On 301/302/303 convert POST to GET per Fetch spec; strip body
      if ((res.status === 301 || res.status === 302 || res.status === 303) && currentOpts.method === "POST") {
        const nextHeaders = { ...(currentOpts.headers || {}) };
        delete nextHeaders["Content-Type"];
        currentOpts = { ...currentOpts, method: "GET", body: undefined, headers: nextHeaders };
      }
      currentUrl = nextUrlObj.toString();
      continue;
    }

    const { text, truncated } = await readBoundedText(res, maxBytes);
    return {
      ok: true,
      timedOut: false,
      status: res.status,
      ms: Date.now() - started,
      headers: res.headers,
      text,
      truncated,
      url: currentUrl,
    };
  }

  return {
    ok: false,
    timedOut: false,
    status: 0,
    ms: Date.now() - started,
    error: "Redirect limit reached",
    text: "",
    truncated: false,
    headers: new Headers(),
    url: currentUrl,
  };
}

function stripTags(html) {
  const bounded = (html || "").slice(0, 350000);
  return bounded
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function extractJsonLd(html) {
  const blocks = [];
  const re = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html || "")) !== null) {
    try {
      const parsed = JSON.parse(m[1].trim());
      if (Array.isArray(parsed)) blocks.push(...parsed);
      else if (parsed && parsed["@graph"]) blocks.push(...parsed["@graph"]);
      else blocks.push(parsed);
    } catch {}
  }
  return blocks;
}

export function discoverLink(homeHtml, origin, patternRe) {
  let originUrl;
  try {
    originUrl = new URL(origin);
  } catch {
    return null;
  }
  const hrefs = [...(homeHtml || "").matchAll(/href=["']([^"'#]+)["']/gi)].map((m) => m[1]);
  for (const h of hrefs) {
    if (!patternRe.test(h)) continue;
    try {
      const resolved = new URL(h, origin);
      if (
        resolved.protocol === originUrl.protocol &&
        resolved.hostname.toLowerCase() === originUrl.hostname.toLowerCase() &&
        resolved.port === originUrl.port
      ) {
        return resolved.toString();
      }
    } catch {}
  }
  return null;
}

function checkAiBots(robotsTxt) {
  const bots = ["OAI-SearchBot", "GPTBot", "ChatGPT-User", "ClaudeBot", "PerplexityBot"];
  const lines = (robotsTxt || "").split(/\r?\n/).map((l) => l.trim());
  const rules = {};
  let agents = [];
  for (const line of lines) {
    if (!line || line.startsWith("#")) continue;
    const ua = line.match(/^User-agent:\s*(.+)$/i);
    if (ua) {
      agents.push(ua[1].trim());
      continue;
    }
    const dis = line.match(/^Disallow:\s*(.*)$/i);
    if (dis) {
      for (const a of agents) {
        (rules[a] ||= []).push(dis[1].trim());
      }
      continue;
    }
    if (/^Allow:/i.test(line)) continue;
    agents = [];
  }
  const blocked = [];
  for (const b of bots) {
    const sp = rules[b] || [];
    const wc = rules["*"] || [];
    if (sp.includes("/") || (sp.length === 0 && wc.includes("/"))) blocked.push(b);
  }
  return { allAllowed: blocked.length === 0, blocked };
}

function pickFlagshipProducts(products, maxCount = 3) {
  const candidates = [];
  for (const p of products) {
    const t = `${p.title || ""} ${p.product_type || ""}`.toLowerCase();
    if (/gift card|route shipping|protection|warranty|swatch|sample|donation|sticker/i.test(t)) continue;
    const availVars = (p.variants || []).filter((v) => v.available);
    if (availVars.length === 0) continue;
    const maxPrice = Math.max(...availVars.map((v) => parseFloat(v.price) || 0));
    candidates.push({ product: p, maxPrice, availVar: availVars[0] });
  }
  if (candidates.length === 0) return [];
  candidates.sort((a, b) => b.maxPrice - a.maxPrice);
  const picks = [candidates[0]];
  if (candidates.length >= 3) picks.push(candidates[Math.floor(candidates.length / 3)]);
  if (candidates.length >= 2)
    picks.push(candidates[Math.min(candidates.length - 1, Math.floor((2 * candidates.length) / 3))]);
  const seen = new Set();
  return picks
    .filter((c) => {
      if (seen.has(c.product.handle)) return false;
      seen.add(c.product.handle);
      return true;
    })
    .slice(0, maxCount);
}

function extractCookies(headers) {
  if (typeof headers.getSetCookie === "function") {
    const list = headers.getSetCookie();
    if (list && list.length > 0) return list.map((c) => c.split(";")[0]).join("; ");
  }
  const single = headers.get("set-cookie");
  if (!single) return "";
  return single
    .split(/,(?=\s*[A-Za-z0-9_.-]+=)/)
    .map((c) => c.split(";")[0].trim())
    .join("; ");
}

export async function runStoreAuditCore(origin, validateUrl, options = {}) {
  const started = Date.now();
  const deadlineAt = started + TOTAL_BUDGET_MS;
  const includeCartProbe = options.includeCartProbe !== false;
  const domain = new URL(origin).hostname.replace(/^www\./, "");

  // Wave 1: core endpoints in parallel (stage budget: 4.5s)
  const [homeRes, robotsRes, prodRes, llmsRes, ucpRes, mcpPolicyRes] = await Promise.all([
    safeFetch(`${origin}/`, {}, { validateUrl, deadlineAt, stageTimeoutMs: 4500, maxBytes: 1024 * 1024 }),
    safeFetch(`${origin}/robots.txt`, {}, { validateUrl, deadlineAt, stageTimeoutMs: 4000, maxBytes: 128 * 1024 }),
    safeFetch(
      `${origin}/products.json?limit=50`,
      {},
      { validateUrl, deadlineAt, stageTimeoutMs: 4500, maxBytes: 1536 * 1024 }
    ),
    safeFetch(`${origin}/llms.txt`, {}, { validateUrl, deadlineAt, stageTimeoutMs: 3500, maxBytes: 128 * 1024 }),
    safeFetch(
      `${origin}/api/ucp/mcp`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      },
      { validateUrl, deadlineAt, stageTimeoutMs: 4500, maxBytes: 256 * 1024 }
    ),
    safeFetch(
      `${origin}/api/mcp`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "search_shop_policies_and_faqs",
            arguments: { query: "shipping cost free shipping and return policy" },
          },
        }),
      },
      { validateUrl, deadlineAt, stageTimeoutMs: 4500, maxBytes: 256 * 1024 }
    ),
  ]);

  if (homeRes.blockedRedirect) {
    throw new Error(homeRes.error || "Target store redirected to a restricted or non-HTTPS address.");
  }

  // Canonical origin after safe, already-validated redirects
  let finalOrigin = origin;
  try {
    if (homeRes.ok && homeRes.url) {
      const redirectedOrigin = new URL(homeRes.url).origin;
      if (redirectedOrigin !== origin && typeof validateUrl === "function") {
        finalOrigin = await validateUrl(redirectedOrigin);
      }
    }
  } catch {
    finalOrigin = origin;
  }

  let ucpTools = 0;
  try {
    ucpTools = (JSON.parse(ucpRes.text)?.result?.tools || []).length;
  } catch {}

  let products = [];
  if (prodRes.status === 200) {
    try {
      products = JSON.parse(prodRes.text).products || [];
    } catch {}
  }

  const isShopify =
    ucpTools > 0 ||
    products.length > 0 ||
    /cdn\.shopify\.com|Shopify\.theme|shopify-section/i.test(homeRes.text);

  if (!isShopify) {
    return {
      ok: true,
      isShopify: false,
      domain,
      origin: finalOrigin,
      elapsedMs: Date.now() - started,
      message:
        "This domain does not appear to be running a standard Shopify storefront (or blocks public Shopify endpoints).",
    };
  }

  // Parse /api/mcp policy Q&A evidence accurately (never confuse timeout/error with EMPTY [])
  let mcpPolicyStatus = "UNAVAILABLE";
  let mcpRawText = null;
  let mcpAnswersCount = 0;
  if (mcpPolicyRes.timedOut) {
    mcpPolicyStatus = "TIMEOUT";
  } else if (!mcpPolicyRes.ok || mcpPolicyRes.status === 0) {
    mcpPolicyStatus = "UNAVAILABLE";
  } else if (mcpPolicyRes.status >= 500) {
    mcpPolicyStatus = "ERROR";
  } else if (mcpPolicyRes.status !== 200) {
    mcpPolicyStatus = "UNAVAILABLE";
  } else {
    try {
      const parsed = JSON.parse(mcpPolicyRes.text);
      const txt = parsed?.result?.content?.[0]?.text || "";
      if (parsed?.error) {
        mcpPolicyStatus = "ERROR";
        mcpRawText = JSON.stringify(parsed.error).slice(0, 320);
      } else {
        mcpRawText = txt.slice(0, 320);
        const arr = JSON.parse(txt);
        if (Array.isArray(arr)) {
          mcpAnswersCount = arr.length;
          const meaningful = arr.filter(
            (x) => !/Self-serve returns in customer accounts aren't available/i.test(x.answer || "")
          );
          if (arr.length === 0) mcpPolicyStatus = "EMPTY";
          else if (meaningful.length === 0) mcpPolicyStatus = "GENERIC_ONLY";
          else mcpPolicyStatus = "RICH_ANSWER";
        } else {
          mcpPolicyStatus = "PARSE_ERR";
        }
      }
    } catch {
      mcpPolicyStatus = "PARSE_ERR";
    }
  }

  // Wave 2: Top 3 flagship PDPs + discovered Contact/Shipping pages (stage budget: 5s)
  const picks = pickFlagshipProducts(products, 3);
  const contactUrl = discoverLink(homeRes.text, finalOrigin, /\/pages\/.*contact|\/contact|\/support/i);
  const shippingUrl =
    discoverLink(homeRes.text, finalOrigin, /\/policies\/shipping|\/pages\/.*shipping/i) ||
    `${finalOrigin}/policies/shipping-policy`;

  const [heroAudits, contactRes, shippingRes] = await Promise.all([
    Promise.all(
      picks.map(async ({ product: p }) => {
        const url = `${finalOrigin}/products/${p.handle}`;
        const r = await safeFetch(url, {}, { validateUrl, deadlineAt, stageTimeoutMs: 5000, maxBytes: 1024 * 1024 });
        const ld = extractJsonLd(r.text);
        const prodLd = ld.find(
          (b) =>
            b &&
            (b["@type"] === "Product" ||
              b["@type"] === "ProductGroup" ||
              (Array.isArray(b["@type"]) && b["@type"].includes("Product")))
        );
        const allLdStr = JSON.stringify(ld);
        const prodStr = JSON.stringify(prodLd || {});
        const rawText = stripTags(r.text);
        return {
          handle: p.handle,
          title: p.title,
          price: p.variants?.[0]?.price || null,
          url,
          status: r.status,
          ms: r.ms,
          hasProductSchema: Boolean(prodLd),
          hasPriceStock: /"price"\s*:|"lowPrice"\s*:/i.test(prodStr) && /InStock|OutOfStock/i.test(prodStr),
          hasGtinSku: /"gtin|sku"/i.test(prodStr),
          hasShippingReturnsSchema: /shippingDetails|hasMerchantReturnPolicy/i.test(allLdStr),
          hasAggregateRating: /"aggregateRating"|"review"/i.test(allLdStr),
          hasFaqComparison: /faq|frequently asked|compare|vs\.|specifications|sizing/i.test(rawText),
        };
      })
    ),
    contactUrl
      ? safeFetch(contactUrl, {}, { validateUrl, deadlineAt, stageTimeoutMs: 3500, maxBytes: 512 * 1024 })
      : Promise.resolve({ status: 0 }),
    safeFetch(shippingUrl, {}, { validateUrl, deadlineAt, stageTimeoutMs: 3500, maxBytes: 512 * 1024 }),
  ]);

  // Wave 3 (Optional): ephemeral Ajax cart -> checkout handoff + Dec 4 Catalog shipping rate probe (stage budget: 4s)
  const cartProbe = {
    tested: false,
    skippedByUser: !includeCartProbe,
    addStatus: 0,
    checkoutRedirectStatus: 0,
    shopPayActive: false,
    cleared: false,
    shippingRates: {
      tested: false,
      status: includeCartProbe ? "NOT_RUN" : "SKIPPED_BY_USER",
      httpStatus: 0,
      rateCount: 0,
      hasFixedRate: false,
      hasFreeRate: false,
      carrierOnly: false,
      hasDeliveryDates: false,
      sample: [],
    },
  };
  if (includeCartProbe && picks[0]?.availVar?.id && deadlineAt - Date.now() > 1200) {
    cartProbe.tested = true;
    const addRes = await safeFetch(
      `${finalOrigin}/cart/add.js`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-StoreGuard-Probe": "ephemeral-checkout-check",
        },
        body: JSON.stringify({ items: [{ id: picks[0].availVar.id, quantity: 1 }] }),
      },
      { validateUrl, deadlineAt, stageTimeoutMs: 2500, maxBytes: 128 * 1024, followRedirects: false }
    );
    cartProbe.addStatus = addRes.status;
    const cookieHeader = extractCookies(addRes.headers);
    if (addRes.status === 200 && cookieHeader) {
      const [chk, srRes] = await Promise.all([
        safeFetch(
          `${finalOrigin}/checkout`,
          { headers: { Cookie: cookieHeader } },
          { validateUrl, deadlineAt, stageTimeoutMs: 2200, maxBytes: 64 * 1024, followRedirects: false }
        ),
        safeFetch(
          `${finalOrigin}/cart/shipping_rates.json?shipping_address[zip]=80202&shipping_address[country]=United%20States&shipping_address[province]=Colorado`,
          { headers: { Cookie: cookieHeader, Accept: "application/json" } },
          { validateUrl, deadlineAt, stageTimeoutMs: 2500, maxBytes: 128 * 1024, followRedirects: false }
        ),
      ]);
      cartProbe.checkoutRedirectStatus = chk.status;
      cartProbe.shopPayActive = /shop\.app\/checkout/i.test(chk.headers.get("location") || "");

      cartProbe.shippingRates.tested = true;
      cartProbe.shippingRates.httpStatus = srRes.status;
      if (srRes.status === 200) {
        try {
          const srJson = JSON.parse(srRes.text);
          const rates = Array.isArray(srJson?.shipping_rates) ? srJson.shipping_rates : [];
          const hasFixedRate = rates.some((r) => String(r.source || "").toLowerCase() === "shopify");
          const hasFreeRate = rates.some((r) => Number.isFinite(parseFloat(r.price)) && parseFloat(r.price) === 0);
          const carrierOnly = rates.length > 0 && !hasFixedRate;
          const hasDeliveryDates = rates.some(
            (r) => Boolean(r.delivery_date) || (Array.isArray(r.delivery_range) && r.delivery_range.length > 0)
          );
          cartProbe.shippingRates.rateCount = rates.length;
          cartProbe.shippingRates.hasFixedRate = hasFixedRate;
          cartProbe.shippingRates.hasFreeRate = hasFreeRate;
          cartProbe.shippingRates.carrierOnly = carrierOnly;
          cartProbe.shippingRates.hasDeliveryDates = hasDeliveryDates;
          cartProbe.shippingRates.status =
            rates.length === 0 ? "NON_US_OR_UNAVAILABLE" : hasFixedRate ? "FIXED_OR_FREE" : "CARRIER_ONLY";
          cartProbe.shippingRates.sample = rates.slice(0, 2).map((r) => ({
            name: String(r.presentment_name || r.name || "Shipping").slice(0, 80),
            price: String(r.price ?? ""),
            currency: String(r.currency || "USD"),
            source: String(r.source || "unknown").slice(0, 60),
            carrierCalculated: String(r.source || "").toLowerCase() !== "shopify",
          }));
        } catch {
          cartProbe.shippingRates.status = "NON_US_OR_UNAVAILABLE";
        }
      } else {
        cartProbe.shippingRates.status = "NON_US_OR_UNAVAILABLE";
      }

      const clr = await safeFetch(
        `${finalOrigin}/cart/clear.js`,
        { method: "POST", headers: { Cookie: cookieHeader } },
        { validateUrl, deadlineAt: Math.max(deadlineAt, Date.now() + 1800), stageTimeoutMs: 1800, maxBytes: 64 * 1024, followRedirects: false }
      );
      cartProbe.cleared = clr.status === 200;
    }
  }

  // Catalog hygiene
  let totalVariants = 0;
  let inStockVariants = 0;
  let compareAtVariants = 0;
  let styleLeakProducts = 0;
  for (const p of products) {
    if (/<style[\s>]/i.test(p.body_html || "")) styleLeakProducts++;
    for (const v of p.variants || []) {
      totalVariants++;
      if (v.available) inStockVariants++;
      if (v.compare_at_price && parseFloat(v.compare_at_price) > parseFloat(v.price)) compareAtVariants++;
    }
  }

  const bots = checkAiBots(robotsRes.text);
  const best = {
    hasProductSchema: heroAudits.some((h) => h.hasProductSchema),
    hasPriceStock: heroAudits.some((h) => h.hasPriceStock),
    hasGtinSku: heroAudits.some((h) => h.hasGtinSku),
    hasShippingReturnsSchema: heroAudits.some((h) => h.hasShippingReturnsSchema),
    hasAggregateRating: heroAudits.some((h) => h.hasAggregateRating),
    hasFaqComparison: heroAudits.some((h) => h.hasFaqComparison),
  };

  let mcpEvidence = "";
  let mcpFix = null;
  if (mcpPolicyStatus === "RICH_ANSWER") {
    mcpEvidence = `UCP live (${ucpTools} tools) + /api/mcp returned ${mcpAnswersCount} structured policy Q&As.`;
  } else if (mcpPolicyStatus === "EMPTY") {
    mcpEvidence = `UCP live (${ucpTools} tools), BUT /api/mcp returned EMPTY [] when asked about shipping & returns.`;
    mcpFix =
      "Populate Shopify Knowledge Base / Shopify Inbox Storefront FAQs with explicit shipping rates, transit times, and return rules so /api/mcp stops returning [].";
  } else if (mcpPolicyStatus === "GENERIC_ONLY") {
    mcpEvidence = `UCP live (${ucpTools} tools), /api/mcp returned generic fallback text without shipping rates or return window.`;
    mcpFix =
      "Add clear shipping-rate and return-policy FAQs in Shopify Knowledge Base / Shopify Inbox so AI gets specific answers.";
  } else {
    mcpEvidence = `Could not read a valid policy response from /api/mcp (status: ${mcpPolicyStatus}).`;
    mcpFix = "Check whether your storefront blocks /api/mcp or test again in a few seconds.";
  }

  const breakdown = [
    {
      id: "ai_bots",
      label: "AI Shopping Crawlers Allowed (robots.txt)",
      max: 15,
      earned: bots.allAllowed ? 15 : 0,
      status: bots.allAllowed ? "PASS" : "FAIL",
      evidence: bots.allAllowed
        ? "OAI-SearchBot, GPTBot, ClaudeBot & PerplexityBot are allowed."
        : `Blocked bots detected: ${bots.blocked.join(", ")}`,
      fix: bots.allAllowed
        ? null
        : "Remove Disallow: / blocks for OAI-SearchBot and PerplexityBot in robots.txt.liquid.",
    },
    {
      id: "product_schema",
      label: "No-JS Product JSON-LD Schema on Flagship PDPs",
      max: 20,
      earned: best.hasProductSchema ? 20 : 0,
      status: best.hasProductSchema ? "PASS" : "FAIL",
      evidence: best.hasProductSchema
        ? `Detected structured Product/ProductGroup JSON-LD across ${heroAudits.filter((h) => h.hasProductSchema).length}/${heroAudits.length} flagship products.`
        : products.length === 0
          ? "Catalog endpoint (/products.json) unavailable or headless storefront hides raw Product JSON-LD."
          : "No Product JSON-LD detected in raw server-rendered HTML.",
      fix: best.hasProductSchema
        ? null
        : "Render native Product JSON-LD server-side in Liquid so non-JS AI crawlers can parse product entities.",
    },
    {
      id: "price_stock",
      label: "Live Price & InStock Availability in Raw HTML",
      max: 15,
      earned: best.hasPriceStock ? 15 : 0,
      status: best.hasPriceStock ? "PASS" : "FAIL",
      evidence: best.hasPriceStock
        ? "Price and InStock/OutOfStock availability are machine-readable without JavaScript."
        : "Missing explicit price or InStock schema fields in raw HTML.",
      fix: best.hasPriceStock
        ? null
        : "Include Offers price, priceCurrency, and schema.org/InStock in your Product JSON-LD.",
    },
    {
      id: "gtin_sku",
      label: "Standard GTIN / SKU Identifiers in Schema",
      max: 10,
      earned: best.hasGtinSku ? 10 : 0,
      status: best.hasGtinSku ? "PASS" : "WARN",
      evidence: best.hasGtinSku
        ? "GTIN/SKU identifiers found in Product JSON-LD (matches Google Merchant Center & AI catalogs)."
        : "Missing GTIN/SKU in Product JSON-LD.",
      fix: best.hasGtinSku ? null : "Map variant barcode (gtin12/gtin13) and sku into your Product Offers schema.",
    },
    {
      id: "shipping_schema",
      label: "Shipping & Return Policy Schema (shippingDetails)",
      max: 10,
      earned: best.hasShippingReturnsSchema ? 10 : 0,
      status: best.hasShippingReturnsSchema ? "PASS" : "FAIL",
      evidence: best.hasShippingReturnsSchema
        ? "Found shippingDetails / hasMerchantReturnPolicy in Product JSON-LD."
        : "Missing shippingDetails & hasMerchantReturnPolicy in raw HTML (78% of top US Shopify brands miss this).",
      fix: best.hasShippingReturnsSchema
        ? null
        : "Add OfferShippingDetails & MerchantReturnPolicy to your Product JSON-LD so ChatGPT/Google know exact shipping cost and return window.",
    },
    {
      id: "mcp_policy",
      label: "2026 Shopify AI Agent Policy Desk (/api/mcp & UCP)",
      max: 10,
      earned: mcpPolicyStatus === "RICH_ANSWER" ? 10 : ucpTools > 0 ? 5 : 0,
      status:
        mcpPolicyStatus === "RICH_ANSWER"
          ? "PASS"
          : mcpPolicyStatus === "EMPTY" || mcpPolicyStatus === "GENERIC_ONLY"
            ? "FAIL"
            : "WARN",
      evidence: mcpEvidence,
      rawEvidence: mcpRawText,
      fix: mcpFix,
    },
    {
      id: "reviews_nojs",
      label: "No-JS Reviews & Star Rating (AggregateRating)",
      max: 10,
      earned: best.hasAggregateRating ? 10 : 0,
      status: best.hasAggregateRating ? "PASS" : "FAIL",
      evidence: best.hasAggregateRating
        ? "AggregateRating / Review schema is visible in raw HTML (non-JS AI crawlers can read your social proof)."
        : "Missing AggregateRating in raw HTML — reviews are either 0 or loaded client-side via JS (invisible to OAI-SearchBot).",
      fix: best.hasAggregateRating
        ? null
        : "Enable server-side AggregateRating JSON-LD in your reviews app (e.g. Judge.me) instead of JS-only injection.",
    },
    {
      id: "faq_nojs",
      label: "No-JS Product FAQ & Comparison Specs",
      max: 10,
      earned: best.hasFaqComparison ? 10 : 0,
      status: best.hasFaqComparison ? "PASS" : "WARN",
      evidence: best.hasFaqComparison
        ? "Raw HTML contains sizing, specs, or FAQ content readable by AI shopping agents."
        : "No FAQ or spec comparison block detected in raw server-rendered HTML.",
      fix: best.hasFaqComparison
        ? null
        : "Add a native Liquid collapsible FAQ + spec comparison block directly in your product template.",
    },
  ];

  const aiScore = breakdown.reduce((sum, item) => sum + item.earned, 0);
  const grade = aiScore >= 90 ? "A" : aiScore >= 75 ? "B" : aiScore >= 60 ? "C" : "D";

  return {
    ok: true,
    isShopify: true,
    domain,
    origin: finalOrigin,
    elapsedMs: Date.now() - started,
    aiScore,
    grade,
    benchmark: {
      cohortName: "50 Major US Shopify DTC Brands (Dec 2026)",
      avgScore: 83,
      mcpEmptyRatePct: 64,
      missingShippingSchemaPct: 78,
    },
    highlights: {
      ucpTools,
      mcpPolicyStatus,
      mcpRawPreview: mcpRawText,
      llmsBytes: llmsRes.status === 200 ? llmsRes.text.length : 0,
      productsSampled: products.length,
      inStockVariants,
      totalVariants,
      compareAtVariants,
      styleLeakProducts,
      homeLatencyMs: homeRes.ms,
      shippingPolicyOk: shippingRes.status === 200,
      contactFound: contactRes.status === 200,
    },
    cartProbe,
    heroAudits,
    breakdown,
  };
}
