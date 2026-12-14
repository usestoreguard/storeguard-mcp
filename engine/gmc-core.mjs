/**
 * StoreGuard Google Merchant Center (GMC) Misrepresentation Pre-Check Engine
 * Runtime-agnostic (Cloudflare Pages Functions + Node >=20). Zero node:* imports.
 * Reuses hardened safeFetch + discoverLink from ./audit-core.mjs.
 */

import { safeFetch, discoverLink } from "./audit-core.mjs";

const TOTAL_BUDGET_MS = 14500;

function stripTags(html) {
  const bounded = (html || "").slice(0, 350000);
  return bounded
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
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

function getRootDomain(hostname) {
  const parts = String(hostname || "")
    .toLowerCase()
    .replace(/^www\./, "")
    .split(".")
    .filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const last2 = parts.slice(-2).join(".");
  if (["co.uk", "com.au", "co.nz", "co.jp", "com.br", "co.za"].includes(last2) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return last2;
}

const FREE_MAIL_DOMAINS = new Set([
  "gmail.com",
  "yahoo.com",
  "hotmail.com",
  "outlook.com",
  "live.com",
  "icloud.com",
  "aol.com",
  "protonmail.com",
  "proton.me",
  "qq.com",
  "163.com",
  "126.com",
]);

function extractEmails(text) {
  const found = new Set();
  const re = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;
  let m;
  while ((m = re.exec(text || "")) !== null) {
    const email = m[0].toLowerCase();
    if (
      email.endsWith(".png") ||
      email.endsWith(".jpg") ||
      email.endsWith(".webp") ||
      email.includes("sentry.io") ||
      email.includes("wixpress.com") ||
      email.includes("shopify.com") ||
      email.includes("example.com")
    ) {
      continue;
    }
    found.add(email);
    if (found.size >= 10) break;
  }
  return [...found];
}

function detectPhone(html, text) {
  const telMatch = (html || "").match(/href=["']tel:([^"']+)["']/i);
  if (telMatch && /\d{7,}/.test(telMatch[1].replace(/\D/g, ""))) {
    return telMatch[1].trim();
  }
  const textMatch = (text || "").match(
    /(?:\+1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}|\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}/
  );
  return textMatch ? textMatch[0].trim() : null;
}

function detectPhysicalAddress(text) {
  const t = text || "";
  // Street number + street suffix pattern (US/CA/UK/AU/EU common formats)
  const streetRe =
    /\b\d{1,6}\s+[A-Za-z0-9.'#-]+(?:\s+[A-Za-z0-9.'#-]+){0,5}\s+(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Way|Pkwy|Parkway|Ct|Court|Pl|Place|Cir|Circle|Hwy|Highway|Terrace|Ter|Suite|Ste|Unit|Floor|Fl)\b\.?(?:[\s,]+[A-Za-z.\s]{2,30},?\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?/i;
  const m = t.match(streetRe);
  if (m) return m[0].trim().slice(0, 90);
  // PO Box + postal code
  const poRe = /\bP\.?\s*O\.?\s*Box\s+\d+[\s,]+[A-Za-z.\s]{2,30},?\s*[A-Z]{2}\s+\d{5}/i;
  const m2 = t.match(poRe);
  if (m2) return m2[0].trim().slice(0, 90);
  // UK / CA / US City, State ZIP
  const cityZipRe = /\b[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?,\s*(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\s+\d{5}(?:-\d{4})?\b/;
  const m3 = t.match(cityZipRe);
  if (m3) return m3[0].trim();
  return null;
}

function detectPlaceholders(text) {
  const patterns = [
    /\[insert\s+[^\]]+\]/i,
    /\[your\s+[^\]]+\]/i,
    /\blorem\s+ipsum\b/i,
    /\bexample\.com\b/i,
    /\byourstore\.com\b/i,
    /\badd\s+your\s+(?:store|company|return|shipping)\s+(?:policy|address|email)\b/i,
  ];
  const hits = [];
  for (const re of patterns) {
    const m = (text || "").match(re);
    if (m) hits.push(m[0]);
  }
  return hits;
}

function extractOfferPriceFromJsonLd(blocks) {
  const flat = [];
  for (const b of blocks) {
    if (!b || typeof b !== "object") continue;
    flat.push(b);
    if (Array.isArray(b.hasVariant)) flat.push(...b.hasVariant);
  }
  const prodNodes = flat.filter((b) => {
    const t = Array.isArray(b["@type"]) ? b["@type"].join(",") : String(b["@type"] || "");
    return /Product/i.test(t);
  });
  if (prodNodes.length === 0) return { found: false, prices: [], currency: null, availability: null };

  const offersRaw = [];
  for (const prod of prodNodes) {
    if (!prod.offers) continue;
    if (Array.isArray(prod.offers)) offersRaw.push(...prod.offers);
    else offersRaw.push(prod.offers);
  }
  const prices = [];
  let currency = null;
  let availability = null;
  for (const o of offersRaw) {
    if (!o || typeof o !== "object") continue;
    if (o.price !== undefined && o.price !== null && o.price !== "") {
      const p = Number(String(o.price).replace(/[^0-9.]/g, ""));
      if (Number.isFinite(p)) prices.push(p);
    }
    if (o.lowPrice !== undefined) {
      const lp = Number(String(o.lowPrice).replace(/[^0-9.]/g, ""));
      if (Number.isFinite(lp)) prices.push(lp);
    }
    if (o.highPrice !== undefined) {
      const hp = Number(String(o.highPrice).replace(/[^0-9.]/g, ""));
      if (Number.isFinite(hp)) prices.push(hp);
    }
    if (!currency && o.priceCurrency) currency = String(o.priceCurrency);
    if (!availability && o.availability) availability = String(o.availability);
  }
  return { found: true, prices, currency, availability };
}

function getSetCookies(headers) {
  if (!headers) return "";
  const raw = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  const list = raw.length ? raw : headers.get("set-cookie") ? [headers.get("set-cookie")] : [];
  return list
    .map((c) => c.split(";")[0])
    .filter(Boolean)
    .join("; ");
}

export async function runGmcAuditCore(origin, validateUrl, options = {}) {
  const includeCartProbe = options.includeCartProbe !== false;
  const startedAll = Date.now();
  const deadlineAt = startedAll + TOTAL_BUDGET_MS;
  const fetchCtx = { validateUrl, deadlineAt };

  const hostUrl = new URL(origin);
  const domain = hostUrl.hostname.replace(/^www\./, "");
  const rootDomain = getRootDomain(domain);

  // Wave 1: Homepage + products.json + standard Shopify policy URLs in parallel
  const [homeRes, productsRes, refundRes, shippingRes, privacyRes, termsRes] = await Promise.all([
    safeFetch(origin, {}, { ...fetchCtx, stageTimeoutMs: 4500, maxBytes: 1024 * 1024 }),
    safeFetch(`${origin}/products.json?limit=5`, {}, { ...fetchCtx, stageTimeoutMs: 4000, maxBytes: 512 * 1024 }),
    safeFetch(`${origin}/policies/refund-policy`, {}, { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 256 * 1024 }),
    safeFetch(`${origin}/policies/shipping-policy`, {}, { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 256 * 1024 }),
    safeFetch(`${origin}/policies/privacy-policy`, {}, { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 256 * 1024 }),
    safeFetch(`${origin}/policies/terms-of-service`, {}, { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 256 * 1024 }),
  ]);

  const homeHtml = homeRes.text || "";
  const homeText = stripTags(homeHtml);
  const isPasswordLocked =
    /\/password/i.test(homeRes.url || "") ||
    /enter\s+store\s+using\s+password/i.test(homeText) ||
    homeRes.status === 401;

  let products = [];
  if (productsRes.ok && productsRes.status === 200) {
    try {
      const pj = JSON.parse(productsRes.text);
      if (Array.isArray(pj.products)) products = pj.products;
    } catch {}
  }

  const hasShopifySignature =
    /cdn\.shopify\.com|Shopify\.theme|shopify-section/i.test(homeHtml) ||
    products.length > 0 ||
    homeRes.headers?.get?.("x-shopid");

  if (!hasShopifySignature && !homeRes.ok) {
    return {
      ok: false,
      mode: "gmc",
      isShopify: false,
      domain,
      origin,
      error: "Could not reach this storefront over HTTPS.",
    };
  }

  // Pick a top in-stock product for PDP consistency + checkout check
  let sampleProduct = null;
  let sampleVariant = null;
  for (const p of products) {
    const availV = (p.variants || []).find((v) => v.available);
    if (availV) {
      sampleProduct = p;
      sampleVariant = availV;
      break;
    }
  }
  if (!sampleProduct && products.length > 0) {
    sampleProduct = products[0];
    sampleVariant = (products[0].variants || [])[0] || null;
  }

  // Discover fallback links for contact / refund / shipping if standard endpoints missed
  const contactUrl =
    discoverLink(homeHtml, origin, /\/(pages\/)?contact(-us)?(\/|\?|$)/i) || `${origin}/pages/contact`;
  const altRefundUrl =
    refundRes.status === 200
      ? null
      : discoverLink(homeHtml, origin, /\/(pages|policies)\/[^"'#]*(return|refund)/i);
  const altShippingUrl =
    shippingRes.status === 200
      ? null
      : discoverLink(homeHtml, origin, /\/(pages|policies)\/[^"'#]*(shipping|delivery)/i);
  const pdpUrl = sampleProduct ? `${origin}/products/${sampleProduct.handle}` : null;

  // Wave 2: Contact page + PDP HTML + any fallback policy pages in parallel
  const [contactRes, pdpRes, altRefundRes, altShippingRes] = await Promise.all([
    safeFetch(contactUrl, {}, { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 256 * 1024 }),
    pdpUrl
      ? safeFetch(pdpUrl, {}, { ...fetchCtx, stageTimeoutMs: 4000, maxBytes: 768 * 1024 })
      : Promise.resolve({ ok: false, status: 0, text: "" }),
    altRefundUrl
      ? safeFetch(altRefundUrl, {}, { ...fetchCtx, stageTimeoutMs: 3000, maxBytes: 256 * 1024 })
      : Promise.resolve({ ok: false, status: 0, text: "" }),
    altShippingUrl
      ? safeFetch(altShippingUrl, {}, { ...fetchCtx, stageTimeoutMs: 3000, maxBytes: 256 * 1024 })
      : Promise.resolve({ ok: false, status: 0, text: "" }),
  ]);

  const effectiveRefund = refundRes.status === 200 ? refundRes : altRefundRes;
  const effectiveShipping = shippingRes.status === 200 ? shippingRes : altShippingRes;

  // Wave 3: Optional live checkout & US shipping rate probe
  const checkoutProbe = {
    skippedByUser: !includeCartProbe,
    ok: false,
    addStatus: 0,
    checkoutStatus: 0,
    shippingRateStatus: 0,
    shippingRateCount: 0,
    shippingSample: [],
  };

  if (includeCartProbe && sampleVariant?.id && !isPasswordLocked) {
    const addRes = await safeFetch(
      `${origin}/cart/add.js`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ items: [{ id: sampleVariant.id, quantity: 1 }] }),
      },
      { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 128 * 1024, followRedirects: false }
    );
    checkoutProbe.addStatus = addRes.status;
    const cookie = getSetCookies(addRes.headers);

    if (addRes.status === 200) {
      const [ckRes, srRes] = await Promise.all([
        safeFetch(
          `${origin}/checkout`,
          { method: "GET", headers: cookie ? { Cookie: cookie } : {} },
          { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 64 * 1024, followRedirects: false }
        ),
        safeFetch(
          `${origin}/cart/shipping_rates.json?shipping_address%5Bzip%5D=80202&shipping_address%5Bcountry%5D=United%20States&shipping_address%5Bprovince%5D=Colorado`,
          { method: "GET", headers: { Accept: "application/json", ...(cookie ? { Cookie: cookie } : {}) } },
          { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 128 * 1024, followRedirects: false }
        ),
      ]);
      checkoutProbe.checkoutStatus = ckRes.status;
      checkoutProbe.shippingRateStatus = srRes.status;
      const ckLoc = ckRes.headers?.get?.("location") || "";
      checkoutProbe.ok =
        (ckRes.status === 302 || ckRes.status === 200) && !/\/password|\/404/i.test(ckLoc);

      if (srRes.status === 200) {
        try {
          const sj = JSON.parse(srRes.text);
          const rates = Array.isArray(sj.shipping_rates) ? sj.shipping_rates : [];
          checkoutProbe.shippingRateCount = rates.length;
          checkoutProbe.shippingSample = rates.slice(0, 3).map((r) => ({
            name: String(r.name || ""),
            price: String(r.price ?? ""),
            currency: String(r.currency || "USD"),
          }));
        } catch {}
      }

      // Always clean up ephemeral cart
      await safeFetch(
        `${origin}/cart/clear.js`,
        { method: "POST", headers: cookie ? { Cookie: cookie } : {} },
        { ...fetchCtx, stageTimeoutMs: 1800, maxBytes: 16 * 1024, followRedirects: false }
      );
    }
  }

  // ===== EVALUATE 8 GMC MISREPRESENTATION CHECKS =====
  const checks = [];
  const addCheck = (id, label, max, earned, status, severity, evidence, fix) => {
    checks.push({ id, label, max, earned, status, severity, evidence, fix });
  };

  // 1. Contact Transparency (18 pts)
  const contactText = contactRes.status === 200 ? stripTags(contactRes.text) : "";
  const combinedContactHtml = `${homeHtml}\n${contactRes.status === 200 ? contactRes.text : ""}`;
  const combinedContactText = `${homeText}\n${contactText}`;
  const emails = extractEmails(combinedContactText + " " + combinedContactHtml);
  const domainEmail = emails.find((e) => e.endsWith(`@${rootDomain}`) || e.endsWith(`.${rootDomain}`)) || null;
  const freeEmail = emails.find((e) => FREE_MAIL_DOMAINS.has(e.split("@")[1])) || null;
  const anyEmail = domainEmail || emails[0] || null;
  const phone = detectPhone(combinedContactHtml, combinedContactText);
  const address = detectPhysicalAddress(combinedContactText);
  const contactChannels = [anyEmail ? "email" : null, phone ? "phone" : null, address ? "address" : null].filter(Boolean);

  if (contactChannels.length >= 2 && domainEmail && !freeEmail) {
    addCheck(
      "contact_transparency",
      "Business Contact Info (Email / Phone / Address)",
      18,
      contactChannels.length === 3 ? 18 : 15,
      "PASS",
      "LOW",
      `Found ${contactChannels.length}/3 visible channels: email (${domainEmail})${phone ? `, phone (${phone})` : ""}${address ? `, address (${address})` : ""}.`,
      contactChannels.length < 3
        ? "Optional boost: add the missing third channel (physical business address + phone + domain email) in both footer and Contact Us page."
        : null
    );
  } else if (contactChannels.length >= 2 && freeEmail && !domainEmail) {
    addCheck(
      "contact_transparency",
      "Business Contact Info (Email / Phone / Address)",
      18,
      9,
      "WARN",
      "HIGH",
      `Detected free webmail (${freeEmail}) instead of a custom @${rootDomain} business email. Channels found: ${contactChannels.join(", ")}.`,
      `Replace ${freeEmail} with a domain-matched support email (e.g. support@${rootDomain}) across your footer, Contact Us page, and Google Merchant Center Business Info.`
    );
  } else if (contactChannels.length === 1) {
    addCheck(
      "contact_transparency",
      "Business Contact Info (Email / Phone / Address)",
      18,
      6,
      "FAIL",
      "CRITICAL",
      `Only 1 contact method visible (${contactChannels[0]}: ${anyEmail || phone || address}). Google requires at least 2 of 3 (physical address, phone number, business email) clearly visible before checkout.`,
      `Add at least two verifiable contact methods (domain email support@${rootDomain} + physical business address + phone number) directly in your store footer and Contact Us page.`
    );
  } else {
    addCheck(
      "contact_transparency",
      "Business Contact Info (Email / Phone / Address)",
      18,
      0,
      "FAIL",
      "CRITICAL",
      `Could not detect a visible business email, phone number, or street address on the homepage or Contact page (${contactRes.status || "not found"}). Top trigger for GMC Misrepresentation suspension.`,
      `Publish a dedicated Contact Us page and put your business email (support@${rootDomain}), business phone number, and real street address in the site-wide footer.`
    );
  }

  // 2. Return & Refund Policy (16 pts)
  const refundText = effectiveRefund.status === 200 ? stripTags(effectiveRefund.text) : "";
  const refundPlaceholders = detectPlaceholders(refundText);
  const hasReturnWindow = /\b\d{1,3}\s*-?\s*days?\b|\bwithin\s+(?:seven|fourteen|thirty|sixty|ninety)\s+days?\b/i.test(refundText);
  const hasRefundTerms = /\brefund/i.test(refundText) && /\breturn/i.test(refundText);
  const footerLinksRefund = /href=["'][^"']*(?:refund|return)[^"']*["']/i.test(homeHtml);

  if (effectiveRefund.status === 200 && refundText.length >= 350 && refundPlaceholders.length === 0 && hasReturnWindow && hasRefundTerms) {
    addCheck(
      "refund_policy",
      "Return & Refund Policy Completeness",
      16,
      footerLinksRefund ? 16 : 13,
      "PASS",
      "LOW",
      `Live refund policy (${refundText.length} chars) with explicit return window and zero template placeholders.${footerLinksRefund ? " Linked from homepage." : " Not directly linked on homepage."}`,
      footerLinksRefund ? null : "Add a direct link to your Return & Refund Policy in your global footer menu."
    );
  } else if (effectiveRefund.status === 200 && refundPlaceholders.length > 0) {
    addCheck(
      "refund_policy",
      "Return & Refund Policy Completeness",
      16,
      4,
      "FAIL",
      "CRITICAL",
      `Refund policy contains unedited template placeholders: ${refundPlaceholders.join(", ")}. Google immediately flags unfinished template policies as Misrepresentation.`,
      "Edit Shopify Admin -> Settings -> Policies -> Return and refund policy and replace every bracketed placeholder with your real policy details."
    );
  } else if (effectiveRefund.status === 200) {
    addCheck(
      "refund_policy",
      "Return & Refund Policy Completeness",
      16,
      8,
      "WARN",
      "MEDIUM",
      `Refund policy is reachable (${refundText.length} chars), but ${!hasReturnWindow ? "no explicit day-count return window was detected" : "content appears thin (<350 chars)"}.`,
      "State exact return window (e.g. 30 days), item condition, who pays return shipping, and refund processing timeline (e.g. 5–7 business days), and match your GMC Return Policy settings."
    );
  } else {
    addCheck(
      "refund_policy",
      "Return & Refund Policy Completeness",
      16,
      0,
      "FAIL",
      "CRITICAL",
      `No public Return & Refund policy found at /policies/refund-policy (HTTP ${refundRes.status}) or linked from homepage.`,
      "Publish your Return & Refund policy in Shopify Admin -> Settings -> Policies and link it clearly in your site footer."
    );
  }

  // 3. Shipping Policy & Transit Times (14 pts)
  const shipText = effectiveShipping.status === 200 ? stripTags(effectiveShipping.text) : "";
  const shipPlaceholders = detectPlaceholders(shipText);
  const hasTransitTime = /\b\d+\s*(?:-|to|–)?\s*\d*\s*(?:business\s+)?days?\b|\bweeks?\b|\bhandling\b|\bprocessing\b/i.test(shipText);

  if (effectiveShipping.status === 200 && shipText.length >= 250 && shipPlaceholders.length === 0 && hasTransitTime) {
    addCheck(
      "shipping_policy",
      "Shipping Policy & Delivery Timeframes",
      14,
      14,
      "PASS",
      "LOW",
      `Live shipping policy (${shipText.length} chars) with explicit handling/transit timeframes and zero placeholders.`,
      null
    );
  } else if (effectiveShipping.status === 200) {
    addCheck(
      "shipping_policy",
      "Shipping Policy & Delivery Timeframes",
      14,
      7,
      "WARN",
      "MEDIUM",
      `Shipping policy found (${shipText.length} chars), but ${shipPlaceholders.length ? `contains placeholders (${shipPlaceholders.join(", ")})` : !hasTransitTime ? "missing explicit processing/transit day counts" : "text is very brief"}.`,
      "State exact order cut-off time, handling days, transit days, shipping cost/free-shipping threshold, and ensure they match your GMC Shipping settings 100%."
    );
  } else {
    addCheck(
      "shipping_policy",
      "Shipping Policy & Delivery Timeframes",
      14,
      0,
      "FAIL",
      "HIGH",
      `No public Shipping Policy found at /policies/shipping-policy (HTTP ${shippingRes.status}) or linked on homepage.`,
      "Create a Shipping Policy in Shopify Admin -> Settings -> Policies detailing handling time, transit time, carriers, and rates, then link it in your footer."
    );
  }

  // 4. Privacy & Terms Legal Coverage (10 pts)
  const privText = privacyRes.status === 200 ? stripTags(privacyRes.text) : "";
  const termText = termsRes.status === 200 ? stripTags(termsRes.text) : "";
  const privOk = privacyRes.status === 200 && privText.length >= 300 && detectPlaceholders(privText).length === 0;
  const termOk = termsRes.status === 200 && termText.length >= 300 && detectPlaceholders(termText).length === 0;

  if (privOk && termOk) {
    addCheck(
      "legal_policies",
      "Privacy Policy & Terms of Service",
      10,
      10,
      "PASS",
      "LOW",
      `Both /policies/privacy-policy (${privText.length} chars) and /policies/terms-of-service (${termText.length} chars) are live and clean.`,
      null
    );
  } else if (privOk || termOk) {
    addCheck(
      "legal_policies",
      "Privacy Policy & Terms of Service",
      10,
      5,
      "WARN",
      "MEDIUM",
      `${privOk ? "Privacy Policy OK" : "Privacy Policy missing/incomplete"}; ${termOk ? "Terms of Service OK" : "Terms of Service missing/incomplete"}.`,
      "Publish both Privacy Policy and Terms of Service in Shopify Settings -> Policies without template placeholders, and link them in the footer."
    );
  } else {
    addCheck(
      "legal_policies",
      "Privacy Policy & Terms of Service",
      10,
      0,
      "FAIL",
      "HIGH",
      `Standard Shopify Privacy Policy (HTTP ${privacyRes.status}) and Terms of Service (HTTP ${termsRes.status}) were not both cleanly published.`,
      "Enable and customize both Privacy Policy and Terms of Service under Shopify Settings -> Policies."
    );
  }

  // 5. Price & Stock Consistency (PDP JSON-LD vs Shopify Product API) (16 pts)
  const pdpHtml = pdpRes.status === 200 ? pdpRes.text : "";
  const pdpBlocks = extractJsonLd(pdpHtml);
  const ldOffer = extractOfferPriceFromJsonLd(pdpBlocks);
  const apiPrices = (sampleProduct?.variants || [])
    .map((v) => Number(v.price))
    .filter((n) => Number.isFinite(n));
  const minApiPrice = apiPrices.length ? Math.min(...apiPrices) : null;
  const maxApiPrice = apiPrices.length ? Math.max(...apiPrices) : null;

  let priceConsistent = false;
  if (ldOffer.found && ldOffer.prices.length > 0 && apiPrices.length > 0) {
    priceConsistent = ldOffer.prices.some((p) => apiPrices.some((ap) => Math.abs(p - ap) <= 0.05));
  }
  const stockConsistent =
    !ldOffer.availability ||
    (sampleVariant?.available
      ? /InStock|PreOrder|LimitedAvailability/i.test(ldOffer.availability)
      : /OutOfStock|SoldOut/i.test(ldOffer.availability));

  if (!sampleProduct || pdpRes.status !== 200) {
    addCheck(
      "price_stock_consistency",
      "Landing Page Price & Stock Consistency",
      16,
      8,
      "WARN",
      "MEDIUM",
      `Could not sample a public product page for automated price verification (products=${products.length}, PDP HTTP ${pdpRes.status}).`,
      "Verify that every product landing page displays the exact same price, currency, and availability as your Google Merchant Center feed."
    );
  } else if (priceConsistent && stockConsistent && ldOffer.currency) {
    addCheck(
      "price_stock_consistency",
      "Landing Page Price & Stock Consistency",
      16,
      16,
      "PASS",
      "LOW",
      `Tested "${sampleProduct.title}": JSON-LD price (${ldOffer.prices[0]} ${ldOffer.currency}) matches live Shopify variant API ($${minApiPrice}${maxApiPrice !== minApiPrice ? `–$${maxApiPrice}` : ""}) and stock status aligns.`,
      null
    );
  } else if (!ldOffer.found || ldOffer.prices.length === 0) {
    addCheck(
      "price_stock_consistency",
      "Landing Page Price & Stock Consistency",
      16,
      7,
      "WARN",
      "HIGH",
      `Tested "${sampleProduct.title}": missing or incomplete Product JSON-LD Offer price/currency in raw HTML (Googlebot uses this to cross-check feed prices).`,
      "Output clean schema.org Product + Offer JSON-LD with exact variant price, priceCurrency, and InStock/OutOfStock availability in sections/main-product.liquid."
    );
  } else {
    addCheck(
      "price_stock_consistency",
      "Landing Page Price & Stock Consistency",
      16,
      3,
      "FAIL",
      "CRITICAL",
      `Mismatch on "${sampleProduct.title}": JSON-LD reported ${ldOffer.prices.join("/")} ${ldOffer.currency || "?"} (${ldOffer.availability || "no stock tag"}) vs Shopify variant API $${minApiPrice}–$${maxApiPrice} (available=${Boolean(sampleVariant?.available)}).`,
      "Fix theme structured data or multi-currency rounding so landing-page HTML, JSON-LD, and GMC feed prices match to the cent."
    );
  }

  // 6. Live Checkout & Shipping Quote Check (12 pts)
  if (checkoutProbe.skippedByUser) {
    addCheck(
      "checkout_shipping_live",
      "Live Checkout & US Shipping Quote",
      12,
      8,
      "WARN",
      "LOW",
      "Skipped because optional live cart probe was unchecked. Re-check it to verify live add-to-cart, checkout reachability, and US shipping quote.",
      null
    );
  } else if (checkoutProbe.ok && checkoutProbe.shippingRateStatus === 200 && checkoutProbe.shippingRateCount > 0) {
    const sampleStr = checkoutProbe.shippingSample.map((r) => `${r.name}: ${r.price} ${r.currency}`).join(" | ");
    addCheck(
      "checkout_shipping_live",
      "Live Checkout & US Shipping Quote",
      12,
      12,
      "PASS",
      "LOW",
      `Add-to-cart (200) -> Checkout (${checkoutProbe.checkoutStatus}) healthy; US shipping quote returned ${checkoutProbe.shippingRateCount} rate(s): ${sampleStr}.`,
      null
    );
  } else if (checkoutProbe.ok) {
    addCheck(
      "checkout_shipping_live",
      "Live Checkout & US Shipping Quote",
      12,
      7,
      "WARN",
      "MEDIUM",
      `Checkout reachable (HTTP ${checkoutProbe.checkoutStatus}), but US shipping quote returned HTTP ${checkoutProbe.shippingRateStatus} (${checkoutProbe.shippingRateCount} rates).`,
      "If targeting US Google Shopping, verify your Shopify Shipping Zones cover US states and return valid checkout rates matching your GMC Shipping setup."
    );
  } else {
    addCheck(
      "checkout_shipping_live",
      "Live Checkout & US Shipping Quote",
      12,
      2,
      "FAIL",
      "CRITICAL",
      `Live checkout test did not complete cleanly (add-to-cart HTTP ${checkoutProbe.addStatus}, checkout HTTP ${checkoutProbe.checkoutStatus}). Broken checkout causes instant GMC disapproval.`,
      "Test adding an in-stock item to cart in an incognito browser and confirm checkout loads without login gates or broken apps."
    );
  }

  // 7. Storefront Trust & Anti-Template Hygiene (8 pts)
  const homePlaceholders = detectPlaceholders(homeText);
  const copyOfHandles = products.filter((p) => /^copy-of-/i.test(String(p.handle || ""))).map((p) => p.handle);
  const fakeUrgencyHit =
    /(?:only\s+\d+\s+left\s+in\s+stock.*hurry|bought\s+this\s+\d+\s+minutes?\s+ago|sale\s+ends\s+in\s+0\d:)/i.test(
      homeText + " " + stripTags(pdpHtml)
    );
  const hygieneIssues = [];
  if (isPasswordLocked) hygieneIssues.push("Storefront is password-protected");
  if (homePlaceholders.length > 0) hygieneIssues.push(`Template placeholder text (${homePlaceholders.join(", ")})`);
  if (copyOfHandles.length > 0) hygieneIssues.push(`Unedited product handle(s): ${copyOfHandles.slice(0, 2).join(", ")}`);
  if (fakeUrgencyHit) hygieneIssues.push("Aggressive countdown / fake scarcity copy detected");

  if (hygieneIssues.length === 0) {
    addCheck(
      "trust_hygiene",
      "Storefront Trust & Template Hygiene",
      8,
      8,
      "PASS",
      "LOW",
      "Public storefront (no password lock), no template placeholders, clean product URL handles, and no obvious fake-urgency spam.",
      null
    );
  } else {
    addCheck(
      "trust_hygiene",
      "Storefront Trust & Template Hygiene",
      8,
      isPasswordLocked ? 0 : 3,
      isPasswordLocked || homePlaceholders.length > 0 ? "FAIL" : "WARN",
      isPasswordLocked ? "CRITICAL" : "MEDIUM",
      `Detected trust/hygiene risk(s): ${hygieneIssues.join("; ")}.`,
      "Remove placeholder copy, rename any 'copy-of-' product URL handles, disable fake countdown timers, and ensure the store is publicly accessible without a password."
    );
  }

  // 8. Custom Domain & Brand Footprint (6 pts)
  const isMyShopifyPrimary = /\.myshopify\.com$/i.test(domain);
  const hasAboutLink = Boolean(discoverLink(homeHtml, origin, /\/(pages\/)?about|our-story|story/i));
  const hasSocialLinks = /(?:instagram\.com|facebook\.com|youtube\.com|tiktok\.com|pinterest\.com|x\.com|twitter\.com|linkedin\.com)\/[a-z0-9._-]+/i.test(
    homeHtml
  );

  if (!isMyShopifyPrimary && hasAboutLink && hasSocialLinks) {
    addCheck(
      "brand_footprint",
      "Custom Domain & Brand Footprint",
      6,
      6,
      "PASS",
      "LOW",
      `Custom domain (${domain}), dedicated About/Story link, and active social profile links detected.`,
      null
    );
  } else if (isMyShopifyPrimary) {
    addCheck(
      "brand_footprint",
      "Custom Domain & Brand Footprint",
      6,
      1,
      "FAIL",
      "HIGH",
      `Store is running on a raw .myshopify.com subdomain (${domain}), which sharply increases GMC Misrepresentation risk.`,
      "Connect a real branded custom domain (and matching business email) before applying to Google Merchant Center."
    );
  } else {
    addCheck(
      "brand_footprint",
      "Custom Domain & Brand Footprint",
      6,
      4,
      "WARN",
      "LOW",
      `Custom domain (${domain}) OK, but ${!hasAboutLink ? "no About Us page link found" : ""}${!hasAboutLink && !hasSocialLinks ? " and " : ""}${!hasSocialLinks ? "no social links detected in homepage HTML" : ""}.`,
      "Add a genuine About Us page (who runs the brand, where you ship from) and link your real brand social accounts in the footer."
    );
  }

  const gmcScore = checks.reduce((s, c) => s + c.earned, 0);
  const criticalCount = checks.filter((c) => c.severity === "CRITICAL").length;
  const highCount = checks.filter((c) => c.severity === "HIGH").length;

  let riskLevel = "LOW";
  if (criticalCount > 0 || gmcScore < 65) riskLevel = "HIGH";
  else if (highCount > 0 || gmcScore < 85) riskLevel = "MEDIUM";

  const grade =
    gmcScore >= 90 ? "A" : gmcScore >= 80 ? "B" : gmcScore >= 65 ? "C" : gmcScore >= 50 ? "D" : "F";

  return {
    ok: true,
    mode: "gmc",
    isShopify: Boolean(hasShopifySignature),
    domain,
    origin,
    checkedAt: new Date().toISOString(),
    elapsedMs: Date.now() - startedAll,
    gmcScore,
    grade,
    riskLevel,
    criticalCount,
    highCount,
    summary: {
      email: anyEmail,
      isFreeEmail: Boolean(freeEmail && !domainEmail),
      phone,
      address,
      refundPolicyOk: effectiveRefund.status === 200 && refundText.length >= 350,
      shippingPolicyOk: effectiveShipping.status === 200 && shipText.length >= 250,
      priceConsistent,
      checkoutOk: checkoutProbe.ok,
    },
    checkoutProbe,
    breakdown: checks,
  };
}
