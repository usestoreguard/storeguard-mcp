/**
 * StoreGuard Shopify App, Theme & Script Bloat Detector
 * Runtime-agnostic (Cloudflare Pages Functions + Node >=20 + MCP Server). Zero node:* imports.
 * Reuses hardened safeFetch from ./audit-core.mjs.
 */

import { safeFetch } from "./audit-core.mjs";

const TOTAL_BUDGET_MS = 12000;

const APP_SIGNATURES = [
  // Email & SMS
  { id: "klaviyo", name: "Klaviyo", category: "Email & SMS", re: /static\.klaviyo\.com|klaviyo\.js|a\.klaviyo\.com/i },
  { id: "omnisend", name: "Omnisend", category: "Email & SMS", re: /omnisnippet1\.com|omnisend\.com/i },
  { id: "attentive", name: "Attentive SMS", category: "Email & SMS", re: /cdn\.attn\.tv|attentivemobile/i },
  { id: "postscript", name: "Postscript SMS", category: "Email & SMS", re: /sdk\.postscript\.io|postscript\.io/i },
  { id: "smsbump", name: "Yotpo SMSBump", category: "Email & SMS", re: /smsbump\.com/i },
  { id: "privy", name: "Privy Popups", category: "Email & SMS", re: /widget\.privy\.com|privy\.com\/assets/i },
  { id: "justuno", name: "Justuno", category: "Email & SMS", re: /cdn\.jst\.ai|justuno/i },
  { id: "mailchimp", name: "Mailchimp", category: "Email & SMS", re: /chimpstatic\.com|mc\.us\d+\.list-manage/i },
  { id: "drip", name: "Drip", category: "Email & SMS", re: /tag\.getdrip\.com/i },

  // Reviews & Social Proof
  { id: "judgeme", name: "Judge.me Reviews", category: "Reviews & UGC", re: /cdn\.judge\.me|jdgm-widget/i },
  { id: "yotpo", name: "Yotpo Reviews", category: "Reviews & UGC", re: /staticw2\.yotpo\.com|cdn-widgetsrepository\.yotpo\.com/i },
  { id: "okendo", name: "Okendo Reviews", category: "Reviews & UGC", re: /cdn-static\.okendo\.io|oke-reviews/i },
  { id: "loox", name: "Loox Photo Reviews", category: "Reviews & UGC", re: /loox\.io\/widget/i },
  { id: "stamped", name: "Stamped.io", category: "Reviews & UGC", re: /cdn1\.stamped\.io|stamped-main-widget/i },
  { id: "junip", name: "Junip Reviews", category: "Reviews & UGC", re: /juniphq\.com|junip-product-summary/i },
  { id: "reviewsio", name: "REVIEWS.io", category: "Reviews & UGC", re: /widget\.reviews\.io/i },
  { id: "bazaarvoice", name: "Bazaarvoice", category: "Reviews & UGC", re: /apps\.bazaarvoice\.com/i },
  { id: "trustpilot", name: "Trustpilot", category: "Reviews & UGC", re: /widget\.trustpilot\.com/i },
  { id: "foursixty", name: "Foursixty / UGC", category: "Reviews & UGC", re: /foursixty\.com/i },

  // Subscriptions & Loyalty
  { id: "recharge", name: "Recharge Subscriptions", category: "Subscriptions & Loyalty", re: /static\.rechargecdn\.com|rechargepayments\.com/i },
  { id: "skio", name: "Skio Subscriptions", category: "Subscriptions & Loyalty", re: /skio\.com|skio-plan-picker/i },
  { id: "loop_subs", name: "Loop Subscriptions", category: "Subscriptions & Loyalty", re: /loopwork\.co|loop-subscriptions/i },
  { id: "smile", name: "Smile.io Loyalty", category: "Subscriptions & Loyalty", re: /js\.smile\.io|smile-ui-container/i },
  { id: "loyaltylion", name: "LoyaltyLion", category: "Subscriptions & Loyalty", re: /sdk\.loyaltylion\.net/i },
  { id: "riseai", name: "Rise.ai Gift Cards", category: "Subscriptions & Loyalty", re: /str\.rise-ai\.com/i },

  // Support & Chat
  { id: "gorgias", name: "Gorgias Helpdesk", category: "Support & Chat", re: /config\.gorgias\.chat|gorgias\.io/i },
  { id: "zendesk", name: "Zendesk", category: "Support & Chat", re: /static\.zdassets\.com|zendesk\.com\/embeddable/i },
  { id: "shopify_inbox", name: "Shopify Inbox", category: "Support & Chat", re: /shopify-chat|inbox\.shopify\.com|shopifychat/i },
  { id: "tidio", name: "Tidio Chat", category: "Support & Chat", re: /code\.tidio\.co/i },
  { id: "intercom", name: "Intercom", category: "Support & Chat", re: /widget\.intercom\.io/i },
  { id: "gladly", name: "Gladly", category: "Support & Chat", re: /cdn\.gladly\.com/i },
  { id: "reamaze", name: "Re:amaze", category: "Support & Chat", re: /cdn\.reamaze\.com/i },

  // Upsell, Cart & Personalization
  { id: "rebuy", name: "Rebuy Engine", category: "Upsell & Cart", re: /cdn\.rebuyengine\.com|rebuy-widget/i },
  { id: "nosto", name: "Nosto Personalization", category: "Upsell & Cart", re: /connect\.nosto\.com/i },
  { id: "aftersell", name: "AfterSell / Rokt", category: "Upsell & Cart", re: /aftersell\.app/i },
  { id: "zipify", name: "Zipify / OCU", category: "Upsell & Cart", re: /zipify\.com|oneclickupsell/i },
  { id: "bold", name: "Bold Commerce", category: "Upsell & Cart", re: /static\.boldcommerce\.com|boldapps\.net/i },
  { id: "slide_cart", name: "UpCart / Slide Cart", category: "Upsell & Cart", re: /upcart|apphq\.co/i },

  // Search & Page Builders
  { id: "algolia", name: "Algolia Search", category: "Search & Merchandising", re: /algoliasearch|algolia\.net/i },
  { id: "searchspring", name: "Searchspring", category: "Search & Merchandising", re: /cdn\.searchspring\.net/i },
  { id: "boost", name: "Boost AI Search & Filter", category: "Search & Merchandising", re: /boost-pfs|boostcommerce\.net/i },
  { id: "pagefly", name: "PageFly Page Builder", category: "Search & Merchandising", re: /cdn\.pagefly\.io|__pf/i },
  { id: "gempages", name: "GemPages", category: "Search & Merchandising", re: /gempages\.net|gf_page/i },
  { id: "shogun", name: "Shogun Page Builder", category: "Search & Merchandising", re: /getshogun\.com|shogun-root/i },
  { id: "replo", name: "Replo Landing Pages", category: "Search & Merchandising", re: /replo\.app|replo-section/i },

  // Shipping, Returns & BNPL
  { id: "route", name: "Route Shipping Protection", category: "Shipping & Payments", re: /cdn\.routeapp\.io/i },
  { id: "loop_returns", name: "Loop Returns", category: "Shipping & Payments", re: /loopreturns\.com/i },
  { id: "aftership", name: "AfterShip Tracking", category: "Shipping & Payments", re: /aftership\.com|automizely/i },
  { id: "malomo", name: "Malomo Order Tracking", category: "Shipping & Payments", re: /gomalomo\.com/i },
  { id: "klarna", name: "Klarna BNPL", category: "Shipping & Payments", re: /x\.klarnacdn\.net|klarna-placement/i },
  { id: "affirm", name: "Affirm BNPL", category: "Shipping & Payments", re: /cdn1\.affirm\.com|affirm-as-low-as/i },
  { id: "afterpay", name: "Afterpay / Clearpay", category: "Shipping & Payments", re: /js\.afterpay\.com|static\.afterpay\.com/i },

  // Analytics, Attribution & Ad Pixels
  { id: "triplewhale", name: "Triple Whale", category: "Analytics & Pixels", re: /api\.config-security\.com|triplewhale|TriplePixel/i },
  { id: "elevar", name: "Elevar Server-Side Tracking", category: "Analytics & Pixels", re: /getelevar\.com|ElevarGtmSuite/i },
  { id: "northbeam", name: "Northbeam", category: "Analytics & Pixels", re: /j\.northbeam\.io/i },
  { id: "clarity", name: "Microsoft Clarity", category: "Analytics & Pixels", re: /clarity\.ms\/tag/i },
  { id: "hotjar", name: "Hotjar", category: "Analytics & Pixels", re: /static\.hotjar\.com/i },
  { id: "gtm", name: "Google Tag Manager", category: "Analytics & Pixels", re: /googletagmanager\.com\/gtm\.js/i },
  { id: "ga4", name: "Google Analytics 4", category: "Analytics & Pixels", re: /googletagmanager\.com\/gtag\/js|G-[A-Z0-9]{8,}/i },
  { id: "meta_pixel", name: "Meta / Facebook Pixel", category: "Analytics & Pixels", re: /connect\.facebook\.net\/[^"']*fbevents\.js|fbq\(/i },
  { id: "tiktok_pixel", name: "TikTok Pixel", category: "Analytics & Pixels", re: /analytics\.tiktok\.com|ttq\.load/i },
  { id: "pinterest_tag", name: "Pinterest Tag", category: "Analytics & Pixels", re: /s\.pinimg\.com\/ct\/core\.js|pintrk\(/i },
  { id: "snap_pixel", name: "Snapchat Pixel", category: "Analytics & Pixels", re: /sc-static\.net\/scevent\.min\.js/i },
  { id: "onetrust", name: "OneTrust / Cookie Consent", category: "Analytics & Pixels", re: /cdn\.cookielaw\.org|otSDKStub/i },
  { id: "pandectes", name: "Pandectes GDPR", category: "Analytics & Pixels", re: /pandectes/i },
  { id: "accessibe", name: "accessiBe / Accessibility", category: "Analytics & Pixels", re: /acsbapp\.com|userway\.org/i },
];

function extractThemeInfo(html) {
  const m = (html || "").match(/Shopify\.theme\s*=\s*(\{[\s\S]*?\});/i);
  let theme = { name: null, id: null, themeStoreId: null, role: null, isCustomOrModified: false };
  if (m) {
    try {
      const parsed = JSON.parse(m[1]);
      theme.name = parsed.name || null;
      theme.id = parsed.id || null;
      theme.themeStoreId = parsed.theme_store_id ?? null;
      theme.role = parsed.role || null;
      theme.isCustomOrModified = parsed.theme_store_id === null || parsed.theme_store_id === undefined;
    } catch {
      const nameM = m[1].match(/"name"\s*:\s*"([^"]+)"/);
      const storeIdM = m[1].match(/"theme_store_id"\s*:\s*(\d+|null)/);
      if (nameM) theme.name = nameM[1];
      if (storeIdM) {
        theme.themeStoreId = storeIdM[1] === "null" ? null : Number(storeIdM[1]);
        theme.isCustomOrModified = theme.themeStoreId === null;
      }
    }
  }
  return theme;
}

function extractAsyncLoadUrls(html) {
  const m = (html || "").match(/var\s+urls\s*=\s*\[([\s\S]*?)\];/i);
  if (!m) return [];
  const urls = [];
  const strRe = /"((?:\\.|[^"\\])+)"/g;
  let sm;
  while ((sm = strRe.exec(m[1])) !== null) {
    const clean = sm[1].replace(/\\\//g, "/").replace(/\\u0026/g, "&");
    if (clean.startsWith("http") || clean.startsWith("//")) {
      urls.push(clean.startsWith("//") ? `https:${clean}` : clean);
    }
  }
  return urls;
}

function analyzeScripts(html, ownHost) {
  const headMatch = (html || "").match(/<head[\s\S]*?<\/head>/i);
  const headHtml = headMatch ? headMatch[0] : "";

  const scriptTags = [...(html || "").matchAll(/<script\b([^>]*)>/gi)];
  const headScriptTags = [...headHtml.matchAll(/<script\b([^>]*)>/gi)];

  const externalDomains = new Set();
  const thirdPartyScripts = [];
  let renderBlockingHeadScripts = 0;
  const renderBlockingList = [];

  for (const m of scriptTags) {
    const attrs = m[1] || "";
    const srcM = attrs.match(/\bsrc=["']([^"']+)["']/i);
    if (!srcM) continue;
    const rawSrc = srcM[1];
    try {
      const u = new URL(rawSrc.startsWith("//") ? `https:${rawSrc}` : rawSrc, `https://${ownHost}`);
      const h = u.hostname.toLowerCase();
      const isFirstParty = h === ownHost || h.endsWith(`.${ownHost}`) || h === "cdn.shopify.com";
      if (!isFirstParty) {
        externalDomains.add(h);
        thirdPartyScripts.push({ host: h, src: u.toString().slice(0, 140) });
      }
    } catch {}
  }

  for (const m of headScriptTags) {
    const attrs = m[1] || "";
    const srcM = attrs.match(/\bsrc=["']([^"']+)["']/i);
    if (!srcM) continue;
    const hasAsyncOrDefer = /\b(?:async|defer)\b/i.test(attrs) || /\btype=["']module["']/i.test(attrs);
    if (!hasAsyncOrDefer) {
      renderBlockingHeadScripts++;
      renderBlockingList.push(srcM[1].slice(0, 120));
    }
  }

  const asyncLoadUrls = extractAsyncLoadUrls(html);
  const asyncLoadHosts = [];
  for (const u of asyncLoadUrls) {
    try {
      const h = new URL(u).hostname.toLowerCase();
      externalDomains.add(h);
      asyncLoadHosts.push({ host: h, url: u.slice(0, 140) });
    } catch {}
  }

  return {
    totalScriptTags: scriptTags.length,
    thirdPartyScriptCount: thirdPartyScripts.length + asyncLoadHosts.length,
    uniqueThirdPartyDomains: [...externalDomains].sort(),
    renderBlockingHeadScripts,
    renderBlockingSample: renderBlockingList.slice(0, 6),
    shopifyAsyncLoadCount: asyncLoadHosts.length,
    shopifyAsyncLoadSample: asyncLoadHosts.slice(0, 12),
  };
}

export async function runAppsAuditCore(origin, validateUrl) {
  const started = Date.now();
  const deadlineAt = started + TOTAL_BUDGET_MS;
  const fetchCtx = { validateUrl, deadlineAt };

  const hostUrl = new URL(origin);
  const domain = hostUrl.hostname.replace(/^www\./, "");

  const [homeRes, productsRes] = await Promise.all([
    safeFetch(origin, {}, { ...fetchCtx, stageTimeoutMs: 5000, maxBytes: 1200 * 1024 }),
    safeFetch(`${origin}/products.json?limit=1`, {}, { ...fetchCtx, stageTimeoutMs: 3500, maxBytes: 128 * 1024 }),
  ]);

  const homeHtml = homeRes.text || "";
  const isShopify =
    /cdn\.shopify\.com|Shopify\.theme|shopify-section/i.test(homeHtml) ||
    Boolean(homeRes.headers?.get?.("x-shopid")) ||
    (productsRes.status === 200 && /"products"\s*:/i.test(productsRes.text || ""));

  if (!homeRes.ok) {
    return {
      ok: false,
      mode: "apps",
      isShopify: false,
      domain,
      origin,
      error: homeRes.error || "Could not fetch storefront HTML.",
    };
  }

  const theme = extractThemeInfo(homeHtml);
  const scripts = analyzeScripts(homeHtml, hostUrl.hostname.toLowerCase());

  // Scan homepage HTML + asyncLoad URLs against all 60+ app signatures
  const scanCorpus = `${homeHtml}\n${scripts.shopifyAsyncLoadSample.map((x) => x.url).join("\n")}`;
  const detectedApps = [];
  for (const sig of APP_SIGNATURES) {
    const m = scanCorpus.match(sig.re);
    if (m) {
      detectedApps.push({
        id: sig.id,
        name: sig.name,
        category: sig.category,
        evidence: m[0].slice(0, 80),
      });
    }
  }

  // Group apps by category
  const byCategory = {};
  for (const app of detectedApps) {
    if (!byCategory[app.category]) byCategory[app.category] = [];
    byCategory[app.category].push(app);
  }

  // Calculate Theme & Script Hygiene Score (0-100)
  const htmlSizeKb = Math.round((homeHtml.length / 1024) * 10) / 10;
  let score = 100;
  const warnings = [];

  if (scripts.renderBlockingHeadScripts > 0) {
    const pen = Math.min(30, scripts.renderBlockingHeadScripts * 8);
    score -= pen;
    warnings.push({
      severity: scripts.renderBlockingHeadScripts >= 3 ? "HIGH" : "MEDIUM",
      title: `${scripts.renderBlockingHeadScripts} render-blocking <script> tag(s) in <head>`,
      detail: `Synchronous scripts in <head> pause page paint for every shopper. Sample: ${scripts.renderBlockingSample.slice(0, 2).join(", ")}`,
      fix: "Add defer or async attributes to non-critical third-party scripts in theme.liquid.",
    });
  }

  if (scripts.shopifyAsyncLoadCount >= 8) {
    const pen = Math.min(25, (scripts.shopifyAsyncLoadCount - 6) * 3);
    score -= pen;
    warnings.push({
      severity: scripts.shopifyAsyncLoadCount >= 12 ? "HIGH" : "MEDIUM",
      title: `${scripts.shopifyAsyncLoadCount} legacy Shopify ScriptTag (asyncLoad) injections detected`,
      detail: "Legacy Shopify ScriptTags often stay behind as 'zombie scripts' even after you think an app is inactive, slowing mobile checkout.",
      fix: "Audit Shopify Admin -> Settings -> Apps and sales channels, remove unused apps, and migrate remaining apps to Shopify App Embeds.",
    });
  }

  if (scripts.uniqueThirdPartyDomains.length >= 15) {
    const pen = Math.min(20, scripts.uniqueThirdPartyDomains.length - 14);
    score -= pen;
    warnings.push({
      severity: scripts.uniqueThirdPartyDomains.length >= 22 ? "HIGH" : "MEDIUM",
      title: `${scripts.uniqueThirdPartyDomains.length} distinct third-party script domains loaded on homepage`,
      detail: "Heavy third-party JS degrades Core Web Vitals (INP/LCP) and raises conflict risk during Shopify checkout updates.",
      fix: "Consolidate overlapping popup, review, and tracking pixels; defer marketing tags via Google Tag Manager or Shopify Customer Events.",
    });
  }

  if (htmlSizeKb > 450) {
    score -= Math.min(15, Math.round((htmlSizeKb - 450) / 50));
    warnings.push({
      severity: htmlSizeKb > 700 ? "HIGH" : "LOW",
      title: `Large raw homepage HTML (${htmlSizeKb} KB)`,
      detail: "Oversized HTML slows TTFB and can cause AI crawlers to truncate your page before reading footer policies or JSON-LD.",
      fix: "Remove inline SVG/CSS bloat and unused theme sections from your homepage template.",
    });
  }

  // Flag overlapping duplicate categories (e.g. 2 review apps or 2 chat widgets!)
  for (const [cat, minDup] of [
    ["Reviews & UGC", 2],
    ["Support & Chat", 2],
    ["Email & SMS", 3],
  ]) {
    const list = byCategory[cat] || [];
    if (list.length >= minDup) {
      score -= 10;
      warnings.push({
        severity: "MEDIUM",
        title: `Possible overlapping apps in ${cat} (${list.map((a) => a.name).join(" + ")})`,
        detail: "Running multiple apps in the same category often means leftover snippets from an old uninstalled app are still loading on every page view.",
        fix: `Check theme.liquid and Shopify App Embeds to remove whichever ${cat} script you no longer pay for.`,
      });
    }
  }

  score = Math.max(15, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "D";

  return {
    ok: true,
    mode: "apps",
    isShopify,
    domain,
    origin,
    checkedAt: new Date().toISOString(),
    elapsedMs: Date.now() - started,
    hygieneScore: score,
    grade,
    htmlSizeKb,
    theme,
    appCount: detectedApps.length,
    detectedApps,
    byCategory,
    scripts,
    warnings,
  };
}
