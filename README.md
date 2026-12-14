# storeguard-mcp

Zero-dependency **Model Context Protocol (MCP) server** for auditing any public Shopify store directly from **Claude Desktop, Cursor, Windsurf, or any MCP-compatible AI agent**.

Built from the open audit engine powering **[StoreGuard](https://storeguard-audit.pages.dev)** and our **[Dec 2026 50-Brand US Shopify AI Readiness Index](https://storeguard-audit.pages.dev/benchmark)**.

---

## What It Checks (3 Live Tools · Zero Shopify Login · Zero Store Edits)

| MCP Tool | What It Inspects |
|---|---|
| `audit_shopify_ai_readiness` | Live `/api/mcp` policy desk query (64% of top 50 US Shopify brands reply blank `[]`), Dec 4 Catalog API fixed-vs-carrier shipping rate check (`/cart/shipping_rates.json`), raw-HTML Product/Review/Shipping JSON-LD, AI bot `robots.txt` rules, and optional ephemeral Add-to-Cart -> Checkout probe (auto-cleared via `/cart/clear.js`). |
| `audit_shopify_gmc_risk` | 8-point **Google Merchant Center (GMC) Misrepresentation** pre-check: footer/Contact page transparency (address, phone, domain-matched email vs free webmail), Refund/Shipping/Privacy/Terms completeness & placeholder leaks, Product JSON-LD vs live Shopify variant price/stock parity, and live checkout health. |
| `detect_shopify_apps` | Detects Shopify theme (`Shopify.theme`), 60+ installed Shopify apps & ad pixels (Klaviyo, Judge.me, Yotpo, Recharge, Gorgias, Triple Whale, etc.), render-blocking `<head>` scripts, and legacy Shopify `asyncLoad` ScriptTag bloat. |

---

## Quick Setup (Claude Desktop / Cursor)

Requires **Node.js `>= 20`**. Zero API keys, zero `npm install` bloat.

Add to your `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "storeguard": {
      "command": "npx",
      "args": ["-y", "github:usestoreguard/storeguard-mcp"]
    }
  }
}
```

### Example Prompts in Claude / Cursor
- *"Audit `rumpl.com` for ChatGPT AI shopping readiness and check if it exposes fixed shipping rates for Shopify's Dec 4 Catalog API."*
- *"Run a Google Merchant Center Misrepresentation pre-check on `mystore.com` before I submit my appeal."*
- *"Detect what Shopify theme, apps, and render-blocking scripts `glossier.com` is running."*

---

## Security & Safety
- **Read-only by default** (`includeCartProbe: false` disables ephemeral cart requests entirely; when enabled, session carts are immediately cleared via `/cart/clear.js`).
- **Strict SSRF protection**: DNS resolution guard + per-hop manual redirect validation blocking loopback, RFC1918 private IPs, cloud metadata (`169.254.169.254`), raw IP literals, non-HTTPS URLs, and custom ports.
- **Hard 14.5s timeout & streaming byte caps** per audit.

---

## Try It in the Browser (No Setup)
- **Live AI Shopping & Checkout Auditor**: https://storeguard-audit.pages.dev
- **GMC Misrepresentation Risk Checker**: https://storeguard-audit.pages.dev/?mode=gmc
- **Shopify Theme, App & Script Detector**: https://storeguard-audit.pages.dev/apps
- **Dec 2026 50-Brand Shopify Benchmark**: https://storeguard-audit.pages.dev/benchmark

Need **24/7 automated hourly monitoring** across 1–50 client Shopify stores (Slack/Email alerts before theme or app updates break checkout, empty `/api/mcp`, or trigger GMC re-suspension)? Request early access on [storeguard-audit.pages.dev](https://storeguard-audit.pages.dev).

## License
MIT
