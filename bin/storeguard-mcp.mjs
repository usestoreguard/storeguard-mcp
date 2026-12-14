#!/usr/bin/env node
/**
 * storeguard-mcp — Zero-dependency Model Context Protocol (MCP) stdio server
 * Audits public Shopify storefronts for:
 *   1. ChatGPT / AI Shopping readiness (/api/mcp, Dec 4 Catalog API shipping, no-JS schema, checkout)
 *   2. Google Merchant Center (GMC) Misrepresentation pre-appeal risk signals
 *   3. Shopify theme, 60+ app/pixel fingerprints, and render-blocking / legacy ScriptTag bloat
 */

import readline from "node:readline";
import { validatePublicShopUrl } from "../lib/ssrf.mjs";
import { runStoreAuditCore } from "../engine/audit-core.mjs";
import { runGmcAuditCore } from "../engine/gmc-core.mjs";
import { runAppsAuditCore } from "../engine/apps-core.mjs";

const SERVER_INFO = {
  name: "storeguard-mcp",
  version: "0.1.0",
};

const TOOLS = [
  {
    name: "audit_shopify_ai_readiness",
    description:
      "Audit any public Shopify store for 2026 AI shopping readiness (ChatGPT / Perplexity / Shopify /api/mcp policy answers), Dec 4 Catalog API fixed-vs-carrier shipping rates, raw-HTML Product/Review/Shipping schema, and live Add-to-Cart -> Checkout handoff. Zero Shopify login or store edits required.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Public Shopify store domain or HTTPS URL (e.g. 'rumpl.com' or 'https://allbirds.com').",
        },
        includeCartProbe: {
          type: "boolean",
          description:
            "Optional. When true (default), runs an ephemeral Add-to-Cart -> Checkout + US shipping quote test and clears the session cart via /cart/clear.js. Set false for pure GET read-only mode.",
          default: true,
        },
      },
      required: ["domain"],
      additionalProperties: false,
    },
  },
  {
    name: "audit_shopify_gmc_risk",
    description:
      "Run an 8-point Google Merchant Center (GMC) Misrepresentation pre-check on any public Shopify store: footer & Contact page transparency (address/phone/domain email vs free webmail), Refund/Shipping/Privacy/Terms policy completeness & placeholder leaks, Product JSON-LD vs live Shopify variant price/stock parity, and live checkout reachability.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Public Shopify store domain or HTTPS URL (e.g. 'williwawgear.com').",
        },
        includeCartProbe: {
          type: "boolean",
          description: "Optional. When true (default), also tests live Add-to-Cart -> Checkout and US shipping quote.",
          default: true,
        },
      },
      required: ["domain"],
      additionalProperties: false,
    },
  },
  {
    name: "detect_shopify_apps",
    description:
      "Detect any public Shopify store's theme, 60+ installed apps & marketing pixels (Klaviyo, Judge.me, Yotpo, Recharge, Gorgias, Triple Whale, etc.), render-blocking <head> scripts, and legacy Shopify asyncLoad ScriptTag bloat.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Public Shopify store domain or HTTPS URL (e.g. 'rumpl.com').",
        },
      },
      required: ["domain"],
      additionalProperties: false,
    },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id, result) {
  send({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message) {
  send({ jsonrpc: "2.0", id, error: { code, message } });
}

async function handleToolCall(name, args = {}) {
  const domain = typeof args?.domain === "string" ? args.domain.trim() : "";
  if (!domain) {
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify({ ok: false, error: "Missing required argument: domain" }) }],
    };
  }

  let cleanOrigin;
  try {
    cleanOrigin = await validatePublicShopUrl(domain);
  } catch (err) {
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify({ ok: false, error: err.message || "Invalid domain" }) }],
    };
  }

  try {
    let data;
    if (name === "audit_shopify_ai_readiness") {
      data = await runStoreAuditCore(cleanOrigin, validatePublicShopUrl, {
        includeCartProbe: args.includeCartProbe !== false,
      });
    } else if (name === "audit_shopify_gmc_risk") {
      data = await runGmcAuditCore(cleanOrigin, validatePublicShopUrl, {
        includeCartProbe: args.includeCartProbe !== false,
      });
    } else if (name === "detect_shopify_apps") {
      data = await runAppsAuditCore(cleanOrigin, validatePublicShopUrl);
    } else {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify({ ok: false, error: `Unknown tool: ${name}` }) }],
      };
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(data, null, 2),
        },
      ],
    };
  } catch (err) {
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify({ ok: false, error: err.message || "Audit failed" }) }],
    };
  }
}

async function handleMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") return;
  const { id, method, params } = msg;

  // Notifications have no id
  if (id === undefined || id === null) {
    return;
  }

  if (method === "initialize") {
    const clientVersion = params?.protocolVersion || "2024-11-05";
    return sendResult(id, {
      protocolVersion: clientVersion,
      capabilities: {
        tools: {},
      },
      serverInfo: SERVER_INFO,
    });
  }

  if (method === "ping") {
    return sendResult(id, {});
  }

  if (method === "tools/list") {
    return sendResult(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const toolArgs = params?.arguments || {};
    const result = await handleToolCall(toolName, toolArgs);
    return sendResult(id, result);
  }

  return sendError(id, -32601, `Method not found: ${method}`);
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    sendError(null, -32700, "Parse error");
    return;
  }
  handleMessage(parsed).catch((err) => {
    if (parsed?.id !== undefined && parsed?.id !== null) {
      sendError(parsed.id, -32603, err?.message || "Internal server error");
    }
  });
});
