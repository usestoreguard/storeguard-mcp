import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(__dirname, "..", "bin", "storeguard-mcp.mjs");

function startMcp() {
  const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "pipe"] });
  let buf = "";
  const pending = new Map();

  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        const resolve = pending.get(msg.id);
        pending.delete(msg.id);
        resolve(msg);
      }
    }
  });

  function rpc(id, method, params = {}) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Timeout waiting for ${method}`)), 25000);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  return { child, rpc };
}

async function run() {
  const { child, rpc } = startMcp();
  try {
    // 1. initialize
    const init = await rpc(1, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "e2e-test", version: "1.0.0" },
    });
    assert.equal(init.result.serverInfo.name, "storeguard-mcp");
    assert.equal(init.result.protocolVersion, "2024-11-05");
    console.log("PASS 1/5: MCP initialize handshake verified");

    // 2. tools/list
    const list = await rpc(2, "tools/list");
    const names = list.result.tools.map((t) => t.name);
    assert.deepEqual(names, ["audit_shopify_ai_readiness", "audit_shopify_gmc_risk", "detect_shopify_apps"]);
    console.log("PASS 2/5: MCP tools/list returned all 3 tools");

    // 3. SSRF rejection over MCP
    const ssrf = await rpc(3, "tools/call", {
      name: "detect_shopify_apps",
      arguments: { domain: "http://169.254.169.254/latest/meta-data" },
    });
    assert.equal(ssrf.result.isError, true, "SSRF target must return isError=true");
    console.log("PASS 3/5: MCP SSRF guard blocked cloud metadata IP");

    // 4. Live detect_shopify_apps call
    const apps = await rpc(4, "tools/call", {
      name: "detect_shopify_apps",
      arguments: { domain: "rumpl.com" },
    });
    assert.ok(!apps.result.isError);
    const appsData = JSON.parse(apps.result.content[0].text);
    assert.equal(appsData.ok, true);
    assert.equal(appsData.isShopify, true);
    assert.ok(appsData.appCount >= 3, `Expected >=3 apps on rumpl.com, got ${appsData.appCount}`);
    console.log(`PASS 4/5: MCP detect_shopify_apps(rumpl.com) -> apps=${appsData.appCount}, hygiene=${appsData.hygieneScore}/100`);

    // 5. Live audit_shopify_gmc_risk call
    const gmc = await rpc(5, "tools/call", {
      name: "audit_shopify_gmc_risk",
      arguments: { domain: "williwawgear.com", includeCartProbe: false },
    });
    assert.ok(!gmc.result.isError);
    const gmcData = JSON.parse(gmc.result.content[0].text);
    assert.equal(gmcData.ok, true);
    assert.equal(gmcData.mode, "gmc");
    assert.ok(gmcData.gmcScore >= 85, `Expected williwawgear.com GMC score >= 85, got ${gmcData.gmcScore}`);
    console.log(`PASS 5/5: MCP audit_shopify_gmc_risk(williwawgear.com) -> score=${gmcData.gmcScore}/100, risk=${gmcData.riskLevel}`);

    console.log("\nALL 5/5 MCP STDIO SERVER TESTS PASSED!");
  } finally {
    child.kill();
  }
}

run().catch((err) => {
  console.error("[MCP TEST FAILED]", err);
  process.exit(1);
});
