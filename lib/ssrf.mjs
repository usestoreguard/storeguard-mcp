/**
 * Strict SSRF guard for public Shopify storefront scanning (Node runtime).
 * Only allows public HTTPS domains (bare domains default to HTTPS; explicit http:// is rejected).
 * Resolves DNS and blocks loopback, private, link-local, metadata, and CGNAT IPs.
 */
import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast/reserved
  return false;
}

function isPrivateIPv6(ip) {
  const low = ip.toLowerCase();
  if (low === "::1" || low === "::") return true;
  if (low.startsWith("fc") || low.startsWith("fd")) return true; // ULA
  if (low.startsWith("fe8") || low.startsWith("fe9") || low.startsWith("fea") || low.startsWith("feb")) return true;
  if (low.startsWith("::ffff:")) {
    return isPrivateIPv4(low.slice(7));
  }
  return false;
}

export async function validatePublicShopUrl(rawInput) {
  let s = String(rawInput || "").trim();
  if (!s) throw new Error("Please enter a Shopify store domain (e.g. yourstore.com).");
  if (/^http:\/\//i.test(s)) {
    throw new Error("Only HTTPS domains are supported. Enter yourstore.com or https://yourstore.com.");
  }
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    s = `https://${s}`;
  }

  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error("Invalid URL format. Please enter a valid domain like yourstore.com.");
  }

  if (u.protocol !== "https:") {
    throw new Error("Only public HTTPS domains are supported.");
  }
  if (u.username || u.password) {
    throw new Error("Credentials in URL are not allowed.");
  }
  if (u.port && u.port !== "443") {
    throw new Error("Custom ports are not allowed.");
  }

  const host = u.hostname.toLowerCase();
  if (!host.includes(".") || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new Error("Private or local hostnames are not allowed.");
  }
  if (net.isIP(host)) {
    throw new Error("Raw IP addresses are not allowed. Please enter a public domain name.");
  }

  let addrs;
  try {
    addrs = await dns.lookup(host, { all: true });
  } catch {
    throw new Error(`Could not resolve domain "${host}". Check the spelling and try again.`);
  }
  if (!addrs || addrs.length === 0) {
    throw new Error(`No DNS records found for "${host}".`);
  }
  for (const rec of addrs) {
    if ((rec.family === 4 && isPrivateIPv4(rec.address)) || (rec.family === 6 && isPrivateIPv6(rec.address))) {
      throw new Error("Target domain resolves to a restricted private IP address.");
    }
  }

  return `https://${host}`;
}

// Simple sliding-window in-memory rate limiter
const buckets = new Map();
export function checkRateLimit(key, maxRequests = 12, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  const arr = (buckets.get(key) || []).filter((ts) => now - ts < windowMs);
  if (arr.length >= maxRequests) {
    return { allowed: false, retryAfterSec: Math.ceil((windowMs - (now - arr[0])) / 1000) };
  }
  arr.push(now);
  buckets.set(key, arr);
  if (buckets.size > 5000) {
    for (const [k, v] of buckets.entries()) {
      if (v.length === 0 || now - v[v.length - 1] > windowMs) buckets.delete(k);
    }
  }
  return { allowed: true, remaining: maxRequests - arr.length };
}
