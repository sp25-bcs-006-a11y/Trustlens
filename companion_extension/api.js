// Shared configuration and server client. The API token is only ever placed in the Authorization header.

export const DEFAULT_SERVER = "http://127.0.0.1:5000";
export const REQUEST_TIMEOUT_MS = 10000;
export const MAX_EXTENSIONS = 200;
export const MAX_BODY_BYTES = 256 * 1024 - 1024; // stay safely under the server's 256 KB limit

const EXTENSION_ID = /^[a-p]{32}$/;
const RISK_LEVELS = new Set(["Low", "Medium", "High"]);
const CHANGE_TYPES = new Set([
  "new_install", "updated", "permissions_added", "permissions_removed", "enabled", "disabled", "now_blocked",
]);

export class ApiError extends Error {
  constructor(kind, status = 0, serverMessage = "") {
    super(kind);
    this.kind = kind; // not_configured | timeout | network | http | invalid_response | payload_too_large
    this.status = status;
    this.serverMessage = serverMessage;
  }
}

export function clip(value, limit) {
  return String(value ?? "").slice(0, limit);
}

export function describeError(err) {
  if (!(err instanceof ApiError)) return "unexpected error";
  switch (err.kind) {
    case "not_configured": return "not configured (server URL or token missing)";
    case "timeout": return "server did not answer in time";
    case "network": return "server unreachable";
    case "invalid_response": return "unexpected server response";
    case "payload_too_large": return "inventory too large to send";
    case "http": return err.status === 401 || err.status === 403 ? "token rejected by server"
      : err.status === 429 ? "rate limited by server" : `server error ${err.status}`;
    default: return "request failed";
  }
}

export function isLocalHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost";
}

// Returns a normalised base URL (no trailing slash, no query/fragment/credentials) or null.
export function normalizeServerUrl(value) {
  try {
    const url = new URL(String(value).trim());
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (url.username || url.password || url.search || url.hash || !url.hostname) return null;
    return (url.origin + url.pathname).replace(/\/+$/, "");
  } catch {
    return null;
  }
}

export async function getConfig() {
  const stored = await chrome.storage.local.get(["serverUrl", "apiToken", "deviceLabel"]);
  return {
    serverUrl: stored.serverUrl || DEFAULT_SERVER,
    apiToken: stored.apiToken || "",
    deviceLabel: clip(stored.deviceLabel || "My browser", 64) || "My browser",
  };
}

async function request(path, { method = "GET", body } = {}) {
  const config = await getConfig();
  const base = normalizeServerUrl(config.serverUrl);
  if (!config.apiToken || !base) throw new ApiError("not_configured");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(base + path, {
      method,
      headers: {
        Authorization: `Bearer ${config.apiToken}`,
        Accept: "application/json",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body,
      signal: controller.signal,
      credentials: "omit",
      cache: "no-store",
      redirect: "error", // never let a redirect carry the token elsewhere
    });
    let data = null;
    try { data = await response.json(); } catch { /* non-JSON body */ }
    if (!response.ok) {
      throw new ApiError("http", response.status, clip(data && typeof data.error === "string" ? data.error : "", 200));
    }
    return data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err && err.name === "AbortError") throw new ApiError("timeout");
    throw new ApiError("network");
  } finally {
    clearTimeout(timer);
  }
}

// ---- response validation (shapes are checked and strings clipped before any use) ----

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validateInventoryResponse(data) {
  if (!isObject(data) || !Array.isArray(data.results)) throw new ApiError("invalid_response");
  const results = data.results.slice(0, MAX_EXTENSIONS).map((r) => {
    if (!isObject(r) || typeof r.id !== "string" || !EXTENSION_ID.test(r.id)) throw new ApiError("invalid_response");
    const score = Number.isInteger(r.score) ? Math.min(100, Math.max(0, r.score)) : 0;
    const changes = Array.isArray(r.changes) ? r.changes.slice(0, 10)
      .filter((c) => isObject(c) && CHANGE_TYPES.has(c.type))
      .map((c) => ({ type: c.type, detail: clip(c.detail, 200) })) : [];
    return {
      id: r.id,
      name: clip(r.name, 200),
      score,
      risk_level: RISK_LEVELS.has(r.risk_level) ? r.risk_level : "Low",
      blocked: r.blocked === true,
      allowed: r.allowed === true,
      alert: r.alert === true,
      reason: clip(r.reason, 300),
      changes,
    };
  });
  return {
    device_label: clip(data.device_label, 64),
    alerts: Number.isInteger(data.alerts) && data.alerts >= 0 ? data.alerts : results.filter((r) => r.alert).length,
    results,
  };
}

function validateCheckUrlResponse(data) {
  if (!isObject(data) || typeof data.hostname !== "string") throw new ApiError("invalid_response");
  return {
    hostname: clip(data.hostname, 253),
    score: Number.isInteger(data.score) ? Math.min(100, Math.max(0, data.score)) : 0,
    risk_level: RISK_LEVELS.has(data.risk_level) ? data.risk_level : "Low",
    findings: Array.isArray(data.findings) ? data.findings.slice(0, 5).map((f) => clip(f, 160)) : [],
    trust_score: Number.isInteger(data.trust_score) ? Math.min(100, Math.max(0, data.trust_score)) : null,
    verdict: typeof data.verdict === "string" ? clip(data.verdict, 60) : null,
    headline: typeof data.headline === "string" ? clip(data.headline, 120) : null,
    lookalike_of: typeof data.lookalike_of === "string" ? clip(data.lookalike_of, 80) : null,
    blocked: data.blocked === true,
    allowed: data.allowed === true,
  };
}

function validatePolicyResponse(data) {
  if (!isObject(data) || !Array.isArray(data.entries)) throw new ApiError("invalid_response");
  const entries = data.entries.slice(0, 5000)
    .filter((e) => isObject(e) && (e.kind === "extension" || e.kind === "domain")
      && (e.action === "allow" || e.action === "block") && typeof e.value === "string")
    .map((e) => ({ kind: e.kind, value: clip(e.value, 253), action: e.action }));
  return { entries };
}

// ---- endpoints ----

export async function postInventory(deviceLabel, extensions) {
  const body = JSON.stringify({ device_label: clip(deviceLabel, 64), extensions });
  if (new TextEncoder().encode(body).length > MAX_BODY_BYTES) throw new ApiError("payload_too_large");
  return validateInventoryResponse(await request("/api/v1/inventory", { method: "POST", body }));
}

export async function postCheckUrl(url) {
  return validateCheckUrlResponse(
    await request("/api/v1/check-url", { method: "POST", body: JSON.stringify({ url }) }),
  );
}

export async function getPolicy() {
  return validatePolicyResponse(await request("/api/v1/policy"));
}

// Only scheme, host and path of an http(s) page are ever sent: never the query string, fragment or credentials.
export function pageUrlToCheck(tabUrl) {
  try {
    const url = new URL(tabUrl);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (!url.hostname) return null;
    return url.origin + url.pathname.slice(0, 200);
  } catch {
    return null;
  }
}

// ---- inventory collection ----

function stringList(value, itemLimit = 100) {
  return Array.isArray(value)
    ? value.filter((v) => typeof v === "string" && v).slice(0, itemLimit).map((v) => clip(v, 200)) : [];
}

// Maps chrome.management.ExtensionInfo to the documented request fields and nothing else.
export function toInventoryItem(info) {
  const item = {
    id: info.id,
    name: clip(info.name, 200),
    version: clip(info.version, 50),
    enabled: info.enabled === true,
    permissions: stringList(info.permissions),
    host_permissions: stringList(info.hostPermissions),
    install_type: clip(info.installType || "other", 32),
  };
  if (typeof info.updateUrl === "string" && info.updateUrl && info.updateUrl.length <= 2048) {
    item.update_url = info.updateUrl;
  }
  return item;
}

export async function collectExtensions() {
  const all = await chrome.management.getAll();
  return all
    .filter((info) => info.id !== chrome.runtime.id && info.type !== "theme" && EXTENSION_ID.test(info.id))
    .slice(0, MAX_EXTENSIONS)
    .map(toInventoryItem);
}
