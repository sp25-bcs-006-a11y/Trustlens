// Service worker: syncs the extension inventory, raises notifications and handles the link-check menu.
// All listeners are registered synchronously at top level, as Manifest V3 requires.

import {
  ApiError, clip, collectExtensions, describeError, getConfig, getPolicy, postCheckUrl, postInventory,
} from "./api.js";
import { logEvent } from "./log.js";

const SYNC_ALARM = "eg-sync";
const MENU_ID = "eg-check-link";
const SYNC_PERIOD_MINUTES = 30;
const DEDUPE_MS = 24 * 60 * 60 * 1000;
const MAX_LINK_LENGTH = 2048;

let syncInFlight = null;

// ---------- notifications (de-duplicated for 24 hours) ----------

async function notifyOnce(key, title, message) {
  const stored = await chrome.storage.local.get("alertSeen");
  const seen = stored.alertSeen && typeof stored.alertSeen === "object" ? stored.alertSeen : {};
  const now = Date.now();
  for (const [k, ts] of Object.entries(seen)) {
    if (typeof ts !== "number" || now - ts > DEDUPE_MS) delete seen[k];
  }
  if (seen[key]) {
    await chrome.storage.local.set({ alertSeen: seen });
    return false;
  }
  seen[key] = now;
  await chrome.storage.local.set({ alertSeen: seen });
  await chrome.notifications.create(`eg-${now}-${Math.random().toString(36).slice(2, 8)}`, {
    type: "basic",
    iconUrl: "icons/icon128.png",
    title: clip(title, 80),
    message: clip(message, 250) || "Open the ExtensionGuard Companion for details.",
  });
  return true;
}

function notifyNow(title, message) {
  return chrome.notifications.create(`eg-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, {
    type: "basic",
    iconUrl: "icons/icon128.png",
    title: clip(title, 80),
    message: clip(message, 250),
  });
}

async function setBadge(showAlert) {
  await chrome.action.setBadgeText({ text: showAlert ? "!" : "" });
  if (showAlert) await chrome.action.setBadgeBackgroundColor({ color: "#c62828" });
}

// ---------- policy handling (works from the cached copy when the server is unreachable) ----------

function blockedByLocalPolicy(entries, installed) {
  const blocks = entries.filter((e) => e.kind === "extension" && e.action === "block");
  return installed.filter((ext) => ext.enabled && blocks.some(
    (b) => b.value === ext.id || b.value.toLowerCase() === ext.name.toLowerCase(),
  ));
}

// ---------- sync ----------

function sync(reason) {
  if (!syncInFlight) {
    syncInFlight = runSync(reason).finally(() => { syncInFlight = null; });
  }
  return syncInFlight;
}

async function runSync(reason) {
  let installed = [];
  try {
    installed = await collectExtensions();
    const versions = Object.fromEntries(installed.map((e) => [e.id, { name: e.name, version: e.version }]));
    const config = await getConfig();

    // Refresh the policy cache when possible; otherwise fall back to the cached copy.
    try {
      const policy = await getPolicy();
      await chrome.storage.local.set({ policyEntries: policy.entries });
    } catch (err) {
      if (err instanceof ApiError && err.kind === "not_configured") throw err;
    }
    const cached = (await chrome.storage.local.get("policyEntries")).policyEntries;
    for (const ext of blockedByLocalPolicy(Array.isArray(cached) ? cached : [], installed)) {
      await notifyOnce(`block:${ext.id}`, `Blocked extension: ${ext.name}`, "This extension is on your ExtensionGuard block list.");
    }

    const response = await postInventory(config.deviceLabel, installed);
    let hasAlert = response.alerts > 0;
    for (const result of response.results) {
      if (result.alert || result.blocked) {
        hasAlert = true;
        const changeText = result.changes.slice(0, 2).map((c) => c.detail || c.type).join("; ");
        const message = result.reason || changeText || `${result.risk_level} risk (score ${result.score})`;
        const key = result.blocked ? `block:${result.id}` : `alert:${result.id}:${result.reason}:${changeText}`;
        const title = result.blocked ? `Blocked extension: ${result.name}`
          : `Extension alert: ${result.name} (${result.risk_level})`;
        if (await notifyOnce(key, title, message)) {
          await logEvent("alert", `${result.id} ${result.risk_level} ${result.blocked ? "blocked" : "alert"}`);
        }
      }
    }
    await chrome.storage.local.set({
      lastResponse: response, lastVersions: versions, lastSync: Date.now(), lastOk: true, lastError: "",
    });
    await setBadge(hasAlert);
    await logEvent("sync_ok", `${reason}: ${installed.length} extensions, ${response.alerts} alerts`);
  } catch (err) {
    const text = describeError(err);
    await chrome.storage.local.set({ lastSync: Date.now(), lastOk: false, lastError: text });
    await setBadge(true);
    await logEvent("sync_failed", `${reason}: ${text}`); // never includes the token or URLs
  }
}

// ---------- link check (runs only after the user clicks the menu item) ----------

async function checkLink(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return;
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || rawUrl.length > MAX_LINK_LENGTH) {
    await notifyNow("ExtensionGuard", "Only http and https links can be checked.");
    return;
  }
  try {
    const verdict = await postCheckUrl(rawUrl);
    const lead = verdict.blocked ? "Blocked by policy" : verdict.allowed ? "Allowed by policy" : `${verdict.risk_level} risk (score ${verdict.score})`;
    const detail = verdict.findings.slice(0, 2).join("; ");
    await notifyNow(`Link check: ${verdict.hostname}`, detail ? `${lead}. ${detail}` : lead);
    await logEvent("link_check", `${verdict.hostname} ${verdict.risk_level}`);
  } catch (err) {
    await notifyNow("ExtensionGuard link check failed", describeError(err));
    await logEvent("link_check_failed", `${parsed.hostname}: ${describeError(err)}`);
  }
}

// ---------- listeners ----------

async function ensureAlarm() {
  if (!(await chrome.alarms.get(SYNC_ALARM))) {
    chrome.alarms.create(SYNC_ALARM, { periodInMinutes: SYNC_PERIOD_MINUTES });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(SYNC_ALARM, { periodInMinutes: SYNC_PERIOD_MINUTES });
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: MENU_ID, title: "Check this link with ExtensionGuard", contexts: ["link"] });
  });
  sync("installed");
});

chrome.runtime.onStartup.addListener(() => {
  ensureAlarm();
  sync("startup");
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === SYNC_ALARM) sync("scheduled");
});

chrome.management.onInstalled.addListener((info) => {
  if (info.id === chrome.runtime.id) return;
  logEvent("extension_installed", `${clip(info.name, 80)} (${info.id}) v${clip(info.version, 20)}`);
  sync("extension installed");
});
chrome.management.onUninstalled.addListener((id) => {
  logEvent("extension_uninstalled", id);
  sync("extension removed");
});
chrome.management.onEnabled.addListener((info) => {
  if (info.id === chrome.runtime.id) return;
  logEvent("extension_enabled", `${clip(info.name, 80)} (${info.id})`);
  sync("extension enabled");
});
chrome.management.onDisabled.addListener((info) => {
  if (info.id === chrome.runtime.id) return;
  logEvent("extension_disabled", `${clip(info.name, 80)} (${info.id})`);
  sync("extension disabled");
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === MENU_ID && typeof info.linkUrl === "string") checkLink(info.linkUrl);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !message || message.type !== "sync-now") return false;
  sync("manual").then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false }));
  return true; // keep the channel open for the async response
});
