// Options page. The API token is written to storage and never read back into the page.

import {
  ApiError, DEFAULT_SERVER, clip, describeError, getConfig, getPolicy, isLocalHost, normalizeServerUrl,
} from "./api.js";
import { exportJsonl, verifyChain } from "./log.js";

const $ = (id) => document.getElementById(id);
const serverInput = $("serverUrl");
const tokenInput = $("apiToken");
const labelInput = $("deviceLabel");
const messageEl = $("message");

function say(text, kind = "") {
  messageEl.textContent = text;
  messageEl.className = `message ${kind}`.trim();
}

async function showTokenState() {
  const { apiToken } = await chrome.storage.local.get("apiToken");
  $("tokenState").textContent = apiToken ? "A token is saved (hidden). Enter a new one to replace it." : "No token saved.";
}

async function showIntegrity() {
  const result = await verifyChain();
  const el = $("integrity");
  if (result.ok) {
    el.textContent = `Log integrity: OK (${result.count} entr${result.count === 1 ? "y" : "ies"})`;
    el.className = "integrity ok";
  } else {
    el.textContent = `Log integrity: BROKEN at entry ${result.brokenAt}`;
    el.className = "integrity bad";
  }
}

async function load() {
  const config = await getConfig();
  serverInput.value = config.serverUrl;
  labelInput.value = config.deviceLabel;
  await showTokenState();
  await showIntegrity();
}

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const base = normalizeServerUrl(serverInput.value);
  if (!base) {
    say("Enter a valid http(s) address without a query string or credentials.", "error");
    return;
  }
  const url = new URL(base);
  if (url.protocol !== "https:" && !isLocalHost(url.hostname)) {
    say("Servers other than localhost must use https so the token is not sent in clear text.", "error");
    return;
  }
  // Ask for access to this single origin only, never to all sites.
  const origins = [`${url.origin}/*`];
  try {
    if (!(await chrome.permissions.contains({ origins }))) {
      const granted = await chrome.permissions.request({ origins });
      if (!granted) {
        say("Access to that server was not granted, so settings were not saved.", "error");
        return;
      }
    }
  } catch {
    say("Chrome rejected the permission request for that address.", "error");
    return;
  }
  const update = { serverUrl: base, deviceLabel: clip(labelInput.value.trim(), 64) || "My browser" };
  if (tokenInput.value.trim()) update.apiToken = tokenInput.value.trim();
  await chrome.storage.local.set(update);
  tokenInput.value = "";
  await showTokenState();
  say("Settings saved.", "ok");
});

$("clearToken").addEventListener("click", async () => {
  await chrome.storage.local.remove("apiToken");
  await showTokenState();
  say("Token removed.", "ok");
});

$("test").addEventListener("click", async () => {
  say("Testing…");
  try {
    const policy = await getPolicy();
    say(`Connection OK. The server returned ${policy.entries.length} policy entr${policy.entries.length === 1 ? "y" : "ies"}.`, "ok");
  } catch (err) {
    say(`Connection failed: ${describeError(err instanceof ApiError ? err : null)}. Save your settings first.`, "error");
  }
});

$("export").addEventListener("click", async () => {
  const blob = new Blob([await exportJsonl()], { type: "application/x-ndjson" });
  const href = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = href;
  link.download = "extensionguard-companion-log.jsonl";
  link.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
});

serverInput.placeholder = DEFAULT_SERVER;
load();
