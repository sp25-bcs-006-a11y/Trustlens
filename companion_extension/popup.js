// Popup: shows the last sync result. Only textContent / createElement are used (no innerHTML).

import { getConfig, normalizeServerUrl, pageUrlToCheck, postCheckUrl, describeError } from "./api.js";

const statusEl = document.getElementById("status");
const listEl = document.getElementById("list");
const syncButton = document.getElementById("sync");

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

let serverBase = "";

function renderItem(result, versions) {
  const item = element("li", "item");
  const row = element("div", "row");
  row.append(element("span", "name", result.name || result.id));
  const known = versions[result.id];
  if (known && known.version) row.append(element("span", "version", `v${known.version}`));
  row.append(element("span", `badge ${result.risk_level}`, `${result.risk_level} · ${result.score}`));
  if (result.blocked) row.append(element("span", "tag blocked", "Blocked"));
  if (result.allowed) row.append(element("span", "tag allowed", "Allowed"));
  item.append(row);
  if (serverBase && /^[a-p]{32}$/.test(result.id)) {
    const link = element("a", "analyze-link", "Analyze in ExtensionGuard");
    link.href = `${serverBase}/tools/extension-analyzer?ext=${result.id}`;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    item.append(link);
  }
  const note = result.reason || result.changes.map((c) => c.detail || c.type).join("; ");
  if (note) item.append(element("p", "reason", note));
  return item;
}

async function render() {
  const data = await chrome.storage.local.get(["lastResponse", "lastVersions", "lastSync", "lastOk", "lastError"]);
  listEl.replaceChildren();
  statusEl.classList.remove("error");
  if (!data.lastSync) {
    statusEl.textContent = "No sync yet. Open Settings to add your server URL and API token, then press Sync now.";
    return;
  }
  const when = new Date(data.lastSync).toLocaleString();
  if (data.lastOk === false) {
    statusEl.textContent = `Last sync failed (${data.lastError || "unknown error"}) at ${when}.`;
    statusEl.classList.add("error");
  } else {
    const count = data.lastResponse ? data.lastResponse.results.length : 0;
    statusEl.textContent = `Last sync ${when} · ${count} extension${count === 1 ? "" : "s"} · ${data.lastResponse.alerts} alert${data.lastResponse.alerts === 1 ? "" : "s"}`;
  }
  const results = data.lastResponse ? data.lastResponse.results : [];
  const versions = data.lastVersions || {};
  const order = { High: 0, Medium: 1, Low: 2 };
  [...results]
    .sort((a, b) => Number(b.blocked) - Number(a.blocked) || order[a.risk_level] - order[b.risk_level] || b.score - a.score)
    .forEach((result) => listEl.append(renderItem(result, versions)));
}

syncButton.addEventListener("click", async () => {
  syncButton.disabled = true;
  syncButton.textContent = "Syncing…";
  try {
    await chrome.runtime.sendMessage({ type: "sync-now" });
  } catch {
    // the status line below reflects the outcome
  }
  syncButton.disabled = false;
  syncButton.textContent = "Sync now";
  await render();
});

document.getElementById("settings").addEventListener("click", (event) => {
  event.preventDefault();
  chrome.runtime.openOptionsPage();
});

(async () => {
  const config = await getConfig();
  const base = normalizeServerUrl(config.serverUrl);
  serverBase = base || "";
  const link = document.getElementById("inventory");
  if (base) link.href = `${base}/admin/inventory`;
  else link.hidden = true;
  await render();
})();

// ---- "Check this page": runs only when the button is pressed ----
const checkButton = document.getElementById("checkPage");
const pageHost = document.getElementById("pageHost");
const pageSends = document.getElementById("pageSends");
const pageResult = document.getElementById("pageResult");
let pageToCheck = null;

async function initPageCard() {
  let tab = null;
  try {
    [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  } catch {
    tab = null;
  }
  pageToCheck = tab && tab.url ? pageUrlToCheck(tab.url) : null;
  if (!pageToCheck) {
    pageHost.textContent = "not a website";
    checkButton.disabled = true;
    pageSends.textContent = "Open a normal http(s) page to check it.";
    return;
  }
  pageHost.textContent = new URL(pageToCheck).hostname;
  pageSends.textContent = `Sends only: ${pageToCheck} (no query string or page content)`;
}

checkButton.addEventListener("click", async () => {
  if (!pageToCheck) return;
  checkButton.disabled = true;
  checkButton.textContent = "Checking…";
  pageResult.hidden = false;
  pageResult.replaceChildren();
  try {
    const result = await postCheckUrl(pageToCheck);
    let text;
    if (result.blocked) text = `Blocked by your administrator · ${result.score}`;
    else if (result.verdict && result.trust_score !== null) text = `${result.verdict} · trust ${result.trust_score}/100`;
    else if (result.risk_level === "Low") text = `No warning signs · ${result.score}/100 risk`;
    else text = `${result.risk_level} risk · ${result.score}/100`;
    pageResult.append(element("div", `verdict ${result.risk_level}`, text));
    if (result.lookalike_of) pageResult.append(element("p", "reason", `Looks like ${result.lookalike_of}. Check the address carefully.`));
    const shown = result.findings.filter((f) => !(result.lookalike_of && f.startsWith("Looks like ")));
    if (shown.length) {
      const ul = element("ul");
      shown.slice(0, 4).forEach((f) => ul.append(element("li", "", f)));
      pageResult.append(ul);
    } else {
      pageResult.append(element("p", "reason", result.headline || "No warning signs in the address. A low score is not a guarantee."));
    }
  } catch (err) {
    pageResult.append(element("p", "status error", `Could not check: ${describeError(err)}.`));
  }
  checkButton.disabled = false;
  checkButton.textContent = "Check again";
});

initPageCard();
