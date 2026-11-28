// Tamper-evident local event log.
// Each entry stores the previous entry's hash; hash = SHA-256(JSON.stringify([prev, ts, type, detail])).
// This detects edits, deletions and re-ordering inside the stored window. It cannot stop someone who
// can rewrite the whole log and recompute every hash, so treat it as tamper-EVIDENT, not tamper-proof.

const KEY = "eventLog";
const MAX_ENTRIES = 500;
const MAX_DETAIL = 300;
const GENESIS = "0".repeat(64);

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function entryHash(prev, ts, type, detail) {
  return sha256Hex(JSON.stringify([prev, ts, type, detail]));
}

function clean(value, limit) {
  return String(value ?? "").replace(/[\r\n\t]+/g, " ").slice(0, limit);
}

export async function getEntries() {
  const stored = await chrome.storage.local.get(KEY);
  return Array.isArray(stored[KEY]) ? stored[KEY] : [];
}

let queue = Promise.resolve();

// Appends are serialised so concurrent events cannot fork the chain.
export function logEvent(type, detail = "") {
  queue = queue
    .then(async () => {
      const entries = await getEntries();
      const prev = entries.length ? entries[entries.length - 1].hash : GENESIS;
      const ts = new Date().toISOString();
      const safeType = clean(type, 40);
      const safeDetail = clean(detail, MAX_DETAIL);
      const hash = await entryHash(prev, ts, safeType, safeDetail);
      entries.push({ ts, type: safeType, detail: safeDetail, prev, hash });
      await chrome.storage.local.set({ [KEY]: entries.slice(-MAX_ENTRIES) });
    })
    .catch(() => {});
  return queue;
}

// Returns { ok, count, brokenAt } where brokenAt is a 1-based entry number.
export async function verifyChain() {
  const entries = await getEntries();
  for (let i = 0; i < entries.length; i += 1) {
    const e = entries[i];
    const valid =
      e && typeof e.ts === "string" && typeof e.type === "string" && typeof e.detail === "string" &&
      typeof e.prev === "string" && typeof e.hash === "string";
    if (!valid) return { ok: false, count: entries.length, brokenAt: i + 1 };
    // The first stored entry may follow dropped (oldest) entries, so only its own hash is checked.
    if (i > 0 && e.prev !== entries[i - 1].hash) return { ok: false, count: entries.length, brokenAt: i + 1 };
    if ((await entryHash(e.prev, e.ts, e.type, e.detail)) !== e.hash) {
      return { ok: false, count: entries.length, brokenAt: i + 1 };
    }
  }
  return { ok: true, count: entries.length, brokenAt: null };
}

export async function exportJsonl() {
  const entries = await getEntries();
  return entries.map((e) => JSON.stringify(e)).join("\n") + (entries.length ? "\n" : "");
}
