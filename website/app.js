const COIN = 100000000;
const MAX_SUPPLY_NXG = 21000000;
const STORAGE_KEY = "nexus_gold_explorer_endpoint";

let activeEndpoint = null;
let refreshTimer = null;
let connectionGeneration = 0;
let refreshGeneration = 0;
let accountLookupGeneration = 0;

function setStatus(state, text) {
  const pill = document.getElementById("connection-status");
  pill.dataset.state = state;
  document.getElementById("connection-text").textContent = text;
}

function setText(id, value) {
  document.getElementById(id).textContent = value;
}

function shortHex(value) {
  if (!value) return "—";
  const hex = Array.isArray(value)
    ? value.map((byte) => byte.toString(16).padStart(2, "0")).join("")
    : String(value);
  return hex.length > 20 ? `${hex.slice(0, 10)}…${hex.slice(-8)}` : hex;
}

function formatNxg(units) {
  const whole = Math.floor(units / COIN);
  const fraction = String(units % COIN).padStart(8, "0").replace(/0+$/, "");
  return `${whole.toLocaleString()}${fraction ? `.${fraction}` : ""} NXG`;
}

function normalizeEndpoint(raw) {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new Error("Enter an https:// explorer URL or local http://127.0.0.1:8081.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid URL format.");
  }
  const isLoopback =
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "localhost" ||
    parsed.hostname === "[::1]" ||
    parsed.hostname === "::1";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error("Use https:// for remote servers (http:// is allowed only for localhost/127.0.0.1).");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Endpoint URL must not contain credentials, query parameters, or fragments.");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

function validateAddress(raw) {
  const cleaned = raw.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(cleaned)) {
    throw new Error("Hybrid addresses must be exactly 64 hexadecimal characters.");
  }
  return cleaned.toLowerCase();
}

async function fetchJsonFrom(endpoint, path, options = {}) {
  if (!endpoint) {
    throw new Error("Connect an explorer gateway URL first.");
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const headers = { ...(options.headers || {}) };
    if (options.body !== undefined && !headers["content-type"]) {
      headers["content-type"] = "application/json";
    }
    const response = await fetch(`${endpoint}${path}`, {
      ...options,
      signal: controller.signal,
      headers,
    });
    const text = await response.text();
    let payload = {};
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        throw new Error(`Unexpected non-JSON response (${response.status}).`);
      }
    }
    if (!response.ok) {
      throw new Error(payload.error || `Request failed (${response.status})`);
    }
    return payload;
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchJson(path, options = {}) {
  return fetchJsonFrom(activeEndpoint, path, options);
}

function resetTelemetry(message) {
  setText("kpi-height", "—");
  setText("kpi-tip", "Tip: —");
  setText("kpi-finalized", "—");
  setText("kpi-supply", "—");
  setText("kpi-peers", "—");
  setText("kpi-mempool", "Pending tx: — · work: —");
  document.getElementById("supply-bar").style.width = "0%";
  setText("blocks-updated", message);
  setText("jobs-count", "0 open");

  const blocksBody = document.getElementById("blocks-body");
  blocksBody.replaceChildren();
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = 5;
  cell.className = "empty-cell";
  cell.textContent = "Connect an explorer gateway URL above to load recent blocks.";
  row.append(cell);
  blocksBody.append(row);

  const jobsList = document.getElementById("jobs-list");
  jobsList.replaceChildren();
  const empty = document.createElement("p");
  empty.className = "empty-cell";
  empty.textContent = "No live job stream connected.";
  jobsList.append(empty);
}

function clearScheduledRefresh() {
  if (refreshTimer) {
    clearTimeout(refreshTimer);
    refreshTimer = null;
  }
}

function scheduleNextRefresh(connGen, endpoint) {
  clearScheduledRefresh();
  if (connGen !== connectionGeneration || activeEndpoint !== endpoint) {
    return;
  }
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    if (connGen === connectionGeneration && activeEndpoint === endpoint) {
      refreshTelemetry();
    }
  }, 15000);
}

async function refreshTelemetry() {
  const endpoint = activeEndpoint;
  if (!endpoint) return;
  clearScheduledRefresh();
  const connGen = connectionGeneration;
  const refGen = ++refreshGeneration;
  const isStale = () =>
    connGen !== connectionGeneration || refGen !== refreshGeneration || activeEndpoint !== endpoint;
  try {
    const [status, jobs] = await Promise.all([
      fetchJsonFrom(endpoint, "/api/status"),
      fetchJsonFrom(endpoint, "/api/jobs?offset=0&limit=100"),
    ]);
    if (isStale()) return;

    const blocks = await fetchBlocks(endpoint, status.height);
    if (isStale()) return;

    setText("kpi-height", status.height.toLocaleString());
    setText("kpi-tip", `Tip: ${shortHex(status.tip)}`);
    setText("kpi-finalized", status.finalized_height.toLocaleString());
    setText("kpi-supply", formatNxg(status.total_supply));
    setText("kpi-peers", status.peers.toLocaleString());
    setText(
      "kpi-mempool",
      `Pending tx: ${status.pending_transactions.toLocaleString()} · work: ${status.pending_work.toLocaleString()}`
    );

    const supplyPct = Math.min(100, (status.total_supply / (MAX_SUPPLY_NXG * COIN)) * 100);
    document.getElementById("supply-bar").style.width = `${supplyPct.toFixed(4)}%`;

    renderBlocks(blocks);
    renderJobs(jobs);

    const now = new Date().toLocaleTimeString();
    setStatus("online", `Connected · Height ${status.height.toLocaleString()}`);
    setText("blocks-updated", `Updated ${now}`);
  } catch (error) {
    if (isStale()) return;
    setStatus("error", error.name === "AbortError" ? "Request timed out" : `Unavailable: ${error.message}`);
    setText("blocks-updated", "Connection failed");
  } finally {
    if (!isStale()) {
      scheduleNextRefresh(connGen, endpoint);
    }
  }
}

async function fetchBlocks(endpoint, height) {
  if (!height) return [];
  const heights = Array.from({ length: Math.min(8, height) }, (_, index) => height - index);
  return Promise.all(heights.map((h) => fetchJsonFrom(endpoint, `/api/blocks/${h}`)));
}

function renderBlocks(blocks) {
  const body = document.getElementById("blocks-body");
  if (!blocks.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "empty-cell";
    cell.textContent = "Genesis height 0 — waiting for the first proof-backed block.";
    row.append(cell);
    body.replaceChildren(row);
    return;
  }
  const rows = [];
  for (const block of blocks) {
    const row = document.createElement("tr");
    const values = [
      block.height.toLocaleString(),
      new Date(block.timestamp * 1000).toLocaleString(),
      shortHex(block.miner),
      block.transaction_count.toLocaleString(),
      block.work_count.toLocaleString(),
    ];
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    rows.push(row);
  }
  body.replaceChildren(...rows);
}

function renderJobs(jobs) {
  const list = document.getElementById("jobs-list");
  list.replaceChildren();
  setText("jobs-count", `${jobs.length.toLocaleString()} open`);
  if (!jobs.length) {
    const empty = document.createElement("p");
    empty.className = "empty-cell";
    empty.textContent = "No open useful-work jobs right now.";
    list.append(empty);
    return;
  }
  for (const job of jobs) {
    const item = document.createElement("div");
    item.className = "job-item";
    const title = document.createElement("strong");
    title.textContent = `Job ${shortHex(job.id)}`;
    const meta = document.createElement("p");
    meta.textContent = `${formatNxg(job.bounty)} bounty · ${job.program_bytes.toLocaleString()} B ELF · exit ${job.exit_code}`;
    item.append(title, meta);
    list.append(item);
  }
}

function connectTo(rawUrl) {
  const normalized = normalizeEndpoint(rawUrl);
  connectionGeneration += 1;
  refreshGeneration += 1;
  clearScheduledRefresh();
  activeEndpoint = normalized;
  localStorage.setItem(STORAGE_KEY, normalized);
  document.getElementById("endpoint-input").value = normalized;
  setStatus("idle", "Connecting…");
  resetTelemetry("Connecting…");
  document.getElementById("account-output").textContent = "";
  document.getElementById("claim-output").textContent = "";
  return refreshTelemetry();
}

function disconnect() {
  connectionGeneration += 1;
  refreshGeneration += 1;
  clearScheduledRefresh();
  activeEndpoint = null;
  localStorage.removeItem(STORAGE_KEY);
  setStatus("idle", "Awaiting explorer endpoint");
  resetTelemetry("Not connected");
  document.getElementById("account-output").textContent = "";
  document.getElementById("claim-output").textContent = "";
}

document.getElementById("endpoint-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await connectTo(document.getElementById("endpoint-input").value);
  } catch (error) {
    setStatus("error", error.message);
  }
});

document.getElementById("refresh-btn").addEventListener("click", () => {
  if (!activeEndpoint) {
    setStatus("error", "Enter an explorer gateway URL first.");
    return;
  }
  refreshTelemetry();
});

document.getElementById("disconnect-btn").addEventListener("click", disconnect);

document.getElementById("account-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const output = document.getElementById("account-output");
  const connGen = connectionGeneration;
  const lookupGen = ++accountLookupGeneration;
  const endpoint = activeEndpoint;
  const isStale = () =>
    connGen !== connectionGeneration ||
    lookupGen !== accountLookupGeneration ||
    activeEndpoint !== endpoint;
  output.textContent = "Querying…";
  try {
    const address = validateAddress(document.getElementById("account-address").value);
    const account = await fetchJsonFrom(endpoint, `/api/accounts/${encodeURIComponent(address)}`);
    if (isStale()) return;
    output.textContent = `${shortHex(address)}: ${formatNxg(account.balance)} · next nonce ${account.next_nonce}`;
  } catch (error) {
    if (isStale()) return;
    output.textContent = error.message;
  }
});

document.getElementById("claim-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const output = document.getElementById("claim-output");
  const connGen = connectionGeneration;
  const endpoint = activeEndpoint;
  const isStale = () => connGen !== connectionGeneration || activeEndpoint !== endpoint;
  const rawAddress = document.getElementById("claim-address").value.trim();
  let label = rawAddress ? shortHex(rawAddress) : "recipient";
  output.textContent = `Submitting claim for ${label}…`;
  try {
    const address = validateAddress(rawAddress);
    label = shortHex(address);
    const claim = await fetchJsonFrom(endpoint, "/api/faucet/claim", {
      method: "POST",
      body: JSON.stringify({ address }),
    });
    if (isStale()) return;
    output.textContent = `${label}: ${formatNxg(claim.amount)} submitted · tx ${shortHex(claim.transaction_id)}`;
  } catch (error) {
    if (isStale()) return;
    output.textContent = `${label}: ${error.message}`;
  }
});

const tabButtons = Array.from(document.querySelectorAll(".tab-btn"));

function activateTab(button, moveFocus = false) {
  const target = button.dataset.tab;
  for (const tab of tabButtons) {
    const selected = tab === button;
    tab.classList.toggle("is-active", selected);
    tab.setAttribute("aria-selected", selected ? "true" : "false");
    tab.setAttribute("tabindex", selected ? "0" : "-1");
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    const selected = panel.dataset.panel === target;
    panel.classList.toggle("is-active", selected);
    panel.hidden = !selected;
  }
  if (moveFocus) {
    button.focus();
  }
}

for (const [index, button] of tabButtons.entries()) {
  button.addEventListener("click", () => activateTab(button, false));
  button.addEventListener("keydown", (event) => {
    let nextIndex = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % tabButtons.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + tabButtons.length) % tabButtons.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = tabButtons.length - 1;
    }
    if (nextIndex !== null) {
      event.preventDefault();
      activateTab(tabButtons[nextIndex], true);
    }
  });
}

for (const button of document.querySelectorAll(".copy-btn")) {
  button.addEventListener("click", async () => {
    const code = document.getElementById(button.dataset.copy)?.textContent || "";
    try {
      await navigator.clipboard.writeText(code);
      const original = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => {
        button.textContent = original;
      }, 1500);
    } catch {
      button.textContent = "Select to copy";
    }
  });
}

const savedEndpoint = localStorage.getItem(STORAGE_KEY);
if (savedEndpoint) {
  connectTo(savedEndpoint).catch((error) => setStatus("error", error.message));
} else {
  resetTelemetry("Not connected");
}
