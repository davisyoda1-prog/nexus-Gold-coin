const COIN = 100000000;

function shortHex(value) {
  if (!value) return "—";
  if (Array.isArray(value)) {
    value = value.map((byte) => byte.toString(16).padStart(2, "0")).join("");
  }
  return `${value.slice(0, 10)}…${value.slice(-8)}`;
}

function formatNxg(units) {
  const whole = Math.floor(units / COIN);
  const fraction = String(units % COIN).padStart(8, "0").replace(/0+$/, "");
  return `${whole.toLocaleString()}${fraction ? `.${fraction}` : ""} NXG`;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "content-type": "application/json", ...(options.headers || {}) },
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
  return body;
}

function setText(id, value) {
  document.getElementById(id).textContent = value;
}

let networkRefreshSeq = 0;

async function loadNetwork() {
  const seq = ++networkRefreshSeq;
  const status = await api("/api/status");
  if (seq !== networkRefreshSeq) return;
  const blocks = await fetchBlocks(status.height);
  if (seq !== networkRefreshSeq) return;
  setText("height", status.height.toLocaleString());
  setText("finalized", status.finalized_height.toLocaleString());
  setText("supply", formatNxg(status.total_supply));
  setText("peers", status.peers.toLocaleString());
  setText("updated", `Updated ${new Date().toLocaleTimeString()}`);
  renderBlocks(blocks);
}

async function fetchBlocks(height) {
  const heights = Array.from({ length: Math.min(8, height) }, (_, index) => height - index);
  return Promise.all(heights.map((item) => api(`/api/blocks/${item}`)));
}

function renderBlocks(blocks) {
  const body = document.getElementById("blocks");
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

async function loadJobs() {
  const container = document.getElementById("jobs");
  const jobs = await api("/api/jobs");
  container.replaceChildren();
  if (!jobs.length) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = "No open jobs right now.";
    container.append(empty);
    return;
  }
  for (const job of jobs) {
    const article = document.createElement("article");
    const title = document.createElement("h3");
    title.textContent = `Job ${shortHex(job.id)}`;
    const details = document.createElement("p");
    details.textContent = `${formatNxg(job.bounty)} bounty · ${job.program_bytes.toLocaleString()} program bytes · expected exit ${job.exit_code}`;
    article.append(title, details);
    container.append(article);
  }
}

let accountLookupGeneration = 0;

document.getElementById("account-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const output = document.getElementById("account-result");
  const lookupGen = ++accountLookupGeneration;
  output.textContent = "Checking…";
  try {
    const address = document.getElementById("account-address").value.trim();
    const account = await api(`/api/accounts/${encodeURIComponent(address)}`);
    if (lookupGen !== accountLookupGeneration) return;
    output.textContent = `${shortHex(address)}: ${formatNxg(account.balance)} · next nonce ${account.next_nonce}`;
  } catch (error) {
    if (lookupGen !== accountLookupGeneration) return;
    output.textContent = error.message;
  }
});

document.getElementById("claim-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const output = document.getElementById("claim-result");
  const address = document.getElementById("claim-address").value.trim();
  const label = address ? shortHex(address) : "recipient";
  output.textContent = `Submitting for ${label}…`;
  try {
    const claim = await api("/api/faucet/claim", {
      method: "POST",
      body: JSON.stringify({ address }),
    });
    output.textContent = `${label}: ${formatNxg(claim.amount)} submitted · ${shortHex(claim.transaction_id)}`;
  } catch (error) {
    output.textContent = `${label}: ${error.message}`;
  }
});

Promise.all([loadNetwork(), loadJobs()]).catch((error) => {
  setText("updated", `Explorer unavailable: ${error.message}`);
});
setInterval(() => Promise.all([loadNetwork(), loadJobs()]).catch(() => {}), 15000);
