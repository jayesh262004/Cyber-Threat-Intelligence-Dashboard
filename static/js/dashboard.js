const lookupForm = document.getElementById("lookup-form");
const iocInput = document.getElementById("ioc-input");
const forceRefreshCheckbox = document.getElementById("force-refresh");
const scanBtn = document.getElementById("scan-btn");
const statusMsg = document.getElementById("status-msg");
const resultSection = document.getElementById("result-section");
const tableBody = document.getElementById("ioc-table-body");
const refreshTableBtn = document.getElementById("refresh-table-btn");

let currentIoc = null;

// Security Helper: XSS attack rokne ke liye HTML special characters escape karta hai
function escapeHtml(value) {
  return String(value ?? "N/A")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getBadgeClass(level) {
  const map = {
    Low: "badge-low",
    Medium: "badge-medium",
    High: "badge-high",
    Critical: "badge-critical",
  };
  return map[level] || "badge-low";
}

function showStatus(message, type = "info") {
  statusMsg.textContent = message;
  statusMsg.className = `status-msg ${type}`;
}

function hideStatus() {
  statusMsg.className = "status-msg hidden";
}

function renderResult(doc) {
  currentIoc = doc.ioc;
  resultSection.classList.remove("hidden");
  document.getElementById("res-ioc").textContent = doc.ioc;
  document.getElementById("res-meta").textContent =
    `Type: ${doc.ioc_type.toUpperCase()} | Source: ${doc.cached ? "MongoDB Cache (24h)" : "Live API Scan"}`;

  const badge = document.getElementById("res-badge");
  badge.textContent = doc.threat_level;
  badge.className = `badge ${getBadgeClass(doc.threat_level)}`;
  document.getElementById("res-score").textContent = `${doc.threat_score}/100`;

  // VirusTotal details
  const vt = doc.sources?.virustotal || {};
  const vtBox = document.getElementById("vt-details");
  if (vt.error) {
    vtBox.innerHTML = `<p>Error: ${escapeHtml(vt.error)}</p>`;
  } else {
    vtBox.innerHTML = `
      <p><strong>Malicious:</strong> ${escapeHtml(vt.malicious)}</p>
      <p><strong>Suspicious:</strong> ${escapeHtml(vt.suspicious)}</p>
      <p><strong>Harmless:</strong> ${escapeHtml(vt.harmless)}</p>
      <p><strong>Country:</strong> ${escapeHtml(vt.country)}</p>
      <p><strong>AS Owner:</strong> ${escapeHtml(vt.as_owner)}</p>
    `;
  }

  // AbuseIPDB details
  const abuse = doc.sources?.abuseipdb || {};
  const abuseBox = document.getElementById("abuse-details");
  if (abuse.status === "skipped") {
    abuseBox.innerHTML = `<p>${escapeHtml(abuse.message)}</p>`;
  } else if (abuse.error) {
    abuseBox.innerHTML = `<p>Error: ${escapeHtml(abuse.error)}</p>`;
  } else {
    abuseBox.innerHTML = `
      <p><strong>Abuse Confidence:</strong> ${escapeHtml(abuse.abuse_confidence_score)}%</p>
      <p><strong>Total Reports:</strong> ${escapeHtml(abuse.total_reports)}</p>
      <p><strong>ISP:</strong> ${escapeHtml(abuse.isp)}</p>
      <p><strong>Usage Type:</strong> ${escapeHtml(abuse.usage_type)}</p>
    `;
  }

currentIoc = doc.ioc;
const tagsContainer = document.getElementById("res-tags");
const tags = doc.tags || [];
tagsContainer.innerHTML = tags.length
  ? tags.map((t) => `<span class="tag-pill">#${escapeHtml(t)}</span>`).join("")
  : `<span class="meta-text">No tags yet.</span>`;
}

async function loadRecentIocs() {
  try {
    const res = await fetch("/api/iocs");
    const json = await res.json();

    if (!json.success || !json.data.length) {
      tableBody.innerHTML = `<tr><td colspan="5" class="empty-row">No IOCs scanned yet.</td></tr>`;
      return;
    }

    tableBody.innerHTML = json.data
      .map(
        (item) => `
      <tr>
        <td><strong>${escapeHtml(item.ioc)}</strong></td>
        <td>${escapeHtml(item.ioc_type.toUpperCase())}</td>
        <td><span class="badge ${getBadgeClass(item.threat_level)}">${escapeHtml(item.threat_level)}</span></td>
        <td>${escapeHtml(item.threat_score)}/100</td>
        <td>${(item.tags || []).length
           ? item.tags.map((t) => `<span class="tag-pill">#${escapeHtml(t)}</span>`).join(" ")
           : `<span class="meta-text">—</span>`}
        </td>
        <td>${escapeHtml(item.last_checked.replace("T", " ").slice(0, 19))}</td>
      </tr>
    `
      )
      .join("");
  } catch (err) {
    tableBody.innerHTML = `<tr><td colspan="5" class="empty-row">Failed to load IOCs.</td></tr>`;
  }
}

lookupForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const ioc = iocInput.value.trim();
  if (!ioc) return;

  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  showStatus(`Analyzing ${ioc}...`, "info");

  try {
    const res = await fetch("/api/lookup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ioc,
        force_refresh: forceRefreshCheckbox.checked,
      }),
    });
    const json = await res.json();

    if (!res.ok || !json.success) {
      showStatus(json.error || "Lookup failed.", "error");
    } else {
      hideStatus();
      renderResult(json.data);
      loadRecentIocs();
    }
  } catch (err) {
    showStatus("Network error: Could not reach Flask server.", "error");
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Analyze IOC";
  }
});

refreshTableBtn.addEventListener("click", loadRecentIocs);

let levelChartInstance = null;
let trendChartInstance = null;

async function loadMetricsCharts() {
  try {
    const res = await fetch("/api/metrics");
    const json = await res.json();
    if (!json.success) return;

    const { level_counts, trend } = json.data;

    // 1. Threat Level Doughnut Chart
    const levelCtx = document.getElementById("threatLevelChart").getContext("2d");
    if (levelChartInstance) levelChartInstance.destroy();

    levelChartInstance = new Chart(levelCtx, {
      type: "doughnut",
      data: {
        labels: ["Low", "Medium", "High", "Critical"],
        datasets: [
          {
            data: [
              level_counts.Low || 0,
              level_counts.Medium || 0,
              level_counts.High || 0,
              level_counts.Critical || 0,
            ],
            backgroundColor: ["#10b981", "#facc15", "#f97316", "#ef4444"],
            borderColor: "#111827",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#e2e8f0" } },
        },
      },
    });

    // 2. Time-Series Line Chart
    const trendCtx = document.getElementById("threatTrendChart").getContext("2d");
    if (trendChartInstance) trendChartInstance.destroy();

    trendChartInstance = new Chart(trendCtx, {
      type: "line",
      data: {
        labels: trend.dates.length ? trend.dates : ["No Data"],
        datasets: [
          {
            label: "IOCs Scanned",
            data: trend.counts.length ? trend.counts : [0],
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.2)",
            fill: true,
            tension: 0.3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
          y: {
            beginAtZero: true,
            ticks: { stepSize: 1, color: "#94a3b8" },
            grid: { color: "#1e293b" },
          },
        },
        plugins: {
          legend: { labels: { color: "#e2e8f0" } },
        },
      },
    });
  } catch (err) {
    console.error("Failed to load charts:", err);
  }
}

// Page load hote hi recent IOCs table populate karo
loadRecentIocs();
loadMetricsCharts();

const feedTableBody = document.getElementById("feed-table-body");
const refreshFeedBtn = document.getElementById("refresh-feed-btn");

async function loadOpenThreatFeed() {
  feedTableBody.innerHTML = `<tr><td colspan="6" class="empty-row">Pulling live threat feed...</td></tr>`;
  try {
    const res = await fetch("/api/feeds");
    const json = await res.json();

    if (!json.success || !json.data.length) {
      feedTableBody.innerHTML = `<tr><td colspan="6" class="empty-row">${escapeHtml(json.error || "No active feed items found.")}</td></tr>`;
      return;
    }

    feedTableBody.innerHTML = json.data
      .map(
        (item) => `
      <tr>
        <td><strong>${escapeHtml(item.ip_address)}</strong></td>
        <td><span class="badge badge-critical">${escapeHtml(item.malware)}</span></td>
        <td>${escapeHtml(item.port)}</td>
        <td>${escapeHtml(item.country)}</td>
        <td>${escapeHtml(item.last_online)}</td>
        <td>
          <button class="secondary-btn investigate-btn" data-ip="${escapeHtml(item.ip_address)}">
            Investigate
          </button>
        </td>
      </tr>
    `
      )
      .join("");

    // One-click Investigate button: IP ko search bar mein daal kar scan trigger karta hai
    document.querySelectorAll(".investigate-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        iocInput.value = btn.getAttribute("data-ip");
        window.scrollTo({ top: 0, behavior: "smooth" });
        lookupForm.dispatchEvent(new Event("submit"));
      });
    });
  } catch (err) {
    feedTableBody.innerHTML = `<tr><td colspan="6" class="empty-row">Failed to load open threat feed.</td></tr>`;
  }
}

refreshFeedBtn.addEventListener("click", loadOpenThreatFeed);
loadOpenThreatFeed();

const tagForm = document.getElementById("tag-form");
const tagInput = document.getElementById("tag-input");

tagForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const tag = tagInput.value.trim();
  if (!currentIoc || !tag) return;

  try {
    const res = await fetch(`/api/iocs/${encodeURIComponent(currentIoc)}/tags`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tag }),
    });
    const json = await res.json();

    if (!res.ok || !json.success) {
      showStatus(json.error || "Failed to add tag.", "error");
    } else {
      hideStatus();
      tagInput.value = "";
      renderResult(json.data);
      loadRecentIocs();
    }
  } catch (err) {
    showStatus("Network error while saving tag.", "error");
  }
});