// Audit Log tab
(function () {
  const tableBody = document.getElementById("audit-table-body");
  const chart = document.getElementById("audit-chart");
  const categoryFilter = document.getElementById("audit-category-filter");
  const actionFilter = document.getElementById("audit-action-filter");
  const refreshBtn = document.getElementById("audit-refresh");
  const clearBtn = document.getElementById("audit-clear");

  let categoriesPopulated = false;

  function populateCategoryFilter() {
    if (categoriesPopulated) return;
    const meta = window.APP.getMeta();
    if (!meta) return;
    meta.categories.forEach((c) => {
      const opt = document.createElement("option");
      opt.value = c.label;
      opt.textContent = c.label;
      categoryFilter.appendChild(opt);
    });
    categoriesPopulated = true;
  }

  function renderChart(counts) {
    chart.innerHTML = "";
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    if (!entries.length) {
      chart.innerHTML = '<p class="muted">No detections logged yet.</p>';
      return;
    }
    const max = Math.max(...entries.map(([, c]) => c));
    entries.forEach(([label, count]) => {
      const wrap = document.createElement("div");
      wrap.className = "audit-bar-wrap";
      const bar = document.createElement("div");
      bar.className = "audit-bar";
      bar.style.height = `${Math.max(6, (count / max) * 80)}px`;
      wrap.appendChild(bar);
      const cap = document.createElement("div");
      cap.textContent = `${label.split(" ")[0]} (${count})`;
      wrap.appendChild(cap);
      chart.appendChild(wrap);
    });
  }

  function renderTable(events) {
    tableBody.innerHTML = "";
    if (!events.length) {
      tableBody.innerHTML = '<tr><td colspan="5" class="muted">No events match this filter.</td></tr>';
      return;
    }
    events.forEach((ev) => {
      const tr = document.createElement("tr");
      const badges = document.createElement("td");
      badges.className = "badges-cell";
      const seen = new Set();
      ev.categories.forEach((c) => {
        const key = c.category_label + c.severity;
        if (seen.has(key)) return;
        seen.add(key);
        badges.appendChild(window.APP.badge(c.severity, c.category_label));
      });
      tr.innerHTML = `
        <td>${window.APP.fmtTime(ev.ts)}</td>
        <td>${ev.source}</td>
        <td>${ev.overall_action}</td>
      `;
      tr.appendChild(badges);
      const previewTd = document.createElement("td");
      previewTd.className = "f-preview";
      previewTd.textContent = ev.preview;
      tr.appendChild(previewTd);
      tableBody.appendChild(tr);
    });
  }

  async function refresh() {
    populateCategoryFilter();
    const params = new URLSearchParams();
    if (categoryFilter.value) params.set("category", categoryFilter.value);
    if (actionFilter.value) params.set("action", actionFilter.value);
    const data = await window.APP.fetchJSON(`/api/audit?${params.toString()}`);
    renderTable(data.events);
    renderChart(data.category_counts);
  }

  refreshBtn.addEventListener("click", refresh);
  categoryFilter.addEventListener("change", refresh);
  actionFilter.addEventListener("change", refresh);

  clearBtn.addEventListener("click", async () => {
    if (!confirm("Clear the entire audit log? This cannot be undone.")) return;
    await window.APP.fetchJSON("/api/audit/clear", { method: "POST" });
    refresh();
  });

  document.addEventListener("tab-activated", (e) => {
    if (e.detail === "audit") refresh();
  });
  document.addEventListener("meta-ready", () => {
    populateCategoryFilter();
    refresh();
  });
})();
