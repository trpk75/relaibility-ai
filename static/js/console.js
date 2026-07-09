// Test Console tab — detection only, no LLM call, no chat history.
(function () {
  const input = document.getElementById("console-input");
  const scanBtn = document.getElementById("console-scan");
  const results = document.getElementById("console-results");

  function render(data) {
    results.innerHTML = "";
    if (data.blocked) {
      const banner = document.createElement("div");
      banner.className = "finding-row";
      banner.innerHTML = `<div class="f-left"><strong>Would be blocked</strong><span class="f-preview">${
        data.block_reasons.map(r => `${r.category_label} (${r.severity})`).join(", ")
      }</span></div>`;
      results.appendChild(banner);
    } else if (data.sanitized_preview) {
      const banner = document.createElement("div");
      banner.className = "finding-row";
      banner.innerHTML = `<div class="f-left"><strong>Sanitized output</strong><span class="f-preview">${data.sanitized_preview}</span></div>`;
      results.appendChild(banner);
    }

    if (!data.findings.length) {
      const none = document.createElement("p");
      none.className = "muted";
      none.textContent = "No sensitive data detected.";
      results.appendChild(none);
      return;
    }

    data.findings.forEach((f) => {
      const row = document.createElement("div");
      row.className = "finding-row";
      const left = document.createElement("div");
      left.className = "f-left";
      left.innerHTML = `<strong>${f.category_label}</strong><span class="f-preview">${f.rule_label} — matched "${f.preview}" — action: ${f.action}</span>`;
      row.appendChild(left);
      row.appendChild(window.APP.badge(f.severity, f.severity));
      results.appendChild(row);
    });
  }

  scanBtn.addEventListener("click", async () => {
    const text = input.value.trim();
    if (!text) return;
    scanBtn.disabled = true;
    try {
      const data = await window.APP.fetchJSON("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      render(data);
    } catch (e) {
      results.innerHTML = `<p class="muted">Error: ${e.message}</p>`;
    } finally {
      scanBtn.disabled = false;
    }
  });
})();
