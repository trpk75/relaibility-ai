// Configuration tab
(function () {
  const catBody = document.getElementById("category-table-body");
  const customList = document.getElementById("custom-rules-list");
  const customForm = document.getElementById("custom-rule-form");
  const crName = document.getElementById("cr-name");
  const crType = document.getElementById("cr-type");
  const crPattern = document.getElementById("cr-pattern");
  const crCategory = document.getElementById("cr-category");
  const crAction = document.getElementById("cr-action");
  const crSeverity = document.getElementById("cr-severity");
  const allowlistItems = document.getElementById("allowlist-items");
  const allowlistForm = document.getElementById("allowlist-form");
  const allowlistInput = document.getElementById("allowlist-input");
  const saveBtn = document.getElementById("save-config");
  const resetBtn = document.getElementById("reset-config");
  const saveStatus = document.getElementById("save-status");

  const globalIds = {
    block_on_critical: "g-block-critical",
    require_preview: "g-preview",
    tokenize_round_trip: "g-tokenize",
    audit_logging: "g-audit",
    use_mock_llm: "g-mock",
  };

  let currentPolicy = null;

  function populateSelect(sel, values, { includeAll } = {}) {
    sel.innerHTML = "";
    if (includeAll) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "All";
      sel.appendChild(opt);
    }
    values.forEach((v) => {
      const opt = document.createElement("option");
      opt.value = v.id !== undefined ? v.id : v;
      opt.textContent = v.label !== undefined ? v.label : v;
      sel.appendChild(opt);
    });
  }

  function renderCategoryTable(meta, policy) {
    catBody.innerHTML = "";
    meta.categories.forEach((cat) => {
      const cfg = policy.categories[cat.id] || {};
      const tr = document.createElement("tr");
      tr.dataset.catId = cat.id;

      const nameTd = document.createElement("td");
      nameTd.innerHTML = `<span class="cat-name">${cat.label}</span><span class="cat-desc">${cat.description}</span>`;
      tr.appendChild(nameTd);

      const enabledTd = document.createElement("td");
      const enabledInput = document.createElement("input");
      enabledInput.type = "checkbox";
      enabledInput.checked = !!cfg.enabled;
      enabledInput.className = "cat-enabled";
      enabledTd.appendChild(enabledInput);
      tr.appendChild(enabledTd);

      const actionTd = document.createElement("td");
      const actionSel = document.createElement("select");
      actionSel.className = "cat-action";
      meta.actions.forEach((a) => {
        const opt = document.createElement("option");
        opt.value = a;
        opt.textContent = a;
        if (a === cfg.action) opt.selected = true;
        actionSel.appendChild(opt);
      });
      actionTd.appendChild(actionSel);
      tr.appendChild(actionTd);

      const sevTd = document.createElement("td");
      const sevSel = document.createElement("select");
      sevSel.className = "cat-severity";
      meta.severities.forEach((s) => {
        const opt = document.createElement("option");
        opt.value = s;
        opt.textContent = s;
        if (s === cfg.severity) opt.selected = true;
        sevSel.appendChild(opt);
      });
      sevTd.appendChild(sevSel);
      tr.appendChild(sevTd);

      const sensTd = document.createElement("td");
      const sensSel = document.createElement("select");
      sensSel.className = "cat-sensitivity";
      meta.sensitivities.forEach((s) => {
        const opt = document.createElement("option");
        opt.value = s;
        opt.textContent = s;
        if (s === cfg.sensitivity) opt.selected = true;
        sensSel.appendChild(opt);
      });
      sensTd.appendChild(sensSel);
      tr.appendChild(sensTd);

      catBody.appendChild(tr);
    });
  }

  function renderCustomRules(policy) {
    customList.innerHTML = "";
    if (!policy.custom_rules.length) {
      customList.innerHTML = '<p class="muted">No custom rules yet.</p>';
      return;
    }
    policy.custom_rules.forEach((cr) => {
      const row = document.createElement("div");
      row.className = "chip-row";
      row.innerHTML = `<span><strong>${cr.name}</strong> — ${cr.type}: <code>${cr.pattern}</code> → ${cr.category} / ${cr.action} / ${cr.severity}</span>`;
      const btn = document.createElement("button");
      btn.className = "remove-btn";
      btn.textContent = "Remove";
      btn.addEventListener("click", () => removeCustomRule(cr.id));
      row.appendChild(btn);
      customList.appendChild(row);
    });
  }

  function renderAllowlist(policy) {
    allowlistItems.innerHTML = "";
    if (!policy.allowlist.length) {
      allowlistItems.innerHTML = '<p class="muted">No allowlist entries.</p>';
      return;
    }
    policy.allowlist.forEach((entry) => {
      const row = document.createElement("div");
      row.className = "chip-row";
      row.innerHTML = `<span><code>${entry}</code></span>`;
      const btn = document.createElement("button");
      btn.className = "remove-btn";
      btn.textContent = "Remove";
      btn.addEventListener("click", () => removeAllowlistEntry(entry));
      row.appendChild(btn);
      allowlistItems.appendChild(row);
    });
  }

  function renderGlobals(policy) {
    Object.entries(globalIds).forEach(([key, id]) => {
      document.getElementById(id).checked = !!policy.global[key];
    });
  }

  async function loadAll() {
    const meta = window.APP.getMeta() || (await window.APP.loadMeta());
    const policy = await window.APP.fetchJSON("/api/config");
    currentPolicy = policy;
    populateSelect(crCategory, meta.categories.map(c => ({ id: c.id, label: c.label })));
    populateSelect(crAction, meta.actions);
    populateSelect(crSeverity, meta.severities);
    renderCategoryTable(meta, policy);
    renderCustomRules(policy);
    renderAllowlist(policy);
    renderGlobals(policy);
  }

  async function saveFromTable() {
    const categories = {};
    catBody.querySelectorAll("tr").forEach((tr) => {
      categories[tr.dataset.catId] = {
        enabled: tr.querySelector(".cat-enabled").checked,
        action: tr.querySelector(".cat-action").value,
        severity: tr.querySelector(".cat-severity").value,
        sensitivity: tr.querySelector(".cat-sensitivity").value,
      };
    });
    const global = {};
    Object.entries(globalIds).forEach(([key, id]) => {
      global[key] = document.getElementById(id).checked;
    });
    saveStatus.textContent = "Saving…";
    try {
      currentPolicy = await window.APP.fetchJSON("/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ categories, global }),
      });
      saveStatus.textContent = "Saved.";
      document.dispatchEvent(new CustomEvent("policy-updated"));
      setTimeout(() => (saveStatus.textContent = ""), 2000);
    } catch (e) {
      saveStatus.textContent = `Save failed: ${e.message}`;
    }
  }

  async function persistPolicy(partial) {
    currentPolicy = await window.APP.fetchJSON("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(partial),
    });
    document.dispatchEvent(new CustomEvent("policy-updated"));
  }

  async function removeCustomRule(id) {
    const rules = currentPolicy.custom_rules.filter((r) => r.id !== id);
    await persistPolicy({ custom_rules: rules });
    renderCustomRules(currentPolicy);
  }

  async function removeAllowlistEntry(entry) {
    const list = currentPolicy.allowlist.filter((e) => e !== entry);
    await persistPolicy({ allowlist: list });
    renderAllowlist(currentPolicy);
  }

  customForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const rules = [...currentPolicy.custom_rules, {
      name: crName.value.trim(),
      type: crType.value,
      pattern: crPattern.value.trim(),
      category: crCategory.value,
      action: crAction.value,
      severity: crSeverity.value,
    }];
    await persistPolicy({ custom_rules: rules });
    renderCustomRules(currentPolicy);
    customForm.reset();
  });

  allowlistForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = allowlistInput.value.trim();
    if (!val) return;
    const list = [...currentPolicy.allowlist, val];
    await persistPolicy({ allowlist: list });
    renderAllowlist(currentPolicy);
    allowlistForm.reset();
  });

  saveBtn.addEventListener("click", saveFromTable);

  resetBtn.addEventListener("click", async () => {
    if (!confirm("Reset all reliability configuration to defaults?")) return;
    currentPolicy = await window.APP.fetchJSON("/api/config/reset", { method: "POST" });
    const meta = window.APP.getMeta();
    renderCategoryTable(meta, currentPolicy);
    renderCustomRules(currentPolicy);
    renderAllowlist(currentPolicy);
    renderGlobals(currentPolicy);
    document.dispatchEvent(new CustomEvent("policy-updated"));
    saveStatus.textContent = "Reset to defaults.";
    setTimeout(() => (saveStatus.textContent = ""), 2000);
  });

  document.addEventListener("meta-ready", loadAll);
})();
