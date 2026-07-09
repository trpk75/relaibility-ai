// Chat tab
(function () {
  const form = document.getElementById("chat-form");
  const input = document.getElementById("chat-input");
  const sendBtn = document.getElementById("chat-send");
  const messages = document.getElementById("chat-messages");
  const empty = document.getElementById("chat-empty");
  const countersEl = document.getElementById("session-counters");
  const snapshotEl = document.getElementById("policy-snapshot");

  const sessionCounts = {}; // category_label -> count

  function addBubble(role, text) {
    const wrap = document.createElement("div");
    wrap.className = `msg msg-${role}`;
    if (role === "assistant") {
      wrap.innerHTML = window.APP.renderMarkdown(text);
    } else {
      wrap.textContent = text;
    }
    messages.appendChild(wrap);
    messages.scrollTop = messages.scrollHeight;
    return wrap;
  }

  function renderFindingsBadges(container, findings) {
    if (!findings || !findings.length) return;
    const row = document.createElement("div");
    row.className = "msg-badges";
    findings.forEach((f) => row.appendChild(window.APP.badge(f.severity, `${f.category_label}`)));
    container.appendChild(row);
  }

  function addRevealToggle(container, label, content) {
    const toggle = document.createElement("span");
    toggle.className = "reveal-toggle";
    toggle.textContent = label;
    const panel = document.createElement("div");
    panel.className = "reveal-panel";
    panel.textContent = content;
    toggle.addEventListener("click", () => panel.classList.toggle("open"));
    container.appendChild(toggle);
    container.appendChild(panel);
  }

  function updateSessionCounters(findings) {
    findings.forEach((f) => {
      sessionCounts[f.category_label] = (sessionCounts[f.category_label] || 0) + 1;
    });
    const entries = Object.entries(sessionCounts).sort((a, b) => b[1] - a[1]);
    countersEl.innerHTML = "";
    if (!entries.length) {
      countersEl.innerHTML = '<p class="muted">No detections yet.</p>';
      return;
    }
    entries.forEach(([label, count]) => {
      const row = document.createElement("div");
      row.className = "counter-row";
      row.innerHTML = `<span>${label}</span><span class="count">${count}</span>`;
      countersEl.appendChild(row);
    });
  }

  async function refreshSnapshot() {
    try {
      const policy = await window.APP.fetchJSON("/api/config");
      const g = policy.global;
      snapshotEl.innerHTML = "";
      const rows = [
        ["Block on critical", g.block_on_critical],
        ["Require preview", g.require_preview],
        ["Tokenize round-trip", g.tokenize_round_trip],
        ["Audit logging", g.audit_logging],
        ["Force mock LLM", g.use_mock_llm],
      ];
      rows.forEach(([label, val]) => {
        const row = document.createElement("div");
        row.className = "snap-row";
        row.innerHTML = `<span>${label}</span><span>${val ? "On" : "Off"}</span>`;
        snapshotEl.appendChild(row);
      });
    } catch (e) {
      snapshotEl.textContent = "Could not load policy.";
    }
  }

  function renderAssistantReply(res) {
    updateSessionCounters(res.findings || []);
    const assistantBubble = addBubble("assistant", res.reply);
    if (res.is_mock) {
      const tag = document.createElement("div");
      tag.className = "msg-badges";
      tag.appendChild(window.APP.badge("info", "mock LLM"));
      assistantBubble.appendChild(tag);
    }
  }

  async function sendConfirmed(text) {
    const res = await window.APP.fetchJSON("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text, confirmed: true }),
    });
    renderAssistantReply(res);
  }

  function renderConfirmationGate(userBubble, text, res) {
    renderFindingsBadges(userBubble, res.findings || []);
    const sys = addBubble("system", "Preview required — review before sending.");
    sys.classList.add("info");
    if (res.sanitized_preview && res.sanitized_preview !== text) {
      addRevealToggle(sys, "Show what would be sent", res.sanitized_preview);
    }
    const actions = document.createElement("div");
    actions.className = "confirm-actions";
    const sendNowBtn = document.createElement("button");
    sendNowBtn.type = "button";
    sendNowBtn.textContent = "Send";
    sendNowBtn.className = "confirm-send";
    const cancelNowBtn = document.createElement("button");
    cancelNowBtn.type = "button";
    cancelNowBtn.textContent = "Cancel";
    cancelNowBtn.className = "confirm-cancel";
    actions.appendChild(sendNowBtn);
    actions.appendChild(cancelNowBtn);
    sys.appendChild(actions);

    cancelNowBtn.addEventListener("click", () => {
      actions.remove();
      const note = document.createElement("span");
      note.className = "muted";
      note.textContent = " Cancelled — not sent.";
      sys.appendChild(note);
    });

    sendNowBtn.addEventListener("click", async () => {
      actions.remove();
      try {
        await sendConfirmed(text);
      } catch (err) {
        addBubble("system", `Error: ${err.message}`);
      }
    });
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    sendBtn.disabled = true;
    if (empty) empty.style.display = "none";

    const userBubble = addBubble("user", text);

    try {
      const res = await window.APP.fetchJSON("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text }),
      });

      if (res.blocked) {
        renderFindingsBadges(userBubble, res.block_reasons.map(r => ({
          severity: r.severity, category_label: r.category_label,
        })));
        const sys = addBubble("system", "Message blocked — not sent to the LLM.");
        const reasons = res.block_reasons.map(r => `${r.category_label} (${r.rule_label}, ${r.severity})`).join("; ");
        addRevealToggle(sys, "Why?", reasons || "Policy blocked this message.");
        updateSessionCounters(res.findings || []);
        return;
      }

      if (res.needs_confirmation) {
        renderConfirmationGate(userBubble, text, res);
        return;
      }

      renderFindingsBadges(userBubble, res.findings || []);
      if (res.sanitized_preview && res.sanitized_preview !== text) {
        addRevealToggle(userBubble, "Show what was actually sent", res.sanitized_preview);
      }
      renderAssistantReply(res);
    } catch (err) {
      addBubble("system", `Error: ${err.message}`);
    } finally {
      sendBtn.disabled = false;
      input.focus();
    }
  });

  document.addEventListener("tab-activated", (e) => {
    if (e.detail === "chat") refreshSnapshot();
  });
  document.addEventListener("policy-updated", refreshSnapshot);
  document.addEventListener("meta-ready", refreshSnapshot);
})();
