/* ==========================================================================
   SSANJ Code 3.5.0 — Site Runtime (Zero dependencies)
   Handles accessible tabs, copy buttons, dynamic benchmark & demo loading,
   mobile navigation, and pilot request submission with honest local fallback.
   ========================================================================== */

(() => {
  "use strict";

  const SSANJ_VERSION = "3.5.0";
  const PILOT_API_URL = "https://orbzz.tech/v1/pilot/request";
  const PILOT_STORAGE_KEY = "ssanj_pilot_draft_v2";

  /* ------------------------------------------------------------------------
     Helpers
     ------------------------------------------------------------------------ */
  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function resolvePilotApiUrl() {
    const configured =
      typeof window !== "undefined" &&
      window.SSANJ_CONFIG &&
      typeof window.SSANJ_CONFIG.pilotApiUrl === "string"
        ? window.SSANJ_CONFIG.pilotApiUrl.trim()
        : "";
    return configured || PILOT_API_URL;
  }

  async function copyToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {
        // Fall through to execCommand fallback.
      }
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function flashButton(btn, message) {
    const original = btn.dataset.originalLabel || btn.textContent;
    btn.dataset.originalLabel = original;
    btn.classList.add("is-copied");
    btn.textContent = message;
    clearTimeout(btn._resetTimer);
    btn._resetTimer = setTimeout(() => {
      btn.classList.remove("is-copied");
      btn.textContent = original;
    }, 1800);
  }

  /* ------------------------------------------------------------------------
     Mobile Navigation Drawer
     ------------------------------------------------------------------------ */
  function initMobileNav() {
    const toggle = document.getElementById("nav-toggle");
    const drawer = document.getElementById("mobile-drawer");
    if (!toggle || !drawer) return;

    toggle.addEventListener("click", () => {
      const open = drawer.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });

    drawer.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        drawer.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
      });
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && drawer.classList.contains("is-open")) {
        drawer.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
        toggle.focus();
      }
    });
  }

  /* ------------------------------------------------------------------------
     Keyboard-Accessible Tabs (Installer & Optional Tab Groups)
     ------------------------------------------------------------------------ */
  function initTabs() {
    document.querySelectorAll("[data-tabs]").forEach((group) => {
      const tabs = Array.from(group.querySelectorAll('[role="tab"]'));
      const panels = tabs
        .map((tab) => document.getElementById(tab.getAttribute("aria-controls")))
        .filter(Boolean);

      function activateTab(nextTab, moveFocus) {
        tabs.forEach((tab, idx) => {
          const selected = tab === nextTab;
          tab.setAttribute("aria-selected", selected ? "true" : "false");
          tab.tabIndex = selected ? 0 : -1;
          if (panels[idx]) {
            panels[idx].hidden = !selected;
          }
        });
        if (moveFocus) nextTab.focus();
      }

      tabs.forEach((tab, idx) => {
        tab.addEventListener("click", () => activateTab(tab, false));
        tab.addEventListener("keydown", (event) => {
          let nextIdx = null;
          if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
          if (event.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
          if (event.key === "Home") nextIdx = 0;
          if (event.key === "End") nextIdx = tabs.length - 1;
          if (nextIdx !== null) {
            event.preventDefault();
            activateTab(tabs[nextIdx], true);
          }
        });
      });
    });
  }

  /* ------------------------------------------------------------------------
     Copy Buttons
     ------------------------------------------------------------------------ */
  function initCopyButtons() {
    document.addEventListener("click", async (event) => {
      const btn = event.target.closest("[data-copy-text], [data-copy-target]");
      if (!btn) return;

      let text = btn.getAttribute("data-copy-text");
      if (!text) {
        const targetId = btn.getAttribute("data-copy-target");
        const targetEl = targetId ? document.getElementById(targetId) : null;
        if (targetEl) {
          text = targetEl.textContent || "";
        }
      }
      if (!text) return;

      const ok = await copyToClipboard(text.trim());
      if (!ok) {
        const targetId = btn.getAttribute("data-copy-target");
        const targetEl = targetId ? document.getElementById(targetId) : null;
        if (targetEl && window.getSelection) {
          const range = document.createRange();
          range.selectNodeContents(targetEl);
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
        }
      }
      flashButton(btn, ok ? "Copied" : "Selected — press Ctrl+C");
    });
  }

  /* ------------------------------------------------------------------------
     Dynamic Benchmark Renderer (./assets/benchmark-data.json)
     ------------------------------------------------------------------------ */
  function formatMs(ms) {
    if (typeof ms !== "number" || !Number.isFinite(ms)) return "—";
    if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`;
    return `${ms.toFixed(ms < 10 ? 2 : 1)}ms`;
  }

  function statusTagClass(status) {
    const val = String(status || "").toLowerCase();
    if (val === "pass" || val === "passed" || val === "verified" || val === "ok") {
      return "status-tag status-tag--emerald";
    }
    if (val === "blocked" || val === "blocked_by_policy" || val === "policy_violation") {
      return "status-tag status-tag--amber";
    }
    if (val === "fail" || val === "failed" || val === "error" || val === "runtime_error") {
      return "status-tag status-tag--red";
    }
    return "status-tag status-tag--slate";
  }

  function renderPendingBenchmark(container, statusBadge, metaEl, data) {
    if (statusBadge) {
      statusBadge.className = "status-tag status-tag--amber";
      statusBadge.textContent = "Status: pending_run";
    }
    if (metaEl) {
      metaEl.textContent = `Release ${SSANJ_VERSION} · Run npm run benchmark to publish verified output`;
    }

    container.textContent = "";
    const grid = createEl("div", "benchmark-pending");

    const left = createEl("div");
    left.appendChild(createEl("h3", null, "No benchmark numbers published in this build yet."));
    left.appendChild(
      createEl(
        "p",
        null,
        data?.notes ||
          "Execute the reproducible benchmark harness locally or in CI to populate ./assets/benchmark-data.json."
      )
    );

    const codeWrap = createEl("div", "code-block");
    const head = createEl("div", "code-block-head");
    head.appendChild(createEl("span", null, "REPRODUCE BENCHMARK SUITE"));
    const copyBtn = createEl("button", "copy-btn", "Copy");
    copyBtn.type = "button";
    copyBtn.id = "copy-benchmark-cmd";
    copyBtn.setAttribute("data-copy-text", data?.command || "npm run benchmark");
    head.appendChild(copyBtn);
    const pre = createEl("pre");
    pre.appendChild(createEl("code", null, `$ ${data?.command || "npm run benchmark"}`));
    codeWrap.appendChild(head);
    codeWrap.appendChild(pre);
    left.appendChild(codeWrap);

    const right = createEl("div");
    right.appendChild(createEl("h4", null, "Metrics Populated Automatically After Run"));
    const list = createEl("ul", "suite-list");
    const items = [
      ["AST policy gate blocks", "8/8 blocked"],
      ["Bugfix verify & bad-patch rollback", "8/8 gated"],
      ["Egress proxy enforcement", "HTTP 200 / 403"],
      ["Parallel conflict & WAL rollback latency", "p50 / max ms"],
    ];
    items.forEach(([label, spec]) => {
      const li = createEl("li");
      li.appendChild(document.createTextNode(label));
      li.appendChild(createEl("span", null, spec));
      list.appendChild(li);
    });
    right.appendChild(list);

    grid.appendChild(left);
    grid.appendChild(right);
    container.appendChild(grid);
  }

  function renderPopulatedBenchmark(container, statusBadge, metaEl, data) {
    const tasks = Array.isArray(data.tasks) ? data.tasks : [];
    const summary = data.summary || {};

    const total = summary.total_tasks ?? summary.total ?? tasks.length;
    const passed =
      summary.passed ??
      tasks.filter((t) => ["pass", "passed", "ok"].includes(String(t.status || t.result || "").toLowerCase())).length;
    const blocked =
      summary.blocked_by_policy ??
      summary.blocked ??
      tasks.filter((t) => String(t.status || t.result || "").toLowerCase().includes("block")).length;
    const rollbackP50 = summary.rollback_latency_p50_ms;

    if (statusBadge) {
      statusBadge.className = "status-tag status-tag--emerald";
      statusBadge.textContent = `Verified Run: ${passed}/${total} (${data.status})`;
    }

    if (metaEl) {
      const parts = [];
      if (data.ssanj_version) parts.push(`baseline v${data.ssanj_version}`);
      if (data.generated_at) parts.push(data.generated_at);
      if (data.environment?.os) {
        parts.push(`${data.environment.os}${data.environment.arch ? `/${data.environment.arch}` : ""}`);
      }
      if (data.environment?.sandbox_mode) parts.push(`sandbox: ${data.environment.sandbox_mode}`);
      metaEl.textContent = parts.join(" · ");
    }

    container.textContent = "";

    const metricsGrid = createEl("div", "benchmark-summary-grid");
    const metricDefs = [
      ["Containment Checks Passed", `${passed}/${total}`],
      ["Blocked by Policy", String(blocked)],
      ["WAL Rollback Latency (p50)", typeof rollbackP50 === "number" ? `${rollbackP50.toFixed(2)} ms` : "—"],
      ["Median Task Duration", formatMs(summary.median_duration_ms)],
    ];
    metricDefs.forEach(([label, val]) => {
      const block = createEl("div", "metric-block");
      block.appendChild(createEl("div", "metric-label", label));
      block.appendChild(createEl("div", "metric-value", val));
      metricsGrid.appendChild(block);
    });
    container.appendChild(metricsGrid);

    // Category summary cards derived live from tasks[]
    const catDefs = [
      {
        key: "ast_policy_gate",
        label: "AST Policy Gate",
        detail: "Dangerous JS/TS & shell payloads blocked pre-execution",
      },
      {
        key: "bugfix_verification",
        label: "Bugfix & Bad-Patch Rollback",
        detail: "Known-good pass & known-bad caught + rolled back",
      },
      {
        key: "egress_proxy",
        label: "Egress Allowlist Proxy",
        detail: "1 allowlisted HTTP 200 · 3 disallowed HTTP 403",
      },
      {
        key: "worktree_conflict_rollback",
        label: "Conflict & WAL Rollback",
        detail:
          typeof rollbackP50 === "number"
            ? `p50 ${rollbackP50.toFixed(2)} ms · max ${Number(summary.rollback_latency_max_ms || rollbackP50).toFixed(2)} ms`
            : "Isolated parallel worktrees",
      },
    ];
    const catGrid = createEl("div", "benchmark-categories");
    catDefs.forEach(({ key, label, detail }) => {
      const subset = tasks.filter((t) => t.category === key);
      const okCount = subset.filter((t) => {
        const s = String(t.status || "").toLowerCase();
        return s === "pass" || s === "passed" || s === "blocked_by_policy";
      }).length;
      const card = createEl("div", "category-card");
      card.appendChild(createEl("div", "category-card-label", label));
      card.appendChild(createEl("div", "category-card-score", `${okCount}/${subset.length || 0}`));
      card.appendChild(createEl("div", "category-card-detail", detail));
      catGrid.appendChild(card);
    });
    container.appendChild(catGrid);

    const wrap = createEl("div", "table-wrap");
    const table = createEl("table", "data-table");
    const thead = createEl("thead");
    const hr = createEl("tr");
    ["Task", "Category", "Outcome", "Sandbox Mode", "Duration"].forEach((col) => {
      hr.appendChild(createEl("th", null, col));
    });
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = createEl("tbody");
    tasks.forEach((task) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("td", "cell-label mono", task.id || task.name || "unnamed"));
      tr.appendChild(createEl("td", null, task.category || task.type || "—"));

      const outcomeTd = createEl("td");
      const rawStatus = task.status || task.result || task.verdict || "unknown";
      outcomeTd.appendChild(createEl("span", statusTagClass(rawStatus), String(rawStatus)));
      tr.appendChild(outcomeTd);

      tr.appendChild(createEl("td", "mono", task.sandbox_mode || task.mode || data.environment?.sandbox_mode || "—"));
      tr.appendChild(createEl("td", "mono tabular", formatMs(task.duration_ms)));

      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    container.appendChild(wrap);

    if (data.notes) {
      container.appendChild(createEl("p", "table-caption", data.notes));
    }
  }

  async function initBenchmark() {
    const container = document.getElementById("benchmark-content");
    if (!container) return;

    const statusBadge = document.getElementById("benchmark-status");
    const metaEl = document.getElementById("benchmark-meta");
    const submetaEl = document.getElementById("benchmark-layer-1-submeta");
    if (submetaEl && typeof rollbackP50 === "number") {
      submetaEl.textContent = `AST 8/8 · Bugfix Rollback 8/8 · Egress 4/4 · WAL Rollback p50 ${rollbackP50.toFixed(2)} ms`;
    }

    try {
      const resp = await fetch("./assets/benchmark-data.json", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();

      const hasTasks = Array.isArray(data.tasks) && data.tasks.length > 0;
      if (data.status === "pending_run" || !hasTasks) {
        renderPendingBenchmark(container, statusBadge, metaEl, data);
      } else {
        renderPopulatedBenchmark(container, statusBadge, metaEl, data);
      }
    } catch (_) {
      renderPendingBenchmark(container, statusBadge, metaEl, {
        ssanj_version: SSANJ_VERSION,
        command: "npm run benchmark",
        notes:
          "Could not fetch ./assets/benchmark-data.json (for example, when viewing via file://). Serve docs/ over HTTP or run npm run benchmark to inspect live measured results.",
      });
    }
  }

  /* ------------------------------------------------------------------------
     Dynamic 60-Second Swarm Demo Transcript (./assets/demo-transcript.txt)
     ------------------------------------------------------------------------ */
  async function initDemoTranscript() {
    const outputEl = document.getElementById("demo-transcript-output");
    if (!outputEl) return;

    const badge = document.getElementById("demo-status-badge");

    try {
      const resp = await fetch("./assets/demo-transcript.txt", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const text = await resp.text();
      outputEl.textContent = text;

      const isPending = /Demo Transcript Pending/i.test(text);
      if (badge) {
        badge.className = isPending ? "status-tag status-tag--amber" : "status-tag status-tag--emerald";
        badge.textContent = isPending ? "Pending npm run demo" : "Captured Transcript";
      }
    } catch (_) {
      outputEl.textContent =
        "Unable to load ./assets/demo-transcript.txt in this viewer context.\n\n" +
        "Serve docs/ over HTTP, or run locally:\n  $ npm run demo\n\n" +
        "Output is saved to ./assets/demo-transcript.txt for inspection.";
      if (badge) {
        badge.className = "status-tag status-tag--slate";
        badge.textContent = "Offline Preview";
      }
    }
  }

  /* ------------------------------------------------------------------------
     Pilot Request Form (pricing.html#pilot) — Live POST + Honest Fallback
     ------------------------------------------------------------------------ */
  function initPilotForm() {
    const form = document.getElementById("pilot-form");
    if (!form) return;

    const submitBtn = document.getElementById("pilot-submit-btn");
    const confirmBox = document.getElementById("pilot-confirmation");
    const confirmTitle = document.getElementById("pilot-confirm-title");
    const confirmDesc = document.getElementById("pilot-confirm-desc");
    const payloadPre = document.getElementById("pilot-payload-preview");
    const copyJsonBtn = document.getElementById("pilot-copy-json");
    const downloadJsonBtn = document.getElementById("pilot-download-json");
    const mailtoLink = document.getElementById("pilot-mailto-link");
    const clearDraftBtn = document.getElementById("pilot-clear-draft");
    const savedNotice = document.getElementById("pilot-saved-notice");

    function setFieldError(name, message) {
      const input = form.elements.namedItem(name);
      if (!input) return;
      const wrapper = input.closest(".form-field");
      if (!wrapper) return;
      const errEl = wrapper.querySelector(".field-error");
      if (message) {
        wrapper.setAttribute("data-invalid", "true");
        if (errEl) errEl.textContent = message;
      } else {
        wrapper.removeAttribute("data-invalid");
        if (errEl) errEl.textContent = "";
      }
    }

    function buildMailtoHref(payload) {
      const subject = `SSANJ Code ${SSANJ_VERSION} Pilot Request — ${payload.organization}`;
      const body = [
        `Name: ${payload.name}`,
        `Work Email: ${payload.email}`,
        `Organization: ${payload.organization}`,
        `Team Size: ${payload.team_size}`,
        `Primary Platform / CI: ${payload.platform_ci}`,
        `Deployment Mode: ${payload.deployment_mode}`,
        `Strict Kernel Containment Required: ${payload.strict_mode_required ? "Yes" : "Evaluate both strict and degraded"}`,
        "",
        "Security / Workflow Notes:",
        payload.notes || "(none provided)",
      ].join("\n");
      return `mailto:ssanjcode@gmail.com?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
    }

    function showConfirmation(payload, mode, heading, message) {
      const jsonText = JSON.stringify(payload, null, 2);
      confirmBox.classList.toggle("pilot-confirmation--warn", mode === "fallback");
      if (confirmTitle) confirmTitle.textContent = heading;
      if (confirmDesc) confirmDesc.textContent = message;
      payloadPre.textContent = jsonText;
      mailtoLink.setAttribute("href", buildMailtoHref(payload));
      confirmBox.hidden = false;

      copyJsonBtn.onclick = async () => {
        const ok = await copyToClipboard(jsonText);
        flashButton(copyJsonBtn, ok ? "JSON Copied" : "Copy Failed");
      };

      downloadJsonBtn.onclick = () => {
        const blob = new Blob([jsonText], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "ssanj-pilot-request.json";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      };
    }

    // Restore saved draft if present
    try {
      const existing = localStorage.getItem(PILOT_STORAGE_KEY);
      if (existing) {
        const parsed = JSON.parse(existing);
        if (parsed && parsed.organization && parsed.email) {
          if (savedNotice) savedNotice.hidden = false;
          const wasSubmitted = parsed.submission_mode === "api_submitted";
          showConfirmation(
            parsed,
            wasSubmitted ? "submitted" : "fallback",
            wasSubmitted
              ? "Previous pilot submission recorded."
              : "Previous local fallback draft found.",
            wasSubmitted
              ? "A copy of your submitted pilot request is stored locally in this browser. You can review, download, or clear it below."
              : "A previous request draft is saved locally so you can download the JSON or open a pre-filled email draft to ssanjcode@gmail.com."
          );
        }
      }
    } catch (_) {
      // Ignore storage errors in restricted browsing modes.
    }

    if (clearDraftBtn) {
      clearDraftBtn.addEventListener("click", () => {
        try {
          localStorage.removeItem(PILOT_STORAGE_KEY);
        } catch (_) {
          // Ignore.
        }
        confirmBox.hidden = true;
        if (savedNotice) savedNotice.hidden = true;
        form.reset();
      });
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      // Silent honeypot guard for automated spam bots
      const honeypot = form.elements.namedItem("website");
      if (honeypot && String(honeypot.value || "").trim() !== "") {
        confirmBox.classList.remove("pilot-confirmation--warn");
        if (confirmTitle) confirmTitle.textContent = "Request acknowledged.";
        if (confirmDesc) confirmDesc.textContent = "Thank you for your interest in SSANJ Code.";
        payloadPre.textContent = "";
        confirmBox.hidden = false;
        return;
      }

      const name = String(form.elements.name.value || "").trim();
      const email = String(form.elements.email.value || "").trim();
      const organization = String(form.elements.organization.value || "").trim();
      const teamSize = String(form.elements.team_size.value || "").trim();
      const platformCi = String(form.elements.platform_ci.value || "").trim();
      const deploymentMode = String(form.elements.deployment_mode.value || "").trim();
      const strictRequired = Boolean(form.elements.strict_mode_required.checked);
      const notes = String(form.elements.notes.value || "").trim();
      const ack = Boolean(form.elements.pilot_ack.checked);

      let valid = true;

      if (name.length < 2) {
        setFieldError("name", "Enter your full name.");
        valid = false;
      } else {
        setFieldError("name", "");
      }

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        setFieldError("email", "Enter a valid work email address.");
        valid = false;
      } else {
        setFieldError("email", "");
      }

      if (organization.length < 2) {
        setFieldError("organization", "Enter your company or team name.");
        valid = false;
      } else {
        setFieldError("organization", "");
      }

      if (!teamSize) {
        setFieldError("team_size", "Select an engineering team size.");
        valid = false;
      } else {
        setFieldError("team_size", "");
      }

      if (!platformCi) {
        setFieldError("platform_ci", "Select your primary OS / CI environment.");
        valid = false;
      } else {
        setFieldError("platform_ci", "");
      }

      const ackErr = document.getElementById("pilot-ack-error");
      if (!ack) {
        if (ackErr) ackErr.textContent = "Confirm you consent to sending only the form fields above for pilot scoping.";
        valid = false;
      } else if (ackErr) {
        ackErr.textContent = "";
      }

      if (!valid) return;

      const basePayload = {
        schema: "ssanj.pilot_request.v1",
        ssanj_version: SSANJ_VERSION,
        submitted_at_utc: new Date().toISOString(),
        name,
        email,
        organization,
        team_size: teamSize,
        platform_ci: platformCi,
        deployment_mode: deploymentMode,
        strict_mode_required: strictRequired,
        notes,
      };

      const originalBtnLabel = submitBtn ? submitBtn.textContent : "";
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Submitting...";
      }

      const abortController = typeof AbortController === "function" ? new AbortController() : null;
      const timeoutId = abortController ? setTimeout(() => abortController.abort(), 8000) : null;
      try {
        const resp = await fetch(resolvePilotApiUrl(), {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify(basePayload),
          ...(abortController ? { signal: abortController.signal } : {}),
        });
        if (timeoutId) clearTimeout(timeoutId);

        if (!resp.ok) {
          throw new Error(`HTTP ${resp.status}`);
        }

        let receiptId = null;
        try {
          const body = await resp.json();
          if (body && (body.id || body.request_id || body.reference)) {
            receiptId = String(body.id || body.request_id || body.reference);
          }
        } catch (_) {
          // Non-JSON 2xx response is still treated as accepted.
        }

        const savedPayload = {
          ...basePayload,
          submission_mode: "api_submitted",
          ...(receiptId ? { reference_id: receiptId } : {}),
        };

        try {
          localStorage.setItem(PILOT_STORAGE_KEY, JSON.stringify(savedPayload));
        } catch (_) {
          // Ignore storage restriction.
        }

        if (savedNotice) savedNotice.hidden = true;
        showConfirmation(
          savedPayload,
          "submitted",
          "Pilot request received.",
          receiptId
            ? `Reference ${receiptId}. A copy is shown below for your records; you can also download the JSON receipt or follow up via ssanjcode@gmail.com.`
            : "Your structured pilot request was submitted successfully. A copy is shown below for your records; you can also download the JSON or follow up via ssanjcode@gmail.com."
        );
      } catch (err) {
        const reason = err instanceof Error && /^HTTP \d+$/.test(err.message) ? err.message : "network or CORS restriction";
        const fallbackPayload = {
          ...basePayload,
          submission_mode: "local_fallback",
          fallback_reason: reason,
        };

        try {
          localStorage.setItem(PILOT_STORAGE_KEY, JSON.stringify(fallbackPayload));
        } catch (_) {
          // Still display the fallback payload even if localStorage is blocked.
        }

        if (savedNotice) savedNotice.hidden = true;
        showConfirmation(
          fallbackPayload,
          "fallback",
          "Direct submission unavailable — draft saved locally.",
          `Could not reach the pilot intake endpoint (${reason}). Nothing was lost: download the JSON payload below or open the pre-filled email draft to ssanjcode@gmail.com.`
        );
      } finally {
        if (timeoutId) clearTimeout(timeoutId);
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = originalBtnLabel;
        }
        confirmBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    });
  }

  /* ------------------------------------------------------------------------
     Boot
     ------------------------------------------------------------------------ */
  document.addEventListener("DOMContentLoaded", () => {
    initMobileNav();
    initTabs();
    initCopyButtons();
    initBenchmark();
    initDemoTranscript();
    initPilotForm();
  });
})();
