(() => {
  const STORAGE_KEY = "iso27001_audit_hub_v1";
  const THEMES = ["Organizational", "People", "Physical", "Technological"];

  const DEFAULT_CONTROLS = [
    { id: "A.5.1", theme: "Organizational", title: "Policies for information security", status: "Compliant", evidence: "Signed ISMS Policy v3.2 approved by CISO" },
    { id: "A.5.9", theme: "Organizational", title: "Inventory of information and associated assets", status: "Compliant", evidence: "CMDB asset register synced weekly" },
    { id: "A.5.15", theme: "Organizational", title: "Access control", status: "Partial", evidence: "RBAC enforced on ERP; legacy BI pending SSO" },
    { id: "A.5.24", theme: "Organizational", title: "Information security incident management planning", status: "Compliant", evidence: "CSIRT playbook tested Q4 tabletop drill" },
    { id: "A.5.31", theme: "Organizational", title: "Legal, statutory, regulatory and contractual requirements", status: "Compliant", evidence: "UU PDP & ISO compliance register updated" },
    { id: "A.6.1", theme: "People", title: "Screening", status: "Compliant", evidence: "HR background verification completed pre-onboarding" },
    { id: "A.6.2", theme: "People", title: "Terms and conditions of employment", status: "Compliant", evidence: "NDA and security clauses signed by 100% staff" },
    { id: "A.6.3", theme: "People", title: "Information security awareness, education and training", status: "Partial", evidence: "88% completion on annual phishing simulation" },
    { id: "A.6.5", theme: "People", title: "Responsibilities after termination or change of employment", status: "Compliant", evidence: "Automated AD/Okta offboarding ticket SLA < 2h" },
    { id: "A.7.1", theme: "Physical", title: "Physical security perimeters", status: "Compliant", evidence: "Biometric badge turnstiles + 24/7 CCTV log" },
    { id: "A.7.4", theme: "Physical", title: "Physical security monitoring", status: "Compliant", evidence: "90-day NVR retention verified in server room" },
    { id: "A.7.10", theme: "Physical", title: "Storage media", status: "Non-Compliant", evidence: "Decommissioned backup tapes awaiting wipe certificate" },
    { id: "A.7.14", theme: "Physical", title: "Secure disposal or re-use of equipment", status: "Partial", evidence: "Vendor CoD logs missing for 2 branch laptops" },
    { id: "A.8.5", theme: "Technological", title: "Secure authentication", status: "Compliant", evidence: "FIDO2/TOTP MFA mandatory for all VPN & cloud apps" },
    { id: "A.8.7", theme: "Technological", title: "Protection against malware", status: "Compliant", evidence: "EDR telemetry active on 100% endpoints" },
    { id: "A.8.8", theme: "Technological", title: "Management of technical vulnerabilities", status: "Non-Compliant", evidence: "Critical edge VPN CVE patch pending maintenance window" },
    { id: "A.8.13", theme: "Technological", title: "Information backup", status: "Partial", evidence: "Daily immutable snapshots; quarterly restore test overdue" },
    { id: "A.8.15", theme: "Technological", title: "Logging", status: "Compliant", evidence: "SIEM ingesting auth, firewall, and DB audit logs" },
    { id: "A.8.24", theme: "Technological", title: "Use of cryptography", status: "Compliant", evidence: "TLS 1.3 in transit & AES-256 KMS at rest" },
    { id: "A.8.28", theme: "Technological", title: "Secure coding", status: "Partial", evidence: "SAST active on CI; manual threat modeling for legacy API" }
  ];

  const DEFAULT_RISKS = [
    { id: "R-01", title: "Unpatched Edge VPN Appliance", controlId: "A.8.8", likelihood: 4, impact: 5, mitigation: "Emergency maintenance patch + virtual IPS rule" },
    { id: "R-02", title: "Spear-Phishing Credential Capture", controlId: "A.6.3", likelihood: 4, impact: 4, mitigation: "Enforce hardware FIDO2 keys & remedial training" },
    { id: "R-03", title: "Delayed Offsite Backup Restoration", controlId: "A.8.13", likelihood: 3, impact: 4, mitigation: "Schedule automated monthly sandbox restore drill" },
    { id: "R-04", title: "Legacy BI Missing Central SSO", controlId: "A.5.15", likelihood: 3, impact: 3, mitigation: "Place behind reverse-proxy OIDC gateway" },
    { id: "R-05", title: "Unverified Retired Media Erasure", controlId: "A.7.10", likelihood: 2, impact: 4, mitigation: "Require NIST SP 800-88 purge certificate" },
    { id: "R-06", title: "Branch Laptop Disposal Tracking Gap", controlId: "A.7.14", likelihood: 2, impact: 2, mitigation: "Mandate asset disposal sign-off in CMDB" }
  ];

  function defaultState() {
    return {
      controls: JSON.parse(JSON.stringify(DEFAULT_CONTROLS)),
      risks: JSON.parse(JSON.stringify(DEFAULT_RISKS)),
      themeFilter: "All",
      search: "",
      riskCellFilter: null,
      nextRiskNum: 7
    };
  }

  let state = loadState();

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultState();
      const parsed = JSON.parse(raw);
      if (!parsed || !Array.isArray(parsed.controls) || !Array.isArray(parsed.risks)) {
        return defaultState();
      }
      return parsed;
    } catch {
      return defaultState();
    }
  }

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage failures
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function controlScore(status) {
    if (status === "Compliant") return 1;
    if (status === "Partial") return 0.5;
    if (status === "Non-Compliant") return 0;
    return null;
  }

  function renderReadiness() {
    let totalApplicable = 0;
    let totalPoints = 0;
    let compliantCount = 0;

    state.controls.forEach((c) => {
      const sc = controlScore(c.status);
      if (sc !== null) {
        totalApplicable += 1;
        totalPoints += sc;
        if (c.status === "Compliant") compliantCount += 1;
      }
    });

    const overallPct = totalApplicable ? Math.round((totalPoints / totalApplicable) * 100) : 0;
    document.getElementById("overallReadinessPct").textContent = `${overallPct}%`;
    document.getElementById("overallControlRatio").textContent = `${compliantCount} / ${totalApplicable} applicable controls fully compliant`;

    const barsWrap = document.getElementById("readinessBars");
    barsWrap.innerHTML = THEMES.map((theme) => {
      const items = state.controls.filter((c) => c.theme === theme);
      let app = 0;
      let pts = 0;
      let full = 0;
      items.forEach((c) => {
        const sc = controlScore(c.status);
        if (sc !== null) {
          app += 1;
          pts += sc;
          if (c.status === "Compliant") full += 1;
        }
      });
      const pct = app ? Math.round((pts / app) * 100) : 0;
      return `
        <div class="bar-card">
          <div class="bar-head">
            <span>${theme}</span>
            <span>${pct}%</span>
          </div>
          <div class="bar-track">
            <div class="bar-fill" style="width:${pct}%"></div>
          </div>
          <div class="bar-meta">${full} compliant &middot; ${items.length} total</div>
        </div>`;
    }).join("");
  }

  function cellTone(score) {
    if (score >= 16) return { fill: "#F5C9C9", stroke: "#C86D70", text: "#7F1D1D" };
    if (score >= 10) return { fill: "#F9DFD4", stroke: "#DC9B80", text: "#9A4121" };
    if (score >= 5) return { fill: "#FBF0D9", stroke: "#DFBA74", text: "#8C5B12" };
    return { fill: "#DCEEE8", stroke: "#9AC8BA", text: "#1E5C53" };
  }

  function severityClass(score) {
    if (score >= 16) return { label: "Critical", cls: "rs-crit" };
    if (score >= 10) return { label: "High", cls: "rs-high" };
    if (score >= 5) return { label: "Moderate", cls: "rs-med" };
    return { label: "Low", cls: "rs-low" };
  }

  function renderHeatmap() {
    const svg = document.getElementById("riskHeatmapSvg");
    const cellW = 72;
    const cellH = 54;
    const originX = 76;
    const originY = 20;

    const parts = [];
    // Y-axis label (Likelihood 5 down to 1)
    parts.push(`<text x="18" y="${originY + 2.5 * cellH}" text-anchor="middle" font-size="12" font-weight="700" fill="#12263A" transform="rotate(-90 18 ${originY + 2.5 * cellH})">Likelihood (1 - 5)</text>`);
    // X-axis label (Impact 1 to 5)
    parts.push(`<text x="${originX + 2.5 * cellW}" y="${originY + 5 * cellH + 42}" text-anchor="middle" font-size="12" font-weight="700" fill="#12263A">Business Impact (1 - 5)</text>`);

    for (let l = 5; l >= 1; l--) {
      const rowIdx = 5 - l;
      const y = originY + rowIdx * cellH;
      parts.push(`<text x="${originX - 10}" y="${y + cellH / 2 + 4}" text-anchor="end" font-size="11" font-weight="700" fill="#4A5D70">L${l}</text>`);

      for (let imp = 1; imp <= 5; imp++) {
        const colIdx = imp - 1;
        const x = originX + colIdx * cellW;
        const score = l * imp;
        const tone = cellTone(score);
        const cellRisks = state.risks.filter((r) => r.likelihood === l && r.impact === imp);
        const isSelected = state.riskCellFilter && state.riskCellFilter.l === l && state.riskCellFilter.i === imp;

        parts.push(
          `<g class="heatmap-cell" data-l="${l}" data-i="${imp}" style="cursor:pointer">` +
          `<rect x="${x + 2}" y="${y + 2}" width="${cellW - 4}" height="${cellH - 4}" rx="6" fill="${tone.fill}" stroke="${isSelected ? "#12263A" : tone.stroke}" stroke-width="${isSelected ? "2.6" : "1.2"}" />` +
          `<text x="${x + 8}" y="${y + 15}" font-size="10" font-weight="600" fill="${tone.text}">${score}</text>` +
          (cellRisks.length
            ? `<circle cx="${x + cellW / 2}" cy="${y + cellH / 2 + 4}" r="12" fill="#12263A" />` +
              `<text x="${x + cellW / 2}" y="${y + cellH / 2 + 8}" text-anchor="middle" font-size="11" font-weight="700" fill="#FFFFFF">${cellRisks.length}</text>`
            : "") +
          `</g>`
        );

        if (l === 1) {
          parts.push(`<text x="${x + cellW / 2}" y="${originY + 5 * cellH + 18}" text-anchor="middle" font-size="11" font-weight="700" fill="#4A5D70">I${imp}</text>`);
        }
      }
    }

    svg.innerHTML = parts.join("");
    svg.querySelectorAll(".heatmap-cell").forEach((cell) => {
      cell.addEventListener("click", () => {
        const l = Number(cell.getAttribute("data-l"));
        const i = Number(cell.getAttribute("data-i"));
        if (state.riskCellFilter && state.riskCellFilter.l === l && state.riskCellFilter.i === i) {
          state.riskCellFilter = null;
        } else {
          state.riskCellFilter = { l, i };
        }
        saveState();
        renderHeatmap();
        renderRiskList();
      });
    });
  }

  function renderRiskList() {
    const highCount = state.risks.filter((r) => r.likelihood * r.impact >= 10).length;
    document.getElementById("highRiskCountTag").textContent = `${highCount} High / Critical`;

    const filtered = state.riskCellFilter
      ? state.risks.filter((r) => r.likelihood === state.riskCellFilter.l && r.impact === state.riskCellFilter.i)
      : state.risks;

    document.getElementById("riskFilterSubtitle").textContent = state.riskCellFilter
      ? `Filtered to Likelihood ${state.riskCellFilter.l} \u00D7 Impact ${state.riskCellFilter.i} (${filtered.length} risks)`
      : `Showing all ${state.risks.length} registered ISMS risks`;

    const sorted = [...filtered].sort((a, b) => b.likelihood * b.impact - a.likelihood * a.impact);
    const list = document.getElementById("riskList");
    if (!sorted.length) {
      list.innerHTML = `<div style="font-size:0.83rem;color:#4A5D70;padding:12px;">No risks mapped at this coordinate.</div>`;
      return;
    }

    list.innerHTML = sorted
      .map((r) => {
        const score = r.likelihood * r.impact;
        const sev = severityClass(score);
        return `
        <div class="risk-item">
          <div>
            <div class="risk-item-title">${escapeHtml(r.id)} &middot; ${escapeHtml(r.title)}</div>
            <div class="risk-item-meta">Control: <strong>${escapeHtml(r.controlId)}</strong> &middot; L${r.likelihood} &times; I${r.impact} &middot; Mitigation: ${escapeHtml(r.mitigation)}</div>
          </div>
          <span class="risk-score-badge ${sev.cls}">${sev.label} (${score})</span>
        </div>`;
      })
      .join("");
  }

  function renderControlsTable() {
    const q = state.search.trim().toLowerCase();
    const filtered = state.controls
      .filter((c) => (state.themeFilter === "All" ? true : c.theme === state.themeFilter))
      .filter((c) => {
        if (!q) return true;
        return (
          c.id.toLowerCase().includes(q) ||
          c.title.toLowerCase().includes(q) ||
          c.evidence.toLowerCase().includes(q)
        );
      });

    document.getElementById("controlCountLabel").textContent = `Showing ${filtered.length} of ${state.controls.length} Annex A controls`;

    const tbody = document.getElementById("controlsTableBody");
    tbody.innerHTML = filtered
      .map((c) => {
        const statusCls = c.status === "N/A" ? "status-NA" : `status-${c.status}`;
        return `
        <tr>
          <td style="font-family:ui-monospace,Consolas,monospace;font-weight:700;">${escapeHtml(c.id)}</td>
          <td>${escapeHtml(c.theme)}</td>
          <td><strong>${escapeHtml(c.title)}</strong></td>
          <td>
            <select class="status-select ${statusCls}" data-control-id="${escapeHtml(c.id)}" aria-label="Status for ${escapeHtml(c.id)}">
              <option value="Compliant" ${c.status === "Compliant" ? "selected" : ""}>Compliant</option>
              <option value="Partial" ${c.status === "Partial" ? "selected" : ""}>Partial</option>
              <option value="Non-Compliant" ${c.status === "Non-Compliant" ? "selected" : ""}>Non-Compliant</option>
              <option value="N/A" ${c.status === "N/A" ? "selected" : ""}>N/A</option>
            </select>
          </td>
          <td>
            <input type="text" class="evidence-input" data-control-id="${escapeHtml(c.id)}" value="${escapeHtml(c.evidence)}" aria-label="Evidence note for ${escapeHtml(c.id)}">
          </td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".status-select").forEach((sel) => {
      sel.addEventListener("change", (e) => {
        const id = sel.getAttribute("data-control-id");
        const ctrl = state.controls.find((c) => c.id === id);
        if (!ctrl) return;
        ctrl.status = e.target.value;
        saveState();
        renderReadiness();
        renderControlsTable();
      });
    });

    tbody.querySelectorAll(".evidence-input").forEach((inp) => {
      inp.addEventListener("change", (e) => {
        const id = inp.getAttribute("data-control-id");
        const ctrl = state.controls.find((c) => c.id === id);
        if (!ctrl) return;
        ctrl.evidence = e.target.value;
        saveState();
      });
    });
  }

  function populateRiskControlDropdown() {
    const sel = document.getElementById("riskControlInput");
    sel.innerHTML = state.controls
      .map((c) => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.id)} &mdash; ${escapeHtml(c.theme)}</option>`)
      .join("");
  }

  function syncThemePills() {
    document.getElementById("controlSearchInput").value = state.search;
    document.querySelectorAll(".theme-pills .pill").forEach((pill) => {
      pill.classList.toggle("active", pill.getAttribute("data-theme") === state.themeFilter);
    });
  }

  function exportAuditCsv() {
    const header = ["control_id", "theme", "title", "status", "evidence"];
    const lines = [header.join(",")].concat(
      state.controls.map((c) =>
        [
          c.id,
          c.theme,
          `"${c.title.replace(/"/g, '""')}"`,
          c.status,
          `"${c.evidence.replace(/"/g, '""')}"`
        ].join(",")
      )
    );
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "iso27001_annex_a_audit.csv";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function render() {
    renderReadiness();
    renderHeatmap();
    renderRiskList();
    renderControlsTable();
    syncThemePills();
  }

  populateRiskControlDropdown();

  document.getElementById("controlSearchInput").addEventListener("input", (e) => {
    state.search = e.target.value;
    saveState();
    renderControlsTable();
  });

  document.querySelectorAll(".theme-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.themeFilter = pill.getAttribute("data-theme");
      saveState();
      renderControlsTable();
      syncThemePills();
    });
  });

  document.getElementById("clearRiskFilterBtn").addEventListener("click", () => {
    state.riskCellFilter = null;
    saveState();
    renderHeatmap();
    renderRiskList();
  });

  document.getElementById("addRiskForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const title = document.getElementById("riskTitleInput").value.trim();
    const controlId = document.getElementById("riskControlInput").value;
    const likelihood = Number(document.getElementById("riskLikelihoodInput").value);
    const impact = Number(document.getElementById("riskImpactInput").value);
    const mitigation = document.getElementById("riskMitigationInput").value.trim();
    if (!title || !mitigation) return;

    const id = `R-${String(state.nextRiskNum++).padStart(2, "0")}`;
    state.risks.unshift({ id, title, controlId, likelihood, impact, mitigation });
    state.riskCellFilter = null;
    saveState();
    document.getElementById("riskTitleInput").value = "";
    document.getElementById("riskMitigationInput").value = "";
    renderHeatmap();
    renderRiskList();
  });

  document.getElementById("printSummaryBtn").addEventListener("click", () => window.print());
  document.getElementById("exportCsvBtn").addEventListener("click", exportAuditCsv);
  document.getElementById("resetDemoBtn").addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEY);
    state = defaultState();
    render();
  });

  render();
})();
