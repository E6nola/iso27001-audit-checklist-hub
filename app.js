(() => {
  const STORAGE_KEY = "iso27001_audit_hub_v1";

  const DOMAIN_META = [
    { theme: "Organizational", code: "A.5", short: "Organizational" },
    { theme: "People", code: "A.6", short: "People" },
    { theme: "Physical", code: "A.7", short: "Physical" },
    { theme: "Technological", code: "A.8", short: "Technological" }
  ];

  const THEME_CODE_MAP = Object.fromEntries(DOMAIN_META.map((d) => [d.theme, d.code]));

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

  let noticeTimer = null;

  function defaultState() {
    return {
      controls: JSON.parse(JSON.stringify(DEFAULT_CONTROLS)),
      risks: JSON.parse(JSON.stringify(DEFAULT_RISKS)),
      themeFilter: "All",
      statusFilter: "All",
      search: "",
      riskCellFilter: null,
      nextRiskNum: 7
    };
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultState();
      const parsed = JSON.parse(raw);
      if (!parsed || !Array.isArray(parsed.controls) || !Array.isArray(parsed.risks)) {
        return defaultState();
      }
      return {
        ...defaultState(),
        ...parsed,
        statusFilter: parsed.statusFilter || "All"
      };
    } catch {
      return defaultState();
    }
  }

  let state = loadState();

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota/privacy mode failures
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function announce(message) {
    const live = document.getElementById("liveAnnouncer");
    if (live) live.textContent = message;

    const notice = document.getElementById("statusNotice");
    if (notice) {
      notice.textContent = message;
      clearTimeout(noticeTimer);
      noticeTimer = setTimeout(() => {
        notice.textContent = "";
      }, 2800);
    }
  }

  function controlScore(status) {
    if (status === "Compliant") return 1;
    if (status === "Partial") return 0.5;
    if (status === "Non-Compliant") return 0;
    return null;
  }

  function computeReadinessStats() {
    let totalApplicable = 0;
    let totalPoints = 0;
    let compliantCount = 0;
    let partialCount = 0;
    let nonCompliantCount = 0;
    let naCount = 0;

    state.controls.forEach((c) => {
      const sc = controlScore(c.status);
      if (sc === null) {
        naCount += 1;
        return;
      }
      totalApplicable += 1;
      totalPoints += sc;
      if (c.status === "Compliant") compliantCount += 1;
      else if (c.status === "Partial") partialCount += 1;
      else if (c.status === "Non-Compliant") nonCompliantCount += 1;
    });

    const overallPct = totalApplicable ? Math.round((totalPoints / totalApplicable) * 100) : 0;

    const domains = DOMAIN_META.map((d) => {
      const items = state.controls.filter((c) => c.theme === d.theme);
      let app = 0;
      let pts = 0;
      let imp = 0;
      let par = 0;
      let gap = 0;

      items.forEach((c) => {
        const sc = controlScore(c.status);
        if (sc !== null) {
          app += 1;
          pts += sc;
          if (c.status === "Compliant") imp += 1;
          else if (c.status === "Partial") par += 1;
          else if (c.status === "Non-Compliant") gap += 1;
        }
      });

      const pct = app ? Math.round((pts / app) * 100) : 0;
      return { ...d, total: items.length, applicable: app, imp, par, gap, pct };
    });

    return {
      totalApplicable,
      compliantCount,
      partialCount,
      nonCompliantCount,
      naCount,
      overallPct,
      domains
    };
  }

  function renderReadiness() {
    const stats = computeReadinessStats();

    document.getElementById("overallReadinessPct").textContent = `${stats.overallPct}%`;
    document.getElementById("overallControlRatio").textContent =
      `${stats.compliantCount} / ${stats.totalApplicable} applicable controls fully compliant`;

    // Audit status vertical tag
    const statusTag = document.getElementById("auditStatusTag");
    statusTag.classList.remove("is-critical");
    if (stats.totalApplicable > 0 && stats.nonCompliantCount === 0 && stats.overallPct >= 80) {
      statusTag.textContent = "AUDIT READY";
    } else if (stats.nonCompliantCount > 0 && stats.overallPct < 55) {
      statusTag.textContent = "CRITICAL GAPS";
      statusTag.classList.add("is-critical");
    } else {
      statusTag.textContent = "GAPS OPEN";
    }

    // Open unboxed editorial metrics
    document.getElementById("metricImplemented").textContent = String(stats.compliantCount);
    document.getElementById("metricImplementedSub").textContent = `of ${stats.totalApplicable} applicable`;

    document.getElementById("metricGaps").textContent = String(stats.partialCount + stats.nonCompliantCount);
    document.getElementById("metricGapsSub").textContent =
      `${stats.partialCount} partial \u00B7 ${stats.nonCompliantCount} gaps`;

    const critRisks = state.risks.filter((r) => r.likelihood * r.impact >= 16).length;
    const highOnlyRisks = state.risks.filter((r) => {
      const s = r.likelihood * r.impact;
      return s >= 10 && s < 16;
    }).length;
    document.getElementById("metricHighRisks").textContent = String(critRisks + highOnlyRisks);
    document.getElementById("metricHighRisksSub").textContent =
      `${critRisks} critical \u00B7 ${highOnlyRisks} high`;

    // Swiss Proportional Coverage Tape (#0A0A0A | #F8D028 | #DFE1DD)
    const denom = Math.max(1, stats.totalApplicable);
    const impPct = Math.round((stats.compliantCount / denom) * 100);
    const parPct = Math.round((stats.partialCount / denom) * 100);
    const gapPct = Math.max(0, 100 - impPct - parPct);

    const tapeEl = document.getElementById("coverageTape");
    tapeEl.setAttribute(
      "aria-label",
      `Annex A coverage composition: ${impPct}% Implemented, ${parPct}% Partial, ${gapPct}% Non-Compliant`
    );

    const segments = [
      { key: "implemented", label: "Implemented", pct: impPct, cls: "tape-seg-implemented" },
      { key: "partial", label: "Partial", pct: parPct, cls: "tape-seg-partial" },
      { key: "gap", label: "Gap", pct: gapPct, cls: "tape-seg-gap" }
    ];

    tapeEl.innerHTML = segments
      .filter((s) => s.pct > 0)
      .map((s) => {
        let text = "";
        if (s.pct >= 18) text = `${s.label} ${s.pct}%`;
        else if (s.pct >= 8) text = `${s.pct}%`;
        return `<div class="tape-segment ${s.cls} sn-tabular" style="flex: 0 0 ${s.pct}%" title="${s.label}: ${s.pct}%">${text}</div>`;
      })
      .join("");

    document.getElementById("tapeSummaryLine").textContent =
      `${stats.compliantCount} Implemented (${impPct}%) \u00B7 ${stats.partialCount} Partial (${parPct}%) \u00B7 ${stats.nonCompliantCount} Non-Compliant (${gapPct}%)` +
      (stats.naCount ? ` \u00B7 ${stats.naCount} N/A` : "");

    // Open 4-Domain Unboxed Hairline Strip
    const stripEl = document.getElementById("readinessBars");
    stripEl.innerHTML = stats.domains
      .map((d) => {
        const dDenom = Math.max(1, d.applicable);
        const dImpW = Math.round((d.imp / dDenom) * 100);
        const dParW = Math.round((d.par / dDenom) * 100);
        const isSelected = state.themeFilter === d.theme;
        return `
          <button
            type="button"
            class="domain-card ${isSelected ? "is-selected" : ""}"
            data-domain-theme="${escapeHtml(d.theme)}"
            aria-pressed="${isSelected ? "true" : "false"}"
            aria-label="Filter ledger to ${escapeHtml(d.code)} ${escapeHtml(d.short)}: ${d.pct}% readiness"
          >
            <div class="domain-card-top">
              <span class="domain-code">${escapeHtml(d.code)}</span>
              <span class="domain-pct sn-tabular">${d.pct}%</span>
            </div>
            <span class="domain-name">${escapeHtml(d.short)}</span>
            <div class="domain-mini-tape" aria-hidden="true">
              <span class="seg-imp" style="width:${dImpW}%"></span>
              <span class="seg-par" style="width:${dParW}%"></span>
            </div>
            <span class="domain-meta sn-tabular">${d.imp} / ${d.applicable} compliant</span>
          </button>`;
      })
      .join("");

    stripEl.querySelectorAll(".domain-card").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetTheme = btn.getAttribute("data-domain-theme");
        state.themeFilter = state.themeFilter === targetTheme ? "All" : targetTheme;
        saveState();
        renderReadiness();
        renderControlsTable();
        syncFilterControls();
      });
    });

    // Tri-Band Slab Summary (Noir Right Column Anchor)
    document.getElementById("tribandReadinessPct").textContent = `${stats.overallPct}%`;
    document.getElementById("tribandComplianceNote").textContent =
      `${stats.compliantCount} / ${stats.totalApplicable} applicable controls compliant`;
    document.getElementById("tribandRiskCount").textContent =
      `${state.risks.length} Registered Risk${state.risks.length === 1 ? "" : "s"}`;

    document.getElementById("tribandBreakdownRows").innerHTML = stats.domains
      .map(
        (d) => `
          <div class="triband-row">
            <span class="triband-row-name">${escapeHtml(d.code)} ${escapeHtml(d.short)}</span>
            <span class="triband-row-val sn-tabular">${d.imp}/${d.applicable} &middot; ${d.pct}%</span>
          </div>`
      )
      .join("");

    renderRemediationQueue();
  }

  function renderRemediationQueue() {
    const queue = state.controls
      .filter((c) => c.status === "Non-Compliant" || c.status === "Partial")
      .sort((a, b) => (a.status === "Non-Compliant" ? -1 : 1) - (b.status === "Non-Compliant" ? -1 : 1));

    document.getElementById("remediationCountTag").textContent =
      `${queue.length} Open Action${queue.length === 1 ? "" : "s"}`;

    const listEl = document.getElementById("remediationList");
    if (!queue.length) {
      listEl.innerHTML = `<div class="rem-clear-state">All applicable Annex A controls are compliant. Ready for Stage 2 review.</div>`;
      return;
    }

    listEl.innerHTML = queue
      .map((c) => {
        const isGap = c.status === "Non-Compliant";
        const tagCls = isGap ? "rem-tag-gap" : "rem-tag-partial";
        const tagLabel = isGap ? "GAP" : "PARTIAL";
        return `
          <button
            type="button"
            class="rem-row"
            data-jump-control="${escapeHtml(c.id)}"
            aria-label="Inspect ${escapeHtml(c.id)} ${escapeHtml(c.title)} (${escapeHtml(c.status)}) in Annex A ledger"
          >
            <div class="rem-main">
              <span class="rem-title"><span class="rem-id sn-tabular">${escapeHtml(c.id)}</span>${escapeHtml(c.title)}</span>
              <span class="rem-note">${escapeHtml(c.evidence)}</span>
            </div>
            <span class="rem-tag ${tagCls}">${tagLabel}</span>
          </button>`;
      })
      .join("");

    listEl.querySelectorAll(".rem-row").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-jump-control");
        state.themeFilter = "All";
        state.statusFilter = "All";
        state.search = "";
        saveState();
        renderReadiness();
        renderControlsTable();
        syncFilterControls();
        const selectEl = document.querySelector(`.status-select[data-control-id="${CSS.escape(targetId)}"]`);
        if (selectEl) {
          selectEl.scrollIntoView({ behavior: "smooth", block: "center" });
          selectEl.focus();
        }
      });
    });
  }

  function cellTone(score) {
    if (score >= 16) {
      return {
        level: "Critical",
        fill: "#C81E1E",
        stroke: "#F87171",
        text: "#FFFFFF",
        cue: "!",
        badgeFill: "#0A0A0A",
        badgeText: "#FFFFFF",
        selStroke: "#FFFFFF"
      };
    }
    if (score >= 10) {
      return {
        level: "High",
        fill: "#F8D028",
        stroke: "#F8B828",
        text: "#0A0A0A",
        cue: "\u25B2",
        badgeFill: "#0A0A0A",
        badgeText: "#F8D028",
        selStroke: "#0A0A0A"
      };
    }
    if (score >= 5) {
      return {
        level: "Moderate",
        fill: "#262626",
        stroke: "#636560",
        text: "#DFE1DD",
        cue: "",
        badgeFill: "#FFFFFF",
        badgeText: "#0A0A0A",
        selStroke: "#F8D028"
      };
    }
    return {
      level: "Low",
      fill: "#141414",
      stroke: "#262626",
      text: "#9A9C96",
      cue: "",
      badgeFill: "#FFFFFF",
      badgeText: "#0A0A0A",
      selStroke: "#F8D028"
    };
  }

  function severityMeta(score) {
    if (score >= 16) return { label: "Critical", symbol: "!", cls: "sev-crit" };
    if (score >= 10) return { label: "High", symbol: "\u25B2", cls: "sev-high" };
    if (score >= 5) return { label: "Moderate", symbol: "\u25D0", cls: "sev-mod" };
    return { label: "Low", symbol: "\u25CB", cls: "sev-low" };
  }

  function toggleMatrixCell(l, i) {
    if (state.riskCellFilter && state.riskCellFilter.l === l && state.riskCellFilter.i === i) {
      state.riskCellFilter = null;
    } else {
      state.riskCellFilter = { l, i };
    }
    saveState();
    renderHeatmap();
    renderRiskList();
  }

  function renderHeatmap() {
    const svg = document.getElementById("riskHeatmapSvg");
    const cellW = 66;
    const cellH = 50;
    const originX = 68;
    const originY = 14;
    const parts = [];

    parts.push(
      `<text x="16" y="${originY + 2.5 * cellH}" text-anchor="middle" font-family="Jost, sans-serif" font-size="11" font-weight="500" letter-spacing="1.4" fill="#9A9C96" transform="rotate(-90 16 ${originY + 2.5 * cellH})">LIKELIHOOD (1-5)</text>`
    );
    parts.push(
      `<text x="${originX + 2.5 * cellW}" y="${originY + 5 * cellH + 46}" text-anchor="middle" font-family="Jost, sans-serif" font-size="11" font-weight="500" letter-spacing="1.4" fill="#9A9C96">BUSINESS IMPACT (1-5)</text>`
    );

    const populatedRows = [];

    for (let l = 5; l >= 1; l--) {
      const rowIdx = 5 - l;
      const y = originY + rowIdx * cellH;
      parts.push(
        `<text x="${originX - 10}" y="${y + cellH / 2 + 4}" text-anchor="end" font-family="Jost, sans-serif" font-size="11" font-weight="600" fill="#9A9C96">L${l}</text>`
      );

      for (let imp = 1; imp <= 5; imp++) {
        const colIdx = imp - 1;
        const x = originX + colIdx * cellW;
        const score = l * imp;
        const tone = cellTone(score);
        const cellRisks = state.risks.filter((r) => r.likelihood === l && r.impact === imp);
        const isSelected =
          Boolean(state.riskCellFilter) && state.riskCellFilter.l === l && state.riskCellFilter.i === imp;

        if (cellRisks.length) {
          populatedRows.push({
            coord: `L${l} \u00D7 I${imp}`,
            score,
            level: tone.level,
            count: cellRisks.length
          });
        }

        const ariaLabel =
          `Likelihood ${l}, Impact ${imp}, Score ${score} ${tone.level}, ` +
          `${cellRisks.length} mapped risk${cellRisks.length === 1 ? "" : "s"}`;

        parts.push(
          `<g class="heatmap-cell" tabindex="0" role="button" aria-pressed="${isSelected ? "true" : "false"}" aria-label="${ariaLabel}" data-l="${l}" data-i="${imp}">` +
            `<rect x="${x + 2}" y="${y + 2}" width="${cellW - 4}" height="${cellH - 4}" rx="0" fill="${tone.fill}" stroke="${isSelected ? tone.selStroke : tone.stroke}" stroke-width="${isSelected ? "2.5" : "1"}" />` +
            `<text x="${x + 8}" y="${y + 15}" font-family="Jost, sans-serif" font-size="10" font-weight="600" fill="${tone.text}">${score}</text>` +
            (tone.cue
              ? `<text x="${x + cellW - 8}" y="${y + 15}" text-anchor="end" font-family="Jost, sans-serif" font-size="9" font-weight="700" fill="${tone.text}" aria-hidden="true">${tone.cue}</text>`
              : "") +
            (cellRisks.length
              ? `<circle cx="${x + cellW / 2}" cy="${y + cellH / 2 + 5}" r="11" fill="${tone.badgeFill}" />` +
                `<text x="${x + cellW / 2}" y="${y + cellH / 2 + 9}" text-anchor="middle" font-family="Jost, sans-serif" font-size="11" font-weight="700" fill="${tone.badgeText}">${cellRisks.length}</text>`
              : "") +
          `</g>`
        );

        if (l === 1) {
          parts.push(
            `<text x="${x + cellW / 2}" y="${originY + 5 * cellH + 20}" text-anchor="middle" font-family="Jost, sans-serif" font-size="11" font-weight="600" fill="#9A9C96">I${imp}</text>`
          );
        }
      }
    }

    svg.innerHTML = parts.join("");

    svg.querySelectorAll(".heatmap-cell").forEach((cell) => {
      const l = Number(cell.getAttribute("data-l"));
      const i = Number(cell.getAttribute("data-i"));
      cell.addEventListener("click", () => toggleMatrixCell(l, i));
      cell.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggleMatrixCell(l, i);
        }
      });
    });

    // Accessible coordinate table fallback
    const fallbackEl = document.getElementById("matrixTableFallback");
    if (!populatedRows.length) {
      fallbackEl.innerHTML = `<p class="noir-sub">No active risks mapped on the matrix.</p>`;
    } else {
      fallbackEl.innerHTML = `
        <table class="fallback-table sn-tabular">
          <thead>
            <tr>
              <th scope="col">Coord</th>
              <th scope="col">Score</th>
              <th scope="col">Severity</th>
              <th scope="col">Risks</th>
            </tr>
          </thead>
          <tbody>
            ${populatedRows
              .sort((a, b) => b.score - a.score)
              .map(
                (r) => `
                  <tr>
                    <td>${r.coord}</td>
                    <td>${r.score}</td>
                    <td>${r.level}</td>
                    <td>${r.count}</td>
                  </tr>`
              )
              .join("")}
          </tbody>
        </table>`;
    }

    const clearBtn = document.getElementById("clearRiskFilterBtn");
    clearBtn.classList.toggle("is-active", Boolean(state.riskCellFilter));
  }

  function renderRiskList() {
    const highCount = state.risks.filter((r) => r.likelihood * r.impact >= 10).length;
    document.getElementById("highRiskCountTag").textContent = `${highCount} High / Critical`;

    const filtered = state.riskCellFilter
      ? state.risks.filter((r) => r.likelihood === state.riskCellFilter.l && r.impact === state.riskCellFilter.i)
      : state.risks;

    document.getElementById("riskFilterSubtitle").textContent = state.riskCellFilter
      ? `Filtered to L${state.riskCellFilter.l} \u00D7 I${state.riskCellFilter.i} (${filtered.length} risk${filtered.length === 1 ? "" : "s"})`
      : `Showing all ${state.risks.length} registered ISMS risks`;

    const sorted = [...filtered].sort((a, b) => b.likelihood * b.impact - a.likelihood * a.impact);
    const list = document.getElementById("riskList");

    if (!sorted.length) {
      list.innerHTML = `
        <div class="risk-empty">
          <span>No risks mapped at this coordinate.</span>
          ${state.riskCellFilter ? `<button type="button" class="btn-noir-hairline" id="emptyResetMatrixBtn">Show All Risks</button>` : ""}
        </div>`;
      const resetBtn = document.getElementById("emptyResetMatrixBtn");
      if (resetBtn) {
        resetBtn.addEventListener("click", () => {
          state.riskCellFilter = null;
          saveState();
          renderHeatmap();
          renderRiskList();
        });
      }
      return;
    }

    list.innerHTML = sorted
      .map((r) => {
        const score = r.likelihood * r.impact;
        const sev = severityMeta(score);
        return `
          <article class="risk-item">
            <div class="risk-item-main">
              <div class="risk-item-title">
                <span class="risk-id-code sn-tabular">${escapeHtml(r.id)}</span>${escapeHtml(r.title)}
              </div>
              <div class="risk-item-meta sn-tabular">
                Control: <strong>${escapeHtml(r.controlId)}</strong> &middot; L${r.likelihood} &times; I${r.impact} &middot; ${escapeHtml(r.mitigation)}
              </div>
            </div>
            <div class="risk-item-aside">
              <span class="risk-sev-badge ${sev.cls} sn-tabular">
                <span aria-hidden="true">${sev.symbol}</span>
                <span>${sev.label} ${score}</span>
              </span>
              <button
                type="button"
                class="btn-remove-risk no-print"
                data-remove-risk="${escapeHtml(r.id)}"
                aria-label="Delete risk ${escapeHtml(r.id)}: ${escapeHtml(r.title)}"
                title="Delete risk ${escapeHtml(r.id)}"
              >
                <svg class="hairline-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
                  <line x1="5" y1="5" x2="19" y2="19"></line>
                  <line x1="19" y1="5" x2="5" y2="19"></line>
                </svg>
              </button>
            </div>
          </article>`;
      })
      .join("");

    list.querySelectorAll(".btn-remove-risk").forEach((btn) => {
      btn.addEventListener("click", () => {
        const riskId = btn.getAttribute("data-remove-risk");
        state.risks = state.risks.filter((r) => r.id !== riskId);
        saveState();
        renderReadiness();
        renderHeatmap();
        renderRiskList();
        announce(`Removed ${riskId}`);
      });
    });
  }

  function renderControlsTable() {
    const q = state.search.trim().toLowerCase();
    const filtered = state.controls
      .filter((c) => (state.themeFilter === "All" ? true : c.theme === state.themeFilter))
      .filter((c) => (state.statusFilter === "All" ? true : c.status === state.statusFilter))
      .filter((c) => {
        if (!q) return true;
        return (
          c.id.toLowerCase().includes(q) ||
          c.theme.toLowerCase().includes(q) ||
          c.title.toLowerCase().includes(q) ||
          c.evidence.toLowerCase().includes(q)
        );
      });

    document.getElementById("controlCountLabel").textContent =
      `Showing ${filtered.length} of ${state.controls.length} Annex A controls`;

    const tableWrap = document.querySelector(".ledger-table-wrap");
    const emptyState = document.getElementById("ledgerEmptyState");
    const tbody = document.getElementById("controlsTableBody");

    if (!filtered.length) {
      tbody.innerHTML = "";
      tableWrap.hidden = true;
      emptyState.hidden = false;
      return;
    }

    tableWrap.hidden = false;
    emptyState.hidden = true;

    tbody.innerHTML = filtered
      .map((c, idx) => {
        const statusKey = c.status === "N/A" ? "NA" : c.status;
        const rowCls = c.status === "Partial" ? "row-partial" : "";
        const domainCode = THEME_CODE_MAP[c.theme] || "";
        const rowNum = String(idx + 1).padStart(2, "0");

        return `
          <tr class="${rowCls}">
            <td class="cell-num sn-tabular">${rowNum}</td>
            <td class="cell-id sn-tabular">${escapeHtml(c.id)}</td>
            <td>
              <span class="cell-objective-title">${escapeHtml(c.title)}</span>
              <span class="cell-objective-theme">${escapeHtml(domainCode)} &middot; ${escapeHtml(c.theme)}</span>
            </td>
            <td>
              <div class="status-cell-wrap">
                <span class="status-dot dot-${statusKey}" aria-hidden="true"></span>
                <select
                  class="status-select status-${statusKey}"
                  data-control-id="${escapeHtml(c.id)}"
                  aria-label="Compliance status for ${escapeHtml(c.id)}"
                >
                  <option value="Compliant" ${c.status === "Compliant" ? "selected" : ""}>Compliant</option>
                  <option value="Partial" ${c.status === "Partial" ? "selected" : ""}>Partial</option>
                  <option value="Non-Compliant" ${c.status === "Non-Compliant" ? "selected" : ""}>Non-Compliant</option>
                  <option value="N/A" ${c.status === "N/A" ? "selected" : ""}>N/A</option>
                </select>
              </div>
            </td>
            <td>
              <input
                type="text"
                class="evidence-input"
                data-control-id="${escapeHtml(c.id)}"
                value="${escapeHtml(c.evidence)}"
                aria-label="Audit evidence note for ${escapeHtml(c.id)}"
              >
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
        announce(`${id} marked ${ctrl.status}`);
      });
    });

    tbody.querySelectorAll(".evidence-input").forEach((inp) => {
      const syncEvidence = (e) => {
        const id = inp.getAttribute("data-control-id");
        const ctrl = state.controls.find((c) => c.id === id);
        if (!ctrl) return;
        ctrl.evidence = e.target.value;
        saveState();
      };
      inp.addEventListener("input", syncEvidence);
      inp.addEventListener("change", (e) => {
        syncEvidence(e);
        renderRemediationQueue();
        announce(`Evidence saved for ${inp.getAttribute("data-control-id")}`);
      });
    });
  }

  function populateRiskControlDropdown() {
    const sel = document.getElementById("riskControlInput");
    sel.innerHTML = state.controls
      .map(
        (c) =>
          `<option value="${escapeHtml(c.id)}">${escapeHtml(c.id)} \u00B7 ${escapeHtml(c.theme)}</option>`
      )
      .join("");
  }

  function updateDraftScorePreview() {
    const l = Number(document.getElementById("riskLikelihoodInput").value);
    const i = Number(document.getElementById("riskImpactInput").value);
    const score = l * i;
    const sev = severityMeta(score);
    document.getElementById("draftScorePreview").textContent =
      `Score: L${l} \u00D7 I${i} = ${score} (${sev.label})`;
  }

  function syncFilterControls() {
    document.getElementById("controlSearchInput").value = state.search;
    document.querySelectorAll(".domain-discs .domain-disc").forEach((btn) => {
      const active = btn.getAttribute("data-theme") === state.themeFilter;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    document.querySelectorAll(".status-filter-tabs .status-tab").forEach((btn) => {
      const active = btn.getAttribute("data-status") === state.statusFilter;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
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
    triggerDownload("iso27001_annex_a_audit.csv", lines.join("\n"), "text/csv;charset=utf-8;");
    announce("Audit CSV exported");
  }

  function exportAuditJson() {
    const stats = computeReadinessStats();
    const payload = {
      standard: "ISO/IEC 27001:2022 Annex A",
      exportedAt: new Date().toISOString(),
      overallReadinessPct: stats.overallPct,
      summary: {
        applicable: stats.totalApplicable,
        compliant: stats.compliantCount,
        partial: stats.partialCount,
        nonCompliant: stats.nonCompliantCount,
        notApplicable: stats.naCount
      },
      controls: state.controls,
      risks: state.risks
    };
    triggerDownload(
      "iso27001_audit_register.json",
      JSON.stringify(payload, null, 2),
      "application/json;charset=utf-8;"
    );
    announce("Audit JSON exported");
  }

  function render() {
    renderReadiness();
    renderHeatmap();
    renderRiskList();
    renderControlsTable();
    syncFilterControls();
    updateDraftScorePreview();
  }

  populateRiskControlDropdown();

  document.getElementById("controlSearchInput").addEventListener("input", (e) => {
    state.search = e.target.value;
    saveState();
    renderControlsTable();
  });

  document.querySelectorAll(".domain-discs .domain-disc").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.themeFilter = btn.getAttribute("data-theme");
      saveState();
      renderReadiness();
      renderControlsTable();
      syncFilterControls();
    });
  });

  document.querySelectorAll(".status-filter-tabs .status-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.statusFilter = btn.getAttribute("data-status");
      saveState();
      renderControlsTable();
      syncFilterControls();
    });
  });

  document.getElementById("clearControlFiltersBtn").addEventListener("click", () => {
    state.themeFilter = "All";
    state.statusFilter = "All";
    state.search = "";
    saveState();
    renderReadiness();
    renderControlsTable();
    syncFilterControls();
  });

  document.getElementById("clearRiskFilterBtn").addEventListener("click", () => {
    state.riskCellFilter = null;
    saveState();
    renderHeatmap();
    renderRiskList();
  });

  document.getElementById("riskLikelihoodInput").addEventListener("change", updateDraftScorePreview);
  document.getElementById("riskImpactInput").addEventListener("change", updateDraftScorePreview);

  document.getElementById("addRiskForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const titleEl = document.getElementById("riskTitleInput");
    const mitigationEl = document.getElementById("riskMitigationInput");
    const errorEl = document.getElementById("riskFormError");

    const title = titleEl.value.trim();
    const controlId = document.getElementById("riskControlInput").value;
    const likelihood = Number(document.getElementById("riskLikelihoodInput").value);
    const impact = Number(document.getElementById("riskImpactInput").value);
    const mitigation = mitigationEl.value.trim();

    if (!title || !mitigation) {
      errorEl.textContent = "Enter both a risk finding title and a mitigation plan before registering.";
      errorEl.hidden = false;
      errorEl.focus();
      return;
    }

    errorEl.hidden = true;
    errorEl.textContent = "";

    const id = `R-${String(state.nextRiskNum++).padStart(2, "0")}`;
    state.risks.unshift({ id, title, controlId, likelihood, impact, mitigation });
    state.riskCellFilter = null;
    saveState();

    titleEl.value = "";
    mitigationEl.value = "";
    renderReadiness();
    renderHeatmap();
    renderRiskList();
    announce(`Registered ${id}`);
  });

  document.getElementById("printSummaryBtn").addEventListener("click", () => window.print());
  document.getElementById("tribandPrintBtn").addEventListener("click", () => window.print());
  document.getElementById("exportCsvBtn").addEventListener("click", exportAuditCsv);
  document.getElementById("exportJsonBtn").addEventListener("click", exportAuditJson);
  document.getElementById("tribandJsonBtn").addEventListener("click", exportAuditJson);

  document.getElementById("resetDemoBtn").addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEY);
    state = defaultState();
    populateRiskControlDropdown();
    const errorEl = document.getElementById("riskFormError");
    errorEl.hidden = true;
    errorEl.textContent = "";
    render();
    announce("Demo audit data restored");
  });

  render();
})();
