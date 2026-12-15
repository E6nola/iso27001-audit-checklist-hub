# ISO/IEC 27001:2022 Annex A Audit & Risk Register Hub

Live Demo: https://e6nola.github.io/iso27001-audit-checklist-hub/

## Overview

An **Information Security Management System (ISMS)** audit workspace built around **ISO/IEC 27001:2022 Annex A** controls and an interactive **5x5 Likelihood x Impact Risk Register**. Built for IT Governance, Risk, and Compliance (GRC) audits and Statement of Applicability (SoA) tracking.

## Check a sample audit finding

1. In the Annex A tracker, select **Organizational**. Pick a control, note its status and change it to **Partial**. Add a fictional evidence note such as “Review date missing from the policy register.”
2. Compare the theme score with the overall readiness score. The two percentages cover different sets of controls.
3. In the risk register, enter a sample finding with likelihood 3 and impact 4. Choose **Add Risk** and select the corresponding cell on the heatmap.
4. Confirm the finding appears in the filtered register. Choose **Show All Risks** to clear the filter.

The demo covers a sample of 20 controls. Its readiness score only describes that sample.

## Key Features

- **Annex A Compliance Tracker**: Tracks 20 core controls across all four 2022 Annex A themes (`Organizational`, `People`, `Physical`, `Technological`) with live status toggles (`Compliant`, `Partial`, `Non-Compliant`, `N/A`) and inline auditor evidence notes.
- **Control Readiness Bars**: Real-time readiness scoring per Annex A theme plus an overall Statement of Applicability readiness percentage.
- **Interactive 5x5 Risk Heatmap SVG**: Visualizes registered ISMS threats by Likelihood (1-5) and Business Impact (1-5); click any matrix coordinate to filter risks or register new findings with mitigating controls.
- **Printable Audit Executive Summary & CSV Export**: Dedicated `@media print` layout triggered by **Print Executive Summary** plus one-click CSV export of the compliance register.
- **Local Persistence**: Audit statuses, evidence notes, and risk additions persist in `localStorage` with a **Reset Demo** control.

## Information Systems Context

ISO/IEC 27001:2022 reorganized 93 controls into four streamlined themes (`Organizational`, `People`, `Physical`, `Technological`). Linking Annex A control readiness directly to quantitative risk scores enables IS auditors and CISOs to prioritize remediation toward critical vulnerabilities first.

## Author

**Muhammad Sultan Hafidz Herawan (E6nola)**
