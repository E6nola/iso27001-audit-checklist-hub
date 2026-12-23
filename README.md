# ISO/IEC 27001:2022 Annex A Audit & Risk Register Hub

![iso27001-audit-checklist-hub preview](assets/preview.png)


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

- **Annex A Compliance Tracker**: Tracks 20 core controls across all four 2022 Annex A themes (`A.5 Organizational`, `A.6 People`, `A.7 Physical`, `A.8 Technological`) with circular domain selectors, status filtering (`Compliant`, `Partial`, `Non-Compliant`, `N/A`), and inline auditor evidence notes.
- **Proportional Coverage & Remediation Queue**: Live readiness scoring across the overall Statement of Applicability, proportional composition tape, domain strips, and an automatic remediation queue for open gaps.
- **Interactive 5x5 Risk Matrix & Register**: Keyboard- and click-accessible 5x5 Likelihood x Impact matrix with coordinate filtering, accessible table fallback, and full Risk Register CRUD.
- **Printable Executive Summary, CSV & JSON Export**: Dedicated `@media print` layout plus one-click CSV and JSON audit exports.
- **Local Persistence**: Audit statuses, evidence notes, filters, and risk entries persist in `localStorage` with a **Reset Demo** action.

## Information Systems Context

ISO/IEC 27001:2022 reorganized 93 controls into four streamlined themes (`Organizational`, `People`, `Physical`, `Technological`). Linking Annex A control readiness directly to quantitative risk scores enables IS auditors and CISOs to prioritize remediation toward critical vulnerabilities first.

## Author

**Muhammad Sultan Hafidz Herawan**  
S1 Sistem Informasi · Fakultas Teknologi Cerdas (FTC) · Universitas Dian Nuswantoro (UDINUS)
