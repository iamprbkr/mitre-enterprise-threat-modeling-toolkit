# Methodology

The toolkit follows a five-step methodology designed to produce consistent, actionable threat models.

## Step 1 — Define the system profile

Capture the system's essential attributes:

- **Assets and data** — what data does the system create, store, process, or transmit? (PII, PCI, PHI, business confidential)
- **Users and roles** — who interacts with the system? (internal, external, privileged, third-party, anonymous)
- **Entry points** — how does data enter the system? (public web, API, file upload, email, VPN)
- **Integrations** — what external systems does it connect to? (identity providers, payment gateways, data lakes)
- **Deployment model** — on-premises, cloud (IaaS/PaaS/SaaS), hybrid, or edge
- **Regulatory context** — which regimes apply? (financial, health, personal data, critical infrastructure)

Output: a completed system profile YAML file.

## Step 2 — Identify threats

Use structured threat patterns to generate candidate scenarios:

- **STRIDE** — Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege
- **Cyber Kill Chain** — Reconnaissance, Weaponisation, Delivery, Exploitation, Installation, Command & Control, Actions on Objectives
- **MITRE ATT&CK** — map scenarios to specific adversary techniques

The CLI automates this step using heuristic rules, but expert review is essential.

## Step 3 — Map to MITRE ATT&CK

For each threat scenario, identify:

- The **tactic** (adversary's goal) — e.g., TA0001 (Initial Access), TA0004 (Privilege Escalation)
- The **technique** (adversary's method) — e.g., T1566 (Phishing), T1078 (Valid Accounts)
- The **sub-technique** (specific variant) where applicable

This creates a direct line between business risk and adversary behaviour.

## Step 4 — Assess risk

For each threat scenario, evaluate:

- **Likelihood** — how probable is this attack, given existing controls and threat intelligence? (1–5)
- **Impact** — what is the business damage if the attack succeeds? (1–5)
- **Risk rating** — likelihood × impact → Low (1–6), Medium (7–12), High (13–20), Critical (21–25)
- **Control coverage** — which existing controls reduce likelihood or impact?

## Step 5 — Generate risk register and plan mitigations

The final risk register includes:

- Prioritised list of risks (highest rating first)
- Proposed controls or compensating measures
- Assigned owner and target remediation date
- Status tracking (open, in progress, accepted, mitigated)

This register feeds directly into your enterprise risk management process.
