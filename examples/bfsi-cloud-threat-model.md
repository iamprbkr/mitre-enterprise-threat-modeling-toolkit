# Threat Model — Digital Payments Processing Engine (BFSI Cloud)

## System Context

| Attribute | Value |
|-----------|-------|
| **System** | Digital Payments Processing Engine |
| **Criticality** | Critical |
| **Deployment** | Cloud IaaS |
| **Data Classes** | PCI, Financial, PII, Business Confidential |
| **Users** | Customers, Merchant Admins, Platform Operators, Compliance Auditors, Bank Partners |
| **Entry Points** | Mobile app API gateway, Merchant web portal, Bank partner API (mTLS), Admin console (VPN), SFTP batch upload |
| **Regulations** | financial, personal_data, critical_infrastructure |

## Key Threat Scenarios

### TM-001: Phishing Targeting Platform Operators

- **Attacker Type:** External
- **Surface:** Email and admin console
- **Tactics/Techniques:** TA0001 (Initial Access) — T1566 (Phishing)
- **Description:** Attacker sends spearphishing emails to platform operators, impersonating the bank partner support team, to steal credentials to the admin console.
- **Impact:** Compromise of operator credentials grants access to transaction processing controls and sensitive merchant data.
- **Recommended Controls:**
  - Hardware-backed MFA for all operator accounts
  - Strict email authentication (DMARC reject)
  - Privileged access workstation for admin tasks

### TM-002: Exploit Public-Facing API

- **Attacker Type:** External
- **Surface:** Mobile app API gateway
- **Tactics/Techniques:** TA0001 (Initial Access) — T1190 (Exploit Public-Facing Application)
- **Description:** Attacker exploits a vulnerability (e.g., SSRF, injection) in the public API gateway to reach internal payment processing services.
- **Impact:** Access to transaction data, potential manipulation of payment authorisation.
- **Recommended Controls:**
  - API gateway with strict schema validation
  - Regular penetration testing (OWASP API Top 10)
  - Network segmentation isolating API layer from core processing

### TM-003: Credential Compromise via Brute Force

- **Attacker Type:** External
- **Surface:** Merchant web portal login
- **Tactics/Techniques:** TA0006 (Credential Access) — T1110 (Brute Force)
- **Description:** Attacker performs password spraying against the merchant portal, targeting common password patterns across thousands of merchant accounts.
- **Impact:** Merchant account takeover, fraudulent transactions.
- **Recommended Controls:**
  - Mandatory MFA for all merchant accounts
  - Device fingerprinting and behavioural analytics
  - Automated account lockout with SIEM alerting

### TM-004: Supply Chain Attack via Bank Partner API

- **Attacker Type:** Supply Chain
- **Surface:** Bank partner mutual TLS integration
- **Tactics/Techniques:** TA0001 (Initial Access) — T1195 (Supply Chain Compromise)
- **Description:** An attacker compromises a banking partner's API gateway and uses the established mTLS channel to inject fraudulent settlement messages.
- **Impact:** Financial fraud, settlement discrepancies, regulatory reporting failures.
- **Recommended Controls:**
  - Transaction-level digital signatures beyond mTLS
  - Anomaly detection on settlement message patterns
  - Regular joint security reviews with banking partners

### TM-005: Ransomware / Data Destruction

- **Attacker Type:** External
- **Surface:** Production environment (via initial access)
- **Tactics/Techniques:** TA0040 (Impact) — T1486, T1490
- **Description:** Ransomware encrypts transaction databases and cloud snapshots, halting payment processing across all channels.
- **Impact:** Complete service outage, financial settlement delays, regulatory breach notification.
- **Recommended Controls:**
  - Immutable backups in separate AWS/Azure region
  - Air-gapped recovery environment
  - Quarterly tabletop exercise for ransom scenario

### TM-006: Insider Data Theft (PCI Data)

- **Attacker Type:** Insider (malicious)
- **Surface:** Admin console and database access
- **Tactics/Techniques:** TA0010 (Exfiltration) — T1048, T1567
- **Description:** A platform operator with DBA-level access exports cardholder data from the tokenisation database and sells it on underground forums.
- **Impact:** PCI DSS breach, significant fines, loss of card scheme membership.
- **Recommended Controls:**
  - Database activity monitoring (DAM) with alerting
  - Strict separation of duties for tokenisation
  - Mandatory 4-eye approval for bulk data exports

### TM-007: Cloud Misconfiguration (Public Access)

- **Attacker Type:** External
- **Surface:** Cloud storage / database service
- **Tactics/Techniques:** TA0009 (Collection) — T1530 (Data from Cloud Storage)
- **Description:** A cloud storage bucket containing transaction logs is misconfigured with public read access, exposing years of transaction data.
- **Impact:** Mass exposure of financial PII, regulatory investigation.
- **Recommended Controls:**
  - Policy-as-code for all cloud resource definitions
  - Automated CSPM scanning with remediation workflows
  - Data classification labels enforced at cloud provider level

## Risk Register Summary

| Risk ID | Scenario | Likelihood | Impact | Score | Rating |
|---------|----------|-----------:|------:|-----:|--------|
| RISK-001 | Phishing Targeting Platform Operators | 4 | 3 | 12 | Medium |
| RISK-002 | Exploit Public-Facing API | 3 | 4 | 12 | Medium |
| RISK-003 | Credential Compromise via Brute Force | 4 | 3 | 12 | Medium |
| RISK-004 | Supply Chain Attack via Bank Partner API | 3 | 4 | 12 | Medium |
| RISK-005 | Ransomware / Data Destruction | 3 | 4 | 12 | Medium |
| RISK-006 | Insider Data Theft (PCI Data) | 3 | 4 | 12 | Medium |
| RISK-007 | Cloud Misconfiguration | 3 | 4 | 12 | Medium |

> **Note:** This is a draft threat model. In a BFSI context, likelihood scores should be informed by current threat intelligence from CERT, FS-ISAC, or equivalent sources. Impact scores should align with the organisation's risk appetite and regulatory obligations.
