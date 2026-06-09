# Threat Model — SaaS HRMS Platform

## System Context

| Attribute | Value |
|-----------|-------|
| **System** | SaaS HRMS Platform |
| **Criticality** | High |
| **Deployment** | Cloud SaaS |
| **Data Classes** | PII, Financial, Business Confidential |
| **Users** | Employees, HR Managers, System Administrators, Background Check Vendors, Anonymous |
| **Entry Points** | Public web app, REST API, Email gateway, SFTP file upload |
| **Regulations** | personal_data, financial, cross_border |

## Key Threat Scenarios

### TM-001: Phishing Attack on HR Administrators

- **Attacker Type:** External
- **Surface:** Email and web application
- **Tactics/Techniques:** TA0001 (Initial Access) — T1566 (Phishing)
- **Description:** An attacker sends targeted spearphishing emails to HR administrators, impersonating the corporate identity provider. The email contains a link to a fake login page that captures credentials.
- **Impact:** Compromise of HR admin credentials leads to access to PII and payroll data for all employees.
- **Recommended Controls:**
  - Phishing-resistant MFA (FIDO2 security keys)
  - Advanced email security with URL sandboxing
  - Regular phishing simulation exercises

### TM-002: Credential Stuffing via API

- **Attacker Type:** External
- **Surface:** REST API authentication endpoint
- **Tactics/Techniques:** TA0006 (Credential Access) — T1110 (Brute Force)
- **Description:** An attacker uses breached credentials from other services to automate login attempts against the HRMS API. Successful authentication grants access to employee PII.
- **Impact:** Account takeover, mass exfiltration of employee records.
- **Recommended Controls:**
  - Account lockout after failed attempts
  - Breached password detection during login
  - Strict rate limiting on API auth endpoints

### TM-003: Malicious Insider Exfiltration

- **Attacker Type:** Insider (malicious)
- **Surface:** Admin panel and bulk export features
- **Tactics/Techniques:** TA0010 (Exfiltration) — T1048, T1567
- **Description:** A system administrator with legitimate access to the HRMS database exports all employee PII and payroll records, then uploads them to personal cloud storage.
- **Impact:** Mass data breach affecting all employees, regulatory fines (GDPR), reputational damage.
- **Recommended Controls:**
  - DLP monitoring on outbound data transfers
  - UEBA for detecting unusual access patterns
  - Strict need-to-know access segmentation

### TM-004: Third-Party Integration Compromise

- **Attacker Type:** Supply Chain
- **Surface:** Background Check Service API integration
- **Tactics/Techniques:** TA0001 (Initial Access) — T1195, T1078
- **Description:** An attacker compromises the third-party background check vendor, then uses the trusted API channel to submit malicious requests or extract data from the HRMS.
- **Impact:** Data leakage via trusted partner channel, potential lateral movement.
- **Recommended Controls:**
  - OAuth 2.0 with least-privilege scopes per integration
  - Regular third-party security assessments
  - Network micro-segmentation for integration traffic

### TM-005: Ransomware on Production Database

- **Attacker Type:** External
- **Surface:** Entire system (initial access via phishing or vulnerability)
- **Tactics/Techniques:** TA0040 (Impact) — T1486, T1490
- **Description:** Ransomware encrypts the HRMS production database and backups, halting all HR operations including payroll processing.
- **Impact:** Extended outage, payroll disruption, regulatory notification obligations.
- **Recommended Controls:**
  - Immutable / air-gapped backups
  - Network segmentation isolating backup infrastructure
  - Documented ransom event playbook

## Risk Register Summary

| Risk ID | Scenario | Likelihood | Impact | Score | Rating |
|---------|----------|-----------:|------:|-----:|--------|
| RISK-001 | Phishing Attack on HR Administrator | 4 | 3 | 12 | Medium |
| RISK-002 | Credential Stuffing via API | 4 | 3 | 12 | Medium |
| RISK-003 | Malicious Insider Exfiltration | 3 | 4 | 12 | Medium |
| RISK-004 | Third-Party Integration Compromise | 3 | 3 | 9 | Medium |
| RISK-005 | Ransomware on Production Database | 3 | 4 | 12 | Medium |

> **Note:** This is a draft threat model generated from heuristic rules. Review each scenario, adjust likelihood and impact based on your specific controls and threat intelligence, and add system-specific scenarios as needed.
