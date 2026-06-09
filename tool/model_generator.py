"""Generate a draft threat model YAML from a system profile using heuristic rules."""

import json
import pathlib
from datetime import date


def load_yaml(filepath):
    """Load a YAML file using json fallback if PyYAML is unavailable."""
    try:
        import yaml
        with open(filepath, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except ImportError:
        return _load_yaml_fallback(filepath)


def _load_yaml_fallback(filepath):
    """Minimal YAML loader for simple key-value/list structures."""
    data = {}
    current_section = None
    list_stack = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.rstrip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if stripped.endswith(":") and not stripped.startswith("-"):
                current_section = stripped.rstrip(":").strip()
                data[current_section] = {}
            elif stripped.startswith("- "):
                val = stripped[2:].strip()
                if current_section:
                    data.setdefault(current_section, []).append(val)
    return data


def _in_entry_points(profile, keyword):
    """Check if any entry point contains the given keyword (case-insensitive)."""
    eps = [ep.lower() for ep in profile.get("entry_points", [])]
    return any(keyword.lower() in ep for ep in eps)


def _has_data_class(profile, dclass):
    """Check if profile has a specific data class."""
    return dclass.lower() in [dc.lower() for dc in profile.get("data_classes", [])]


def _has_user_type(profile, utype):
    """Check if profile has a user of the given type."""
    users = profile.get("users", [])
    if isinstance(users, list):
        for u in users:
            if isinstance(u, dict) and u.get("type", "").lower() == utype.lower():
                return True
            if isinstance(u, str) and u.lower() == utype.lower():
                return True
    return False


def _suggest_scenarios(profile):
    """Generate candidate threat scenarios based on profile attributes.

    Uses simple heuristics that cover common attack patterns for
    SaaS, cloud, and enterprise systems. Each scenario maps to one
    or more MITRE ATT&CK techniques.
    """
    scenarios = []
    sid = 0

    # 1. Phishing (public web or email entry point)
    if _in_entry_points(profile, "web") or _in_entry_points(profile, "email"):
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "An attacker sends targeted phishing emails to employees or "
                "administrators, tricking them into revealing credentials or "
                "installing malware. The attacker then uses the compromised "
                "account to access sensitive data."
            ),
            "attacker_type": "external",
            "attack_surface": "Email and web application",
            "preconditions": [
                "Attacker has knowledge of employee email addresses",
                "Email security controls (SPF, DKIM, DMARC) are misconfigured or bypassed"
            ],
            "mapped_tactic": {"id": "TA0001", "name": "Initial Access"},
            "mapped_techniques": [
                {"id": "T1566", "name": "Phishing", "sub_technique": "Spearphishing Link"}
            ],
            "impact": {
                "confidentiality": "High",
                "integrity": "Medium",
                "availability": "Low",
                "business_impact": "Compromise of user credentials leading to data breach"
            },
            "likelihood": 4,
            "existing_controls": ["Email filtering", "Security awareness training"],
            "proposed_controls": [
                "Phishing-resistant MFA (e.g., FIDO2)",
                "Advanced email security with URL sandboxing"
            ],
            "notes": "Most common initial access vector for SaaS platforms."
        })

    # 2. Credential stuffing / brute force (public web or API)
    if _in_entry_points(profile, "web") or _in_entry_points(profile, "api"):
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "An attacker uses credential stuffing (automated login attempts "
                "with breached passwords) or brute force against the login "
                "endpoint to gain unauthorized access."
            ),
            "attacker_type": "external",
            "attack_surface": "Public login page or API authentication endpoint",
            "preconditions": [
                "Login endpoint is publicly accessible without rate limiting",
                "Users reuse passwords from other breached services"
            ],
            "mapped_tactic": {"id": "TA0006", "name": "Credential Access"},
            "mapped_techniques": [
                {"id": "T1110", "name": "Brute Force", "sub_technique": "Password Spraying"}
            ],
            "impact": {
                "confidentiality": "High",
                "integrity": "Medium",
                "availability": "Low",
                "business_impact": "Account takeover leading to data exposure"
            },
            "likelihood": 4,
            "existing_controls": ["Rate limiting", "CAPTCHA on login"],
            "proposed_controls": [
                "Account lockout after N failed attempts",
                "Breached password detection at login"
            ],
            "notes": "Especially effective against systems without MFA enforcement."
        })

    # 3. Exploit public-facing application (web entry point)
    if _in_entry_points(profile, "web") or _in_entry_points(profile, "api"):
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "An attacker exploits a vulnerability in a public-facing "
                "application (e.g., SQL injection, RCE, SSRF) to gain "
                "unauthorized access or extract data."
            ),
            "attacker_type": "external",
            "attack_surface": "Web application or API endpoints",
            "preconditions": [
                "Application has an unpatched vulnerability",
                "Vulnerability is reachable without authentication"
            ],
            "mapped_tactic": {"id": "TA0001", "name": "Initial Access"},
            "mapped_techniques": [
                {"id": "T1190", "name": "Exploit Public-Facing Application"}
            ],
            "impact": {
                "confidentiality": "Critical",
                "integrity": "High",
                "availability": "Medium",
                "business_impact": "Complete compromise of application server and data"
            },
            "likelihood": 3,
            "existing_controls": ["WAF", "Regular vulnerability scanning", "Penetration testing"],
            "proposed_controls": [
                "Runtime application self-protection (RASP)",
                "Bug bounty program"
            ],
            "notes": "Impact depends on application architecture and network segmentation."
        })

    # 4. Insider data exfiltration (privileged user exists)
    if _has_user_type(profile, "privileged") or _has_user_type(profile, "third_party"):
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "A privileged user (or compromised privileged account) "
                "exfiltrates sensitive data for personal gain or competitive "
                "intelligence. This includes HR admins, system admins, or "
                "third-party vendors with elevated access."
            ),
            "attacker_type": "insider_malicious",
            "attack_surface": "Privileged access interfaces (admin panels, APIs)",
            "preconditions": [
                "User has legitimate access to sensitive data beyond their need-to-know",
                "No technical controls preventing bulk data export"
            ],
            "mapped_tactic": {"id": "TA0010", "name": "Exfiltration"},
            "mapped_techniques": [
                {"id": "T1048", "name": "Exfiltration Over Alternative Protocol"},
                {"id": "T1567", "name": "Exfiltration Over Web Service"}
            ],
            "impact": {
                "confidentiality": "Critical",
                "integrity": "Low",
                "availability": "Low",
                "business_impact": "Data breach, regulatory fines, reputational damage"
            },
            "likelihood": 3,
            "existing_controls": ["RBAC", "Access reviews"],
            "proposed_controls": [
                "Data loss prevention (DLP) on outbound channels",
                "User and entity behavior analytics (UEBA)",
                "Strict need-to-know access model"
            ],
            "notes": "Insider threat is often under-modelled. Consider SOX/PCI segregation."
        })

    # 5. Third-party compromise (integrations exist)
    integrations = profile.get("integrations", [])
    if integrations and len(integrations) > 0:
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "An attacker compromises a third-party integration (e.g., "
                "identity provider, background check service, payment gateway) "
                "and uses the trusted connection to pivot into the system or "
                "intercept data in transit."
            ),
            "attacker_type": "supply_chain",
            "attack_surface": "Third-party API integrations and data pipelines",
            "preconditions": [
                "Third-party system has weaker security posture",
                "Integration uses shared credentials or static API keys",
                "No strict egress filtering"
            ],
            "mapped_tactic": {"id": "TA0001", "name": "Initial Access"},
            "mapped_techniques": [
                {"id": "T1195", "name": "Supply Chain Compromise"},
                {"id": "T1078", "name": "Valid Accounts"}
            ],
            "impact": {
                "confidentiality": "High",
                "integrity": "High",
                "availability": "Medium",
                "business_impact": "Data leakage via trusted partner channel"
            },
            "likelihood": 3,
            "existing_controls": ["Vendor risk assessments", "API keys with rotation"],
            "proposed_controls": [
                "OAuth 2.0 with least-privilege scopes for all integrations",
                "Regular third-party security reviews",
                "Network micro-segmentation for integration traffic"
            ],
            "notes": "Supply chain attacks are increasingly common. Review each integration's security."
        })

    # 6. Ransomware / data destruction (critical or high criticality)
    crit = profile.get("business_criticality", "").lower()
    if crit in ("critical", "high"):
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "Ransomware encrypts production data and backups, halting "
                "business operations. The attacker demands payment for "
                "decryption keys."
            ),
            "attacker_type": "external",
            "attack_surface": "Entire system — initial access via phishing or unpatched vulnerability",
            "preconditions": [
                "Attacker has established initial access (e.g., via phishing)",
                "Backups are accessible from the production environment",
                "No immutable backup copies"
            ],
            "mapped_tactic": {"id": "TA0040", "name": "Impact"},
            "mapped_techniques": [
                {"id": "T1486", "name": "Data Encrypted for Impact"},
                {"id": "T1490", "name": "Inhibit System Recovery"}
            ],
            "impact": {
                "confidentiality": "Medium",
                "integrity": "Critical",
                "availability": "Critical",
                "business_impact": "Extended service outage, data loss, regulatory notification"
            },
            "likelihood": 3,
            "existing_controls": ["Endpoint protection", "Backups"],
            "proposed_controls": [
                "Immutable/air-gapped backups",
                "Network segmentation isolating backup infrastructure",
                "24/7 SOC with ransom event playbook"
            ],
            "notes": "Treat ransomware as a when, not if. Focus on recovery capability."
        })

    # 7. Data exposure via misconfigured cloud storage (if cloud)
    deploy = profile.get("deployment_model", "").lower()
    if "cloud" in deploy:
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "A cloud storage bucket or database is misconfigured with "
                "public read access, exposing sensitive data to the internet."
            ),
            "attacker_type": "external",
            "attack_surface": "Cloud storage or database service",
            "preconditions": [
                "Cloud resource has a misconfigured access control policy",
                "Resource is discoverable via internet scanning"
            ],
            "mapped_tactic": {"id": "TA0009", "name": "Collection"},
            "mapped_techniques": [
                {"id": "T1530", "name": "Data from Cloud Storage"}
            ],
            "impact": {
                "confidentiality": "Critical",
                "integrity": "Low",
                "availability": "Low",
                "business_impact": "Public exposure of sensitive data, regulatory fines"
            },
            "likelihood": 3,
            "existing_controls": ["Cloud security posture management (CSPM)"],
            "proposed_controls": [
                "Infrastructure as code with policy-as-code validation",
                "Automated bucket ACL auditing",
                "Data classification and tagging"
            ],
            "notes": "One of the most common cloud incidents. Apply least-privilege to all storage."
        })

    # 8. API abuse / mass assignment (if API entry point exists)
    if _in_entry_points(profile, "api"):
        sid += 1
        scenarios.append({
            "id": f"TM-{sid:03d}",
            "description": (
                "An attacker abuses the public API via mass assignment, "
                "excessive data exposure, or broken object-level authorization "
                "(BOLA) to access or modify data belonging to other users."
            ),
            "attacker_type": "external",
            "attack_surface": "REST API endpoints",
            "preconditions": [
                "API lacks proper authorization checks on object access",
                "API returns full data objects instead of minimum required fields"
            ],
            "mapped_tactic": {"id": "TA0004", "name": "Privilege Escalation"},
            "mapped_techniques": [
                {"id": "T1068", "name": "Exploitation for Privilege Escalation"}
            ],
            "impact": {
                "confidentiality": "High",
                "integrity": "High",
                "availability": "Low",
                "business_impact": "Unauthorized access to other customers' data"
            },
            "likelihood": 3,
            "existing_controls": ["API gateway", "OAuth 2.0"],
            "proposed_controls": [
                "Object-level authorization checks on every endpoint",
                "API schema validation and fuzzing in CI/CD"
            ],
            "notes": "OWASP API Security Top 10 — BOLA is #1."
        })

    return scenarios


def generate_threat_model(profile_path, output_path=None):
    """Load a system profile and generate a draft threat model.

    Args:
        profile_path: Path to the system profile YAML file.
        output_path: Optional path to write the threat model. If None,
                     returns the data as a dict.

    Returns:
        dict containing the threat model structure.
    """
    profile = load_yaml(profile_path)
    system_name = profile.get("system_name", pathlib.Path(profile_path).stem)

    threat_model = {
        "metadata": {
            "model_version": "1.0",
            "created_date": str(date.today()),
            "last_reviewed_date": str(date.today()),
            "author": "Threat Model Generator (heuristic)",
            "generator": "model_generator.py"
        },
        "system_profile_ref": pathlib.Path(profile_path).name,
        "threat_scenarios": _suggest_scenarios(profile)
    }

    if output_path:
        _write_output(threat_model, output_path)
        print(f"[+] Threat model written to {output_path}")
    return threat_model


def _write_output(data, path):
    """Write data as YAML (or JSON if PyYAML not available)."""
    try:
        import yaml
        with open(path, "w", encoding="utf-8") as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False, allow_unicode=True)
    except ImportError:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        print("[!] PyYAML not available — wrote JSON instead of YAML.")


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python model_generator.py <profile.yaml> [output.yaml]")
        sys.exit(1)
    profile = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else None
    generate_threat_model(profile, out)
