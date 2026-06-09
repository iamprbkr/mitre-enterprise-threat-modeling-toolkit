# MITRE-Aligned Enterprise Threat Modeling Toolkit

A practical, template-driven toolkit for building consistent, MITRE ATT&CK-aligned threat models at enterprise scale. No diagrams required — just YAML, Python, and structured thinking.

## Who this is for

- **CISOs and risk leaders** who need to standardize threat modeling across business units
- **Security architects** designing cloud, SaaS, and hybrid systems
- **Engineers and DevOps teams** embedding threat modeling into their workflow
- **CTI analysts** looking for structured mappings between business systems and adversary行为

## What it solves

- **Blank-sheet paralysis** — start from a system profile template, not a blinking cursor
- **Inconsistent models** — same structure, same methodology, every time
- **Weak MITRE alignment** — every threat scenario maps to ATT&CK tactics and techniques
- **Disconnected risk registers** — threat models feed directly into a prioritised risk register

## Components

| Component | Description |
|-----------|-------------|
| **System Profiles** (YAML) | Describe your system — data, users, entry points, integrations, regulatory context |
| **Threat Model Templates** (YAML) | Structured threat scenarios with MITRE mappings, controls, and impact |
| **Risk Register Templates** (YAML) | Likelihood × impact → rating, with owners and target dates |
| **MITRE Mapping** (YAML) | A curated subset of ATT&CK tactics and techniques for quick reference |
| **CLI Tool** (Python, stdlib) | Generate draft threat models from profiles; calculate risk registers automatically |

## Quick start

```bash
# 1. Clone the repo
git clone https://github.com/NeevNaav/mitre-enterprise-threat-modeling-toolkit.git
cd mitre-enterprise-threat-modeling-toolkit

# 2. Generate a draft threat model from an example profile
python tool/threat_model_cli.py generate-model \
    --profile profiles/saas-hrms-example.yaml \
    --out examples/saas-hrms-threat-model.yaml

# 3. Calculate risk from the generated model
python tool/threat_model_cli.py calculate-risk \
    --model examples/saas-hrms-threat-model.yaml \
    --out examples/saas-hrms-risk-register.yaml
```

## End-to-end example (prose)

1. You describe your **SaaS HRMS system** in a YAML profile: what data it holds (PII, payroll), who uses it (employees, HR admins, third-party background check vendors), where it's exposed (public web, API), and what regulations apply (GDPR, SOC 2).
2. You run `generate-model`. The tool reads your profile, applies heuristic rules (e.g., "public internet entry point → suggest phishing and credential stuffing"), and outputs a **draft threat model YAML** with 5–10 threat scenarios, each mapped to MITRE ATT&CK tactics and techniques.
3. You **review and refine** the draft — add system-specific scenarios, adjust controls, remove false positives.
4. You run `calculate-risk`. The tool reads your threat model, computes likelihood × impact, and produces a **prioritised risk register** you can take to your risk committee.

## Requirements

- Python 3.11+
- No external dependencies required (uses only `argparse`, `json`, `pathlib`)

Optionally install PyYAML if you want native YAML support:
```bash
pip install pyyaml
```

## Project structure

```
├── README.md
├── LICENSE
├── .gitignore
├── requirements.txt
├── docs/
│   ├── introduction.md
│   ├── methodology.md
│   └── usage-guide.md
├── templates/
│   ├── system-profile.template.yaml
│   ├── threat-model.template.yaml
│   └── risk-register.template.yaml
├── profiles/
│   ├── saas-hrms-example.yaml
│   ├── bfsi-cloud-example.yaml
│   └── msme-saas-example.yaml
├── mitre/
│   └── tactics-techniques-example.yaml
├── tool/
│   ├── threat_model_cli.py
│   ├── model_generator.py
│   └── risk_calculator.py
└── examples/
    ├── saas-hrms-threat-model.md
    └── bfsi-cloud-threat-model.md
```

## License

MIT — see [LICENSE](LICENSE).
