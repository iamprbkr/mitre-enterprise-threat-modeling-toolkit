# Usage Guide

## Prerequisites

- Python 3.11+
- Basic familiarity with YAML

## Step 1 — Create or customise a system profile

Copy the template and fill in your system details:

```bash
cp templates/system-profile.template.yaml profiles/my-system.yaml
```

Edit `profiles/my-system.yaml` with your system name, data classes, users, entry points, and integrations. See the example profiles under `profiles/` for reference.

## Step 2 — Generate a draft threat model

```bash
python tool/threat_model_cli.py generate-model \
    --profile profiles/my-system.yaml \
    --out examples/my-system-threat-model.yaml
```

The tool reads your profile and produces a YAML threat model with candidate scenarios mapped to MITRE ATT&CK.

## Step 3 — Review and refine

Open `examples/my-system-threat-model.yaml` and:

- Add or remove threat scenarios based on your architecture review
- Adjust mapped tactics and techniques
- Fill in existing_controls and proposed_controls
- Set likelihood and impact scores (1–5 each)

## Step 4 — Generate a risk register

```bash
python tool/threat_model_cli.py calculate-risk \
    --model examples/my-system-threat-model.yaml \
    --out examples/my-system-risk-register.yaml
```

## Step 5 — Review and act

Open the generated risk register. Assign owners, set target dates, and track status through your governance process.

## Example command flow

```bash
# From scratch using the provided example
python tool/threat_model_cli.py generate-model \
    --profile profiles/saas-hrms-example.yaml \
    --out examples/saas-hrms-threat-model.yaml

python tool/threat_model_cli.py calculate-risk \
    --model examples/saas-hrms-threat-model.yaml \
    --out examples/saas-hrms-risk-register.yaml
```

## Tip

The generated threat model is a **draft**. The heuristic rules are intentionally broad to avoid missing threats. Always review, remove false positives, and add your domain expertise before presenting results to stakeholders.
