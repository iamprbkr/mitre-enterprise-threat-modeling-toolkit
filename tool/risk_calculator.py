"""Calculate risk ratings from a threat model and generate a risk register."""

from datetime import date


def load_yaml(filepath):
    """Load a YAML file using json fallback if PyYAML is unavailable."""
    try:
        import yaml
        with open(filepath, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except ImportError:
        with open(filepath, "r", encoding="utf-8") as f:
            import json
            return json.load(f)


def _risk_rating(score):
    """Convert a numeric risk score (1-25) to a qualitative rating."""
    if score <= 0:
        return "None"
    if score <= 6:
        return "Low"
    if score <= 12:
        return "Medium"
    if score <= 20:
        return "High"
    return "Critical"


def _compute_risk_row(scenario, idx):
    """Compute a single risk register entry from a threat scenario.

    Args:
        scenario: A dict from threat_scenarios containing likelihood (1-5)
                  and impact sub-fields.
        idx: Integer index for the risk ID.

    Returns:
        dict with risk register entry fields.
    """
    likelihood = scenario.get("likelihood", 3)
    impact_conf = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    impact_val = impact_conf.get(scenario.get("impact", {}).get("confidentiality", "Medium"), 2)

    # Composite impact: take the highest of confidentiality, integrity, availability
    for key in ("integrity", "availability"):
        val = impact_conf.get(scenario.get("impact", {}).get(key, "Low"), 1)
        if val > impact_val:
            impact_val = val

    risk_score = likelihood * impact_val
    rating = _risk_rating(risk_score)

    summary = scenario.get("description", "No summary provided.")
    if len(summary) > 200:
        summary = summary[:197] + "..."

    return {
        "risk_id": f"RISK-{idx:03d}",
        "scenario_ref": scenario.get("id", f"TM-{idx:03d}"),
        "scenario_summary": summary,
        "likelihood": likelihood,
        "impact": impact_val,
        "risk_rating": rating,
        "risk_score": risk_score,
        "owner": "TBD",
        "target_date": str(date.today().replace(year=date.today().year + 1)),
        "status": "open",
        "proposed_controls": scenario.get("proposed_controls", []),
        "notes": scenario.get("notes", "")
    }


def calculate_risk(threat_model_path, output_path=None):
    """Read a threat model and generate a prioritised risk register.

    Scenarios are sorted by risk score descending (highest risk first).

    Args:
        threat_model_path: Path to the threat model YAML file.
        output_path: Optional path to write the risk register. If None,
                     returns the data as a dict.

    Returns:
        dict containing the risk register structure.
    """
    threat_model = load_yaml(threat_model_path)

    scenarios = threat_model.get("threat_scenarios", [])
    rows = [_compute_risk_row(s, i + 1) for i, s in enumerate(scenarios)]

    # Sort by risk score descending, then by likelihood descending
    rows.sort(key=lambda r: (r["risk_score"], r["likelihood"]), reverse=True)

    # Re-assign risk IDs in priority order
    for i, row in enumerate(rows):
        row["risk_id"] = f"RISK-{i + 1:03d}"

    register = {
        "metadata": {
            "register_version": "1.0",
            "generated_from": threat_model_path,
            "generated_date": str(date.today()),
            "owner": "TBD",
            "calculation_method": "likelihood x composite_impact"
        },
        "risks": rows
    }

    if output_path:
        _write_output(register, output_path)
        print(f"[+] Risk register written to {output_path}")

    return register


def _write_output(data, path):
    """Write data as YAML (or JSON if PyYAML not available)."""
    try:
        import yaml
        with open(path, "w", encoding="utf-8") as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False, allow_unicode=True)
    except ImportError:
        with open(path, "w", encoding="utf-8") as f:
            import json
            json.dump(data, f, indent=2)
        print("[!] PyYAML not available — wrote JSON instead of YAML.")


def _format_summary_table(register):
    """Generate a Markdown summary table from the risk register."""
    lines = [
        "| Risk ID | Scenario | Likelihood | Impact | Score | Rating |",
        "|---------|----------|-----------:|------:|-----:|--------|"
    ]
    for risk in register["risks"]:
        summary = risk["scenario_summary"][:60]
        lines.append(
            f"| {risk['risk_id']} | {summary} "
            f"| {risk['likelihood']} | {risk['impact']} "
            f"| {risk['risk_score']} | {risk['risk_rating']} |"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python risk_calculator.py <threat_model.yaml> [output.yaml]")
        sys.exit(1)
    model = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else None
    result = calculate_risk(model, out)
    print("\n--- Risk Register Summary ---")
    print(_format_summary_table(result))
