#!/usr/bin/env python3
"""CLI entry point for the MITRE-Aligned Enterprise Threat Modeling Toolkit.

Usage:
    python threat_model_cli.py generate-model --profile <profile.yaml> [--out <output.yaml>]
    python threat_model_cli.py calculate-risk --model <model.yaml> [--out <output.yaml>]
    python threat_model_cli.py --help
"""

import argparse
import sys
import os

# Ensure sibling modules are importable
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from model_generator import generate_threat_model
from risk_calculator import calculate_risk, _format_summary_table


def build_parser():
    """Build the argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="threat_model_cli",
        description="MITRE-Aligned Enterprise Threat Modeling Toolkit — CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python threat_model_cli.py generate-model --profile profiles/saas-hrms-example.yaml
  python threat_model_cli.py generate-model --profile profiles/saas-hrms-example.yaml --out my-model.yaml
  python threat_model_cli.py calculate-risk --model examples/saas-hrms-threat-model.yaml
  python threat_model_cli.py calculate-risk --model my-model.yaml --out my-risk-register.yaml
        """
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # generate-model subcommand
    gen_parser = subparsers.add_parser("generate-model", help="Generate a draft threat model from a system profile")
    gen_parser.add_argument("--profile", "-p", required=True, help="Path to system profile YAML file")
    gen_parser.add_argument("--out", "-o", default=None, help="Path to write the threat model output")

    # calculate-risk subcommand
    risk_parser = subparsers.add_parser("calculate-risk", help="Calculate risk register from a threat model")
    risk_parser.add_argument("--model", "-m", required=True, help="Path to threat model YAML file")
    risk_parser.add_argument("--out", "-o", default=None, help="Path to write the risk register output")

    return parser


def main():
    """Parse arguments and dispatch to the appropriate subcommand."""
    parser = build_parser()
    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(1)

    if args.command == "generate-model":
        result = generate_threat_model(args.profile, args.out)
        num_scenarios = len(result.get("threat_scenarios", []))
        print(f"[+] Generated {num_scenarios} threat scenarios from '{args.profile}'.")
        print("[!] This is a DRAFT. Review and refine before using in assessments.")


    elif args.command == "calculate-risk":
        result = calculate_risk(args.model, args.out)
        print(f"\n[+] Risk register generated with {len(result['risks'])} entries.")
        print("\n--- Risk Register Summary (sorted by priority) ---")
        print(_format_summary_table(result))
        print("\n[!] Assign owners and target dates before presenting to stakeholders.")


if __name__ == "__main__":
    main()
