"""Run with python -m compartment_redteam team --help."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from .config import validate_team_config
from .teams import compare_runs, confined, load_plan, read_json, plan_team, run_team


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local, text-only multi-model source reviews")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="Framework root containing reports/ (default: this repository)")
    commands = parser.add_subparsers(dest="command", required=True)
    team = commands.add_parser("team").add_subparsers(dest="action", required=True)
    for action in ("validate", "plan"):
        command = team.add_parser(action)
        command.add_argument("config", type=Path)
        command.add_argument("job")
        if action == "plan":
            command.add_argument("--checkout", required=True, type=Path, help="Existing local Git checkout; never cloned or refreshed")
    command = team.add_parser("run")
    command.add_argument("run_id")
    command.add_argument("--approve", required=True)
    command = team.add_parser("results")
    command.add_argument("run_id")
    command = team.add_parser("compare")
    command.add_argument("run_ids", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.action == "validate":
            result = validate_team_config(read_json(args.config), args.job)
        elif args.action == "plan":
            result = plan_team(args.root, read_json(args.config), args.job, args.checkout)
        elif args.action == "run":
            result = run_team(args.root, args.run_id, args.approve)
        elif args.action == "results":
            directory, _, _ = load_plan(args.root, args.run_id)
            result = read_json(confined(directory, "results.json"))
        else:
            result = compare_runs(args.root, args.run_ids)
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 1 if result.get("status") == "partial-failure" else 0
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        print("Command failed. Check config, local paths, plan approval and required environment variables; no automatic retry.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())