"""python -m detector.cli --events data/attack_scenario.jsonl"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import load_events, load_rules, run

SEV = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Run ATT&CK-mapped detections over Windows event logs (JSON lines).")
    ap.add_argument("--events", required=True)
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--json-out", default=None, help="Write alerts as JSON")
    args = ap.parse_args(argv)

    alerts = run(load_rules(args.rules), load_events(args.events))
    print(f"{len(alerts)} alert(s)\n")
    for a in alerts:
        print(f"{a.time}  {SEV.get(a.severity, '')} {a.severity.upper():8} {a.rule_id}  [{', '.join(a.attack)}]  {a.host}")
        print(f"    {a.summary}\n")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps([a.__dict__ for a in alerts], indent=2))


if __name__ == "__main__":
    main()
