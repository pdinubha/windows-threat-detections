"""Detection engine supporting three rule types:

- match:     a single event matches all field conditions
- threshold: N events (or N distinct values of a field) grouped by a key within a time window
- sequence:  a threshold stage followed by a matching event with the same key within a window
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml


def parse_time(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def _matches(event: dict, conditions: dict) -> bool:
    for key, expected in conditions.items():
        fname, _, op = key.partition("|")
        actual = event.get(fname)
        if actual is None:
            return False
        a = str(actual).lower()
        if op == "":
            if isinstance(expected, list):
                if a not in [str(e).lower() for e in expected]:
                    return False
            elif a != str(expected).lower():
                return False
        elif op == "contains":
            vals = expected if isinstance(expected, list) else [expected]
            if not any(str(v).lower() in a for v in vals):
                return False
        elif op == "endswith":
            vals = expected if isinstance(expected, list) else [expected]
            if not any(a.endswith(str(v).lower()) for v in vals):
                return False
        elif op == "re":
            if not re.search(expected, str(actual), re.IGNORECASE):
                return False
        else:
            raise ValueError(f"Unknown operator '{op}' in condition '{key}'")
    return True


@dataclass
class Rule:
    id: str
    title: str
    type: str
    severity: str
    attack: list[str]
    description: str
    select: dict = field(default_factory=dict)
    group_by: str | None = None
    window_minutes: int = 5
    count: int = 1
    distinct: str | None = None
    then: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "Rule":
        d = yaml.safe_load(path.read_text())
        return cls(
            id=d["id"], title=d["title"], type=d["type"], severity=d["severity"], attack=d["attack"],
            description=d.get("description", ""), select=d.get("select", {}), group_by=d.get("group_by"),
            window_minutes=d.get("window_minutes", 5), count=d.get("count", 1), distinct=d.get("distinct"),
            then=d.get("then", {}),
        )


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    attack: list[str]
    time: str
    host: str
    summary: str
    evidence: list[dict]


def load_rules(rules_dir: str | Path) -> list[Rule]:
    return [Rule.load(p) for p in sorted(Path(rules_dir).glob("*.yml"))]


def load_events(path: str | Path) -> list[dict]:
    events = [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
    return sorted(events, key=lambda e: e["TimeCreated"])


def decode_powershell(cmdline: str) -> str | None:
    m = re.search(r"-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", cmdline, re.IGNORECASE)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1)).decode("utf-16-le")
    except Exception:
        return None


def _window_hits(events: list[dict], rule: Rule) -> list[tuple[str, list[dict]]]:
    """Return (key, events) for each group that reaches the threshold inside the sliding window. One alert per burst."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if _matches(e, rule.select):
            groups[str(e.get(rule.group_by, ""))].append(e)
    window = dt.timedelta(minutes=rule.window_minutes)
    hits = []
    for key, evs in groups.items():
        start = 0
        last_alert_end = None
        for end in range(len(evs)):
            while parse_time(evs[end]["TimeCreated"]) - parse_time(evs[start]["TimeCreated"]) > window:
                start += 1
            chunk = evs[start:end + 1]
            n = len({c.get(rule.distinct) for c in chunk}) if rule.distinct else len(chunk)
            if n >= rule.count and (last_alert_end is None or start > last_alert_end):
                hits.append((key, chunk))
                last_alert_end = end
    return hits


def run(rules: list[Rule], events: list[dict]) -> list[Alert]:
    alerts: list[Alert] = []
    for rule in rules:
        if rule.type == "match":
            for e in events:
                if _matches(e, rule.select):
                    detail = ", ".join(f"{k}={e[k]}" for k in ("MemberName", "ServiceName", "ImagePath", "SubjectUserName")
                                       if k in e and rule.id not in ("R004",))
                    summary = rule.title + (f" ({detail})" if detail else "")
                    decoded = decode_powershell(e.get("CommandLine", "")) if "CommandLine" in e else None
                    if decoded:
                        summary += f" | decoded: {decoded}"
                    alerts.append(Alert(rule.id, rule.title, rule.severity, rule.attack, e["TimeCreated"],
                                        e.get("Computer", ""), summary, [e]))
        elif rule.type == "threshold":
            for key, chunk in _window_hits(events, rule):
                what = f"{len({c.get(rule.distinct) for c in chunk})} distinct {rule.distinct}" if rule.distinct else f"{len(chunk)} events"
                alerts.append(Alert(rule.id, rule.title, rule.severity, rule.attack, chunk[-1]["TimeCreated"],
                                    chunk[-1].get("Computer", ""), f"{rule.title}: {what} from {rule.group_by}={key} "
                                    f"within {rule.window_minutes} min", chunk))
        elif rule.type == "sequence":
            window = dt.timedelta(minutes=rule.window_minutes)
            for key, chunk in _window_hits(events, rule):
                t0 = parse_time(chunk[-1]["TimeCreated"])
                for e in events:
                    te = parse_time(e["TimeCreated"])
                    if t0 < te <= t0 + window and str(e.get(rule.group_by, "")) == key and _matches(e, rule.then):
                        prior = [p for p in events if _matches(p, rule.select) and str(p.get(rule.group_by, "")) == key
                                 and te - window <= parse_time(p["TimeCreated"]) < te]
                        users = len({p.get(rule.distinct) for p in prior}) if rule.distinct else len(prior)
                        alerts.append(Alert(rule.id, rule.title, rule.severity, rule.attack, e["TimeCreated"],
                                            e.get("Computer", ""), f"{rule.title}: {len(prior)} failures across {users} accounts, then success "
                                            f"for {e.get('TargetUserName')} from {rule.group_by}={key}", prior + [e]))
                        break
        else:
            raise ValueError(f"Unknown rule type '{rule.type}' in {rule.id}")
    return sorted(alerts, key=lambda a: a.time)
