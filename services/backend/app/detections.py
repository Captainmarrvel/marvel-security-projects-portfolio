import hashlib
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_RULES = (BASE_DIR / ".." / ".." / ".." / "detections" / "rules.yml").resolve()
RULES_PATH = Path(os.environ.get("RULES_PATH", str(DEFAULT_RULES)))


def load_rules():
    if not RULES_PATH.exists():
        return []
    with RULES_PATH.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or []
    return data


def normalize_text(value):
    if value is None:
        return ""
    return str(value).lower()


def matches_rule(event, match):
    for key, expected in match.items():
        if key.endswith("_contains"):
            field = key.replace("_contains", "")
            haystack = normalize_text(event.get(field))
            if not haystack:
                return False
            needles = expected if isinstance(expected, list) else [expected]
            if not any(normalize_text(n) in haystack for n in needles):
                return False
        else:
            if normalize_text(event.get(key)) != normalize_text(expected):
                return False
    return True


def event_time(event):
    ts = event.get("ts")
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def alert_id(seed):
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def build_alert(rule, event, summary, ts=None, src_ip=None, dest_ip=None):
    return {
        "id": alert_id(f"{rule.get('id')}|{summary}|{ts}"),
        "rule_id": rule.get("id"),
        "title": rule.get("title"),
        "severity": rule.get("severity"),
        "tags": rule.get("tags", []),
        "ts": ts,
        "src_ip": src_ip or event.get("src_ip"),
        "dest_ip": dest_ip or event.get("dest_ip"),
        "event_type": event.get("event_type"),
        "summary": summary,
    }


def apply_rules(events):
    rules = load_rules()
    alerts = []
    now = datetime.now(timezone.utc)

    for rule in rules:
        match = rule.get("match", {})
        threshold = rule.get("threshold")
        if threshold:
            field = threshold.get("field")
            count_needed = int(threshold.get("count", 1))
            window = int(threshold.get("window_minutes", 10))
            cutoff = now - timedelta(minutes=window)
            grouped = {}
            for event in events:
                if not matches_rule(event, match):
                    continue
                ts = event_time(event)
                if ts is None or ts < cutoff:
                    continue
                key = event.get(field)
                if not key:
                    continue
                grouped.setdefault(key, []).append(event)
            for key, group in grouped.items():
                if len(group) < count_needed:
                    continue
                last_ts = event_time(group[-1]) or now
                summary = f"{len(group)} events on {field}={key} within {window}m"
                alerts.append(
                    build_alert(
                        rule,
                        group[-1],
                        summary,
                        ts=last_ts.isoformat(),
                        src_ip=key if field == "src_ip" else None,
                    )
                )
            continue

        for event in events:
            if not matches_rule(event, match):
                continue
            summary = rule.get("title") or "rule match"
            ts = event.get("ts")
            alerts.append(build_alert(rule, event, summary, ts=ts))

    return alerts
