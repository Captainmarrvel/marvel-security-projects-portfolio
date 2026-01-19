import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from db import LOG_ROOT, connect


def parse_ts(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
    text = str(value).strip()
    if not text:
        return None
    if text.replace(".", "", 1).isdigit():
        return datetime.fromtimestamp(float(text), tz=timezone.utc).isoformat()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).astimezone(timezone.utc).isoformat()
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return datetime.strptime(text, fmt).astimezone(timezone.utc).isoformat()
            except ValueError:
                continue
    return None


def event_hash(source, raw_text):
    payload = f"{source}|{raw_text}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def normalize_cowrie(obj):
    raw_text = json.dumps(obj, sort_keys=True)
    return {
        "id": event_hash("cowrie", raw_text),
        "ts": parse_ts(obj.get("timestamp")),
        "source": "cowrie",
        "event_type": obj.get("eventid"),
        "src_ip": obj.get("src_ip"),
        "dest_ip": obj.get("dst_ip"),
        "username": obj.get("username"),
        "command": obj.get("input"),
        "uri": None,
        "signature": None,
        "severity": None,
        "raw": raw_text,
    }


def normalize_suricata(obj):
    raw_text = json.dumps(obj, sort_keys=True)
    alert = obj.get("alert") or {}
    return {
        "id": event_hash("suricata", raw_text),
        "ts": parse_ts(obj.get("timestamp")),
        "source": "suricata",
        "event_type": obj.get("event_type"),
        "src_ip": obj.get("src_ip"),
        "dest_ip": obj.get("dest_ip"),
        "username": None,
        "command": None,
        "uri": None,
        "signature": alert.get("signature"),
        "severity": alert.get("severity"),
        "raw": raw_text,
    }


def parse_zeek_file(path):
    fields = []
    path_name = None
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("#path"):
                parts = line.split()
                if len(parts) > 1:
                    path_name = parts[1]
                continue
            if line.startswith("#fields"):
                fields = line.split()[1:]
                continue
            if line.startswith("#"):
                continue
            if not fields:
                continue
            parts = line.split("\t")
            if len(parts) != len(fields):
                continue
            record = dict(zip(fields, parts))
            yield path_name, record, line


def normalize_zeek(path_name, record, raw_line):
    raw_text = raw_line
    return {
        "id": event_hash("zeek", raw_text),
        "ts": parse_ts(record.get("ts")),
        "source": "zeek",
        "event_type": path_name or record.get("event_type"),
        "src_ip": record.get("id.orig_h"),
        "dest_ip": record.get("id.resp_h"),
        "username": record.get("username"),
        "command": None,
        "uri": record.get("uri"),
        "signature": None,
        "severity": None,
        "raw": raw_text,
    }


def find_log_files():
    roots = [LOG_ROOT / "raw", LOG_ROOT / "samples"]
    paths = {"cowrie": [], "suricata": [], "zeek": []}
    for root in roots:
        if not root.exists():
            continue
        cowrie_dir = root / "cowrie"
        if cowrie_dir.exists():
            paths["cowrie"].extend(cowrie_dir.glob("*.json"))
        suricata_dir = root / "suricata"
        if suricata_dir.exists():
            paths["suricata"].extend(suricata_dir.glob("*.json"))
        zeek_dir = root / "zeek"
        if zeek_dir.exists():
            paths["zeek"].extend(zeek_dir.glob("*.log"))
    return paths


def insert_events(events):
    if not events:
        return 0
    with connect() as conn:
        conn.executemany(
            """
            INSERT OR IGNORE INTO events
            (id, ts, source, event_type, src_ip, dest_ip, username, command, uri, signature, severity, raw)
            VALUES (:id, :ts, :source, :event_type, :src_ip, :dest_ip, :username, :command, :uri, :signature, :severity, :raw)
            """,
            events,
        )
        conn.commit()
    return len(events)


def ingest_all():
    paths = find_log_files()
    total = 0

    for path in paths["cowrie"]:
        with path.open("r", encoding="utf-8") as handle:
            batch = []
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                batch.append(normalize_cowrie(obj))
            total += insert_events(batch)

    for path in paths["suricata"]:
        with path.open("r", encoding="utf-8") as handle:
            batch = []
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                batch.append(normalize_suricata(obj))
            total += insert_events(batch)

    for path in paths["zeek"]:
        batch = []
        for path_name, record, raw_line in parse_zeek_file(path):
            batch.append(normalize_zeek(path_name, record, raw_line))
        total += insert_events(batch)

    return total
