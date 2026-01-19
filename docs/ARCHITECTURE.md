# Architecture Notes

Ghostline ingests logs from multiple tools, normalizes them into a consistent schema, and applies YAML rules for lightweight detection. The API serves both raw events and rollups that the dashboard can render quickly.

## Normalized fields
- ts: UTC timestamp (ISO-8601)
- source: cowrie | suricata | zeek
- event_type: tool-specific event name
- src_ip / dest_ip
- username (if present)
- command (if present)
- signature / severity (if present)
- raw: original JSON or TSV line for traceability

## Pipeline stages
1) Ingest: reads `data/raw/` and `data/samples/`.
2) Normalize: converts tool-specific formats to a shared schema.
3) Store: writes events to SQLite for fast retrieval.
4) Detect: applies YAML rules to tag events and generate alerts.
5) Serve: FastAPI endpoints for dashboard widgets.
