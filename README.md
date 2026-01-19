# Ghostline Honeypot Lab

Ghostline is a portfolio-ready honeypot + SIEM pipeline. It combines Cowrie, Suricata, and Zeek logs into a single timeline, enriches them with lightweight detections, and presents a defender-focused dashboard.

This repo is intentionally defensive: it is built to study attacker behavior, validate detection logic, and practice incident triage in a controlled lab.

## What you get
- Honeypot-ready ingestion for Cowrie (SSH/Telnet), Suricata (EVE JSON), and Zeek (TSV logs).
- Normalized event store in SQLite for quick local analysis.
- Detection rules (YAML) that tag events with alert metadata.
- Dashboard UI with a live feed, top sources, top commands, and alert summaries.
- Demo data so the dashboard works immediately without a live honeypot.

## Architecture
```mermaid
graph TD
  A[Cowrie] -->|cowrie.json| I[Ingest + Normalize]
  B[Suricata] -->|eve.json| I
  C[Zeek] -->|*.log| I
  I --> D[(SQLite)]
  I --> E[Detections]
  D --> F[API]
  E --> F
  F --> G[Dashboard]
```

## Quickstart (demo mode)
```bash
# from the repo root
python3 -m venv .venv
source .venv/bin/activate
pip install -r services/backend/requirements.txt
python3 services/backend/app/main.py
```
Then open http://localhost:8000.

## Docker (dashboard + API)
```bash
docker compose up --build
```
This runs the API and UI using the bundled sample logs.

## Docker (full lab)
The honeypot and IDS services are optional and run under the `honeypot` profile.
```bash
docker compose --profile honeypot up --build
```
Notes:
- Cowrie listens on port 2222 (SSH). It writes to `data/raw/cowrie/`.
- Suricata writes `data/raw/suricata/eve.json`.
- Zeek logs (optional) should land in `data/raw/zeek/`.
- Suricata and Zeek capture the container interface by default. For host traffic, use host networking on Linux or feed PCAPs offline.

## Detections
Edit `detections/rules.yml` to add or tune detections. Each rule is a simple filter that matches normalized fields.

## Repo layout
- `services/backend/` FastAPI service, ingestion, and detections.
- `web/` Static dashboard assets.
- `data/samples/` Demo logs for instant UI data.
- `data/raw/` Mount points for real honeypot/IDS logs.
- `detections/` YAML rule definitions.
- `docs/` Design notes and threat scenarios.

## Ethics and safety
Use this only on systems you own or explicitly have permission to test. Do not expose honeypots to networks you do not control.

## License
MIT
