import asyncio
import os
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from db import LOG_ROOT, connect, init_db
from detections import apply_rules
from ingest import ingest_all

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = (BASE_DIR / ".." / ".." / ".." / "web").resolve()
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "8"))

app = FastAPI(title="Ghostline")


def rows_to_dicts(rows):
    return [dict(row) for row in rows]


def fetch_events(limit=200):
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
    return rows_to_dicts(rows)


def fetch_top(column, limit=8, where_clause=""):
    where_sql = f"AND {where_clause}" if where_clause else ""
    sql = (
        f"SELECT {column} as value, COUNT(*) as count "
        f"FROM events WHERE {column} IS NOT NULL AND {column} != '' {where_sql} "
        f"GROUP BY {column} ORDER BY count DESC LIMIT ?"
    )
    with connect() as conn:
        rows = conn.execute(sql, (limit,)).fetchall()
    return rows_to_dicts(rows)


def fetch_counts(column):
    sql = f"SELECT {column} as value, COUNT(*) as count FROM events GROUP BY {column}"
    with connect() as conn:
        rows = conn.execute(sql).fetchall()
    return rows_to_dicts(rows)


@app.on_event("startup")
async def startup_event():
    init_db()
    ingest_all()
    asyncio.create_task(periodic_ingest())


async def periodic_ingest():
    while True:
        await asyncio.to_thread(ingest_all)
        await asyncio.sleep(POLL_INTERVAL)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/events")
def events(limit: int = 200):
    items = fetch_events(limit=limit)
    return {"events": items}


@app.get("/api/summary")
def summary():
    recent = fetch_events(limit=300)
    alerts = apply_rules(recent)
    with connect() as conn:
        total = conn.execute("SELECT COUNT(*) as count FROM events").fetchone()[0]
        unique_src = conn.execute(
            "SELECT COUNT(DISTINCT src_ip) FROM events WHERE src_ip IS NOT NULL AND src_ip != ''"
        ).fetchone()[0]

    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "totals": {
            "events": total,
            "unique_src_ips": unique_src,
            "by_source": fetch_counts("source"),
            "by_type": fetch_counts("event_type"),
        },
        "top_sources": fetch_top("src_ip"),
        "top_commands": fetch_top("command", where_clause="source = 'cowrie'"),
        "top_signatures": fetch_top("signature", where_clause="source = 'suricata'"),
        "recent_events": recent[:40],
        "alerts": alerts[:40],
    }
    return payload


@app.get("/")
def root():
    return FileResponse(WEB_DIR / "index.html")


app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
