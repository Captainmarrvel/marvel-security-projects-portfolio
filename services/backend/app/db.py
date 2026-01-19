import os
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_ROOT = (BASE_DIR / ".." / ".." / ".." / "data").resolve()
LOG_ROOT = Path(os.environ.get("LOG_ROOT", str(DEFAULT_LOG_ROOT)))
DB_PATH = Path(os.environ.get("DB_PATH", str(LOG_ROOT / "ghostline.db")))


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                ts TEXT,
                source TEXT,
                event_type TEXT,
                src_ip TEXT,
                dest_ip TEXT,
                username TEXT,
                command TEXT,
                uri TEXT,
                signature TEXT,
                severity INTEGER,
                raw TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts)")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_source ON events (source)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events (src_ip)"
        )
        conn.commit()
