"""Local SQLite storage shared by the dashboard and STG2 observers."""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

EVENT_COLUMNS = (
    "timestamp", "device_id", "event_type", "severity", "outcome",
    "description", "sequence", "exchange_id", "source", "observer",
    "psnr", "ssim", "image_bytes", "width", "height", "frame_bytes",
    "capacity_bytes", "embedding_ms", "exchange_ms", "decryption_ms",
    "endpoint",
)


def database_path():
    return Path(os.getenv("IOT_STEG_MONITOR_DB", ROOT / "data/monitoring.db"))


@contextmanager
def connect(path):
    db = sqlite3.connect(path, timeout=1.5)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with connect(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                device_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                outcome TEXT NOT NULL,
                description TEXT NOT NULL,
                sequence TEXT,
                exchange_id TEXT,
                source TEXT NOT NULL,
                observer TEXT NOT NULL,
                psnr REAL, ssim REAL, image_bytes INTEGER,
                width INTEGER, height INTEGER, frame_bytes INTEGER,
                capacity_bytes INTEGER, embedding_ms REAL,
                exchange_ms REAL, decryption_ms REAL, endpoint TEXT
            );
            CREATE INDEX IF NOT EXISTS events_source_time ON events(source, timestamp DESC, id DESC);
            CREATE INDEX IF NOT EXISTS events_source_type ON events(source, event_type, id DESC);
            CREATE INDEX IF NOT EXISTS events_telemetry ON events(endpoint, event_type, id DESC)
                WHERE event_type GLOB 'telemetry_*' AND observer = 'gateway';
            CREATE TABLE IF NOT EXISTS telemetry_readings (
                id INTEGER PRIMARY KEY,
                endpoint TEXT NOT NULL,
                device_id TEXT NOT NULL,
                sequence TEXT NOT NULL,
                message_counter INTEGER NOT NULL,
                session_established_ms INTEGER NOT NULL,
                reading_timestamp_ms INTEGER NOT NULL,
                temperature_centi INTEGER NOT NULL,
                humidity_centi INTEGER NOT NULL,
                voltage_mv INTEGER NOT NULL,
                uptime_seconds INTEGER NOT NULL,
                UNIQUE(endpoint, device_id, sequence, message_counter)
            );
            CREATE INDEX IF NOT EXISTS telemetry_endpoint_history ON telemetry_readings(endpoint, id DESC);
            CREATE TABLE IF NOT EXISTS dashboard_settings (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                mode TEXT NOT NULL,
                physical_host TEXT NOT NULL,
                physical_port INTEGER NOT NULL,
                simulated_telemetry INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO dashboard_settings VALUES (1, 'mock', '192.168.4.1', 9000, 0);
        """)
