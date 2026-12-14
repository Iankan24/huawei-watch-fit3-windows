"""
Almacenamiento local SQLite para métricas biométricas, estado del dispositivo y watchfaces.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any


class WatchDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS device_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    battery INTEGER,
                    model TEXT,
                    firmware TEXT,
                    serial TEXT,
                    mac TEXT
                );

                CREATE TABLE IF NOT EXISTS daily_totals (
                    day TEXT PRIMARY KEY,
                    steps INTEGER NOT NULL DEFAULT 0,
                    calories INTEGER NOT NULL DEFAULT 0,
                    distance_m INTEGER NOT NULL DEFAULT 0,
                    heart_rate_last INTEGER,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS minute_samples (
                    ts INTEGER PRIMARY KEY,
                    steps INTEGER,
                    calories INTEGER,
                    distance_m INTEGER,
                    heart_rate INTEGER,
                    spo2 INTEGER,
                    resting_hr INTEGER
                );

                CREATE TABLE IF NOT EXISTS sleep_records (
                    ts INTEGER PRIMARY KEY,
                    sleep_type INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watchfaces (
                    file_name TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    display_name TEXT,
                    type_flags INTEGER NOT NULL,
                    expanded_type INTEGER NOT NULL DEFAULT 0,
                    is_current INTEGER NOT NULL DEFAULT 0,
                    is_factory INTEGER NOT NULL DEFAULT 0,
                    is_editable INTEGER NOT NULL DEFAULT 0,
                    is_photo INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                """
            )

    def save_snapshot(self, battery: int | None, model: str, firmware: str, serial: str, mac: str) -> None:
        ts = int(datetime.now().timestamp())
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO device_snapshots (ts, battery, model, firmware, serial, mac) VALUES (?, ?, ?, ?, ?, ?)",
                (ts, battery, model, firmware, serial, mac),
            )

    def save_daily_totals(self, steps: int, calories: int, distance_m: int, heart_rate_last: int | None) -> None:
        day = datetime.now().strftime("%Y-%m-%d")
        ts = int(datetime.now().timestamp())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO daily_totals (day, steps, calories, distance_m, heart_rate_last, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(day) DO UPDATE SET
                    steps = excluded.steps,
                    calories = excluded.calories,
                    distance_m = excluded.distance_m,
                    heart_rate_last = COALESCE(excluded.heart_rate_last, daily_totals.heart_rate_last),
                    updated_at = excluded.updated_at
                """,
                (day, steps, calories, distance_m, heart_rate_last, ts),
            )

    def upsert_minute_samples(self, samples: list[dict[str, Any]]) -> int:
        if not samples:
            return 0
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO minute_samples (ts, steps, calories, distance_m, heart_rate, spo2, resting_hr)
                VALUES (:ts, :steps, :calories, :distance_m, :heart_rate, :spo2, :resting_hr)
                ON CONFLICT(ts) DO UPDATE SET
                    steps = COALESCE(excluded.steps, minute_samples.steps),
                    calories = COALESCE(excluded.calories, minute_samples.calories),
                    distance_m = COALESCE(excluded.distance_m, minute_samples.distance_m),
                    heart_rate = COALESCE(excluded.heart_rate, minute_samples.heart_rate),
                    spo2 = COALESCE(excluded.spo2, minute_samples.spo2),
                    resting_hr = COALESCE(excluded.resting_hr, minute_samples.resting_hr)
                """,
                samples,
            )
        return len(samples)

    def upsert_sleep_records(self, records: list[dict[str, int]]) -> int:
        if not records:
            return 0
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO sleep_records (ts, sleep_type) VALUES (:ts, :sleep_type)",
                records,
            )
        return len(records)

    def replace_watchfaces(self, watchfaces: list[dict[str, Any]]) -> None:
        ts = int(datetime.now().timestamp())
        with self._connect() as conn:
            conn.execute("DELETE FROM watchfaces")
            conn.executemany(
                """
                INSERT INTO watchfaces (
                    file_name, version, display_name, type_flags, expanded_type,
                    is_current, is_factory, is_editable, is_photo, updated_at
                )
                VALUES (
                    :file_name, :version, :display_name, :type_flags, :expanded_type,
                    :is_current, :is_factory, :is_editable, :is_photo, :updated_at
                )
                """,
                [{**w, "updated_at": ts} for w in watchfaces],
            )

    def get_dashboard_state(self) -> dict[str, Any]:
        day = datetime.now().strftime("%Y-%m-%d")
        with self._connect() as conn:
            snap = conn.execute("SELECT * FROM device_snapshots ORDER BY id DESC LIMIT 1").fetchone()
            daily = conn.execute("SELECT * FROM daily_totals WHERE day = ?", (day,)).fetchone()
            samples = conn.execute(
                "SELECT * FROM minute_samples ORDER BY ts DESC LIMIT 180"
            ).fetchall()
            sleep_rows = conn.execute(
                "SELECT * FROM sleep_records ORDER BY ts DESC LIMIT 120"
            ).fetchall()
            wfs = conn.execute(
                "SELECT * FROM watchfaces ORDER BY is_current DESC, is_factory DESC, file_name ASC"
            ).fetchall()

        samples_list = [dict(r) for r in reversed(samples)]
        latest_hr = next((s["heart_rate"] for s in reversed(samples_list) if s.get("heart_rate") and s["heart_rate"] > 0), None)
        latest_spo2 = next((s["spo2"] for s in reversed(samples_list) if s.get("spo2") and s["spo2"] > 0), None)
        latest_rhr = next((s["resting_hr"] for s in reversed(samples_list) if s.get("resting_hr") and s["resting_hr"] > 0), None)

        return {
            "device": dict(snap) if snap else None,
            "today": dict(daily) if daily else {"day": day, "steps": 0, "calories": 0, "distance_m": 0, "heart_rate_last": None},
            "latest_metrics": {
                "heart_rate": latest_hr,
                "spo2": latest_spo2,
                "resting_hr": latest_rhr,
            },
            "samples": samples_list,
            "sleep": [dict(r) for r in reversed(sleep_rows)],
            "watchfaces": [dict(r) for r in wfs],
        }
