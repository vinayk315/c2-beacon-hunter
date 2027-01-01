"""Remembers what the person decided, and which alerts were already sent. One small SQLite file."""

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .trusted import Trusted

DECISIONS = ("new", "investigating", "confirmed")

SCHEMA = """
CREATE TABLE IF NOT EXISTS trusted (
    place TEXT NOT NULL, computer TEXT NOT NULL DEFAULT '', why TEXT NOT NULL, added REAL NOT NULL,
    PRIMARY KEY (place, computer)
) STRICT;
CREATE TABLE IF NOT EXISTS decisions (finding TEXT PRIMARY KEY, decision TEXT NOT NULL, changed REAL NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS sent (
    finding TEXT NOT NULL, target TEXT NOT NULL, level TEXT NOT NULL, at REAL NOT NULL,
    PRIMARY KEY (finding, target, level)
) STRICT;
"""


class Store:
    def __init__(self, path: Path | str = ":memory:") -> None:
        if isinstance(path, Path):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.executescript(SCHEMA)

    def run(self, sql: str, *values: object) -> list[tuple[Any, ...]]:
        with self.lock:
            return self.db.execute(sql, values).fetchall()

    def close(self) -> None:
        self.db.close()

    def trusted(self) -> list[Trusted]:
        rows = self.run("SELECT place, why, computer FROM trusted ORDER BY added")
        return [Trusted(place, why, computer) for place, why, computer in rows]

    def trust(self, item: Trusted) -> None:
        sql = "INSERT OR REPLACE INTO trusted (place, computer, why, added) VALUES (?, ?, ?, ?)"
        self.run(sql, item.place, item.computer, item.why, time.time())

    def stop_trusting(self, place: str, computer: str) -> None:
        self.run("DELETE FROM trusted WHERE place = ? AND computer = ?", place, computer)

    def decisions(self) -> dict[str, str]:
        return dict(self.run("SELECT finding, decision FROM decisions"))

    def decide(self, finding: str, decision: str) -> None:
        if decision not in DECISIONS:
            raise ValueError("Unknown decision.")
        self.run("INSERT OR REPLACE INTO decisions VALUES (?, ?, ?)", finding, decision, time.time())

    def was_sent(self, finding: str, target: str, level: str) -> bool:
        return bool(self.run("SELECT 1 FROM sent WHERE finding = ? AND target = ? AND level = ?", finding, target, level))

    def mark_sent(self, finding: str, target: str, level: str) -> None:
        self.run("INSERT OR REPLACE INTO sent VALUES (?, ?, ?, ?)", finding, target, level, time.time())
