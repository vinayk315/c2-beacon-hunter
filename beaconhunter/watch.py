"""Follows the logs that Zeek is writing right now, and keeps the last day in memory."""

import io
import os
from dataclasses import dataclass, field
from pathlib import Path

from .load import Unreadable
from .records import Connection, Traffic
from .zeek import NotZeek, Reader

KEEP = 24 * 3600.0
MOST_NAMES = 200_000


@dataclass
class Tail:
    path: Path
    reader: Reader
    file: io.BufferedReader | None = None
    rest: bytes = b""

    def lines(self) -> list[str]:
        """Complete new lines since the last call. Starts again when Zeek replaces the file."""
        found: list[bytes] = []
        if self.file is not None:
            found += self.take()  # also picks up the last lines of a file that was moved away
            if self.replaced():
                self.file.close()
                self.file, self.rest = None, b""
        if self.file is None:
            try:
                self.file = self.path.open("rb")
            except OSError:
                return [line.decode("utf-8", "replace") for line in found]
            found += self.take()
        return [line.decode("utf-8", "replace") for line in found]

    def take(self) -> list[bytes]:
        assert self.file is not None  # noqa: S101
        parts = (self.rest + self.file.read()).split(b"\n")
        self.rest = parts.pop()
        return parts

    def replaced(self) -> bool:
        assert self.file is not None  # noqa: S101
        try:
            now, mine = self.path.stat(), os.fstat(self.file.fileno())
        except OSError:
            return True
        return (now.st_ino, now.st_dev) != (mine.st_ino, mine.st_dev) or now.st_size < self.file.tell()


@dataclass
class Watcher:
    folder: Path
    keep: float = KEEP
    traffic: Traffic = field(default_factory=Traffic)
    names: dict[str, str] = field(default_factory=dict)
    tails: dict[Path, Tail] = field(default_factory=dict)
    waiting: list[Connection] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.folder.is_dir():
            raise Unreadable(f"{self.folder} is not a folder.")

    def close(self) -> None:
        for tail in self.tails.values():
            if tail.file:
                tail.file.close()
        self.tails.clear()

    def poll(self) -> Traffic:
        """Reads what is new and returns everything from the last day."""
        for path in self.folder.glob("*.log"):
            self.tails.setdefault(path, Tail(path, Reader(self.names)))
        # A name can arrive just after its connection, so connections wait one round for it.
        ready, self.waiting = self.waiting, []
        for path, tail in self.tails.items():
            try:
                fresh = tail.reader.read(tail.lines())
            except (NotZeek, OSError):
                if path.name not in self.traffic.skipped:
                    self.traffic.skipped.append(path.name)
                continue
            self.waiting += fresh.connections
            fresh.connections = []
            self.traffic.add(fresh)
        self.traffic.connections += [item._replace(name=self.names.pop(item.name, "")) for item in ready]
        while len(self.names) > MOST_NAMES:
            del self.names[next(iter(self.names))]
        self.forget()
        return self.traffic

    def forget(self) -> None:
        newest = self.traffic.window()[1]
        oldest = newest - self.keep
        self.traffic.connections = [item for item in self.traffic.connections if item.time + item.duration >= oldest]
        self.traffic.lookups = [item for item in self.traffic.lookups if item.time >= oldest]
