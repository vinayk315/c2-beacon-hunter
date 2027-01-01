"""The one shape every input is turned into, whether it was a Zeek log or a capture."""

from dataclasses import dataclass, field, replace
from typing import NamedTuple


class Connection(NamedTuple):
    time: float
    source: str
    destination: str
    port: int
    protocol: str
    service: str
    duration: float
    sent: int
    received: int
    name: str  # what the computer called the destination, or ""


class Lookup(NamedTuple):
    time: float
    source: str
    query: str
    kind: str
    answers: tuple[str, ...]


@dataclass
class Traffic:
    connections: list[Connection] = field(default_factory=list)
    lookups: list[Lookup] = field(default_factory=list)
    computers: dict[str, str] = field(default_factory=dict)  # address -> computer name
    unreadable: int = 0
    skipped: list[str] = field(default_factory=list)  # files that could not be read
    local: set[str] = field(default_factory=set)  # addresses that Zeek itself marked as inside

    def add(self, other: "Traffic") -> None:
        self.connections += other.connections
        self.lookups += other.lookups
        self.computers |= other.computers
        self.unreadable += other.unreadable
        self.skipped += other.skipped
        self.local |= other.local

    def window(self) -> tuple[float, float]:
        """First and last moment seen. Connections count until they end."""
        starts = [item.time for item in self.connections] + [item.time for item in self.lookups]
        if not starts:
            return 0.0, 0.0
        return min(starts), max(max(starts), max((item.time + item.duration for item in self.connections), default=0.0))

    def between(self, start: float, end: float) -> "Traffic":
        """What was known at `end`. A connection is logged when it closes, as Zeek does."""
        return replace(
            self,
            connections=[item for item in self.connections if start <= item.time and item.time + item.duration <= end],
            lookups=[item for item in self.lookups if start <= item.time <= end],
        )
