"""What a detector reports: a score out of 100 and the reasons behind it."""

import hashlib
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache

INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
NEVER_REMOTE = ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/127", "fe80::/10", "ff00::/8")

REPORT_FROM = 60
HIGH_FROM = 85  # steady and rare is not enough, it also has to last


@dataclass(frozen=True)
class Reason:
    check: str
    points: float
    out_of: int
    text: str


@dataclass
class Finding:
    kind: str  # beacon, tunnel or long
    source: str
    computer: str
    destination: str
    addresses: list[str]
    port: int
    protocol: str
    score: int
    summary: str
    reasons: list[Reason]
    techniques: list[str]
    first: float
    last: float
    contacts: int
    interval: float = 0.0
    times: list[float] = field(default_factory=list)
    sizes: list[int] = field(default_factory=list)
    lasted: list[float] = field(default_factory=list)  # seconds, only for long connections
    trusted: str = ""  # why it is trusted, or ""
    warning: str = ""

    @property
    def id(self) -> str:
        key = f"{self.kind}|{self.source}|{self.destination}|{self.port}|{self.protocol}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @property
    def level(self) -> str:
        return "high" if self.score >= HIGH_FROM else "medium"


def total(reasons: list[Reason]) -> int:
    """Checks that could not be made are left out, and the rest is scaled to 100."""
    possible = sum(reason.out_of for reason in reasons)
    return round(100 * sum(reason.points for reason in reasons) / possible) if possible else 0


def between(value: float, zero_at: float, full_at: float) -> float:
    """0 to 1, in a straight line from `zero_at` to `full_at`."""
    return min(1.0, max(0.0, (value - zero_at) / (full_at - zero_at)))


class Network:
    """Knows which addresses are inside the company."""

    def __init__(self, internal: Iterable[str] = INTERNAL, local: Iterable[str] = ()) -> None:
        """`local` holds single addresses that are inside, whatever the ranges say."""
        self.local = frozenset(local)
        self.inside = [ipaddress.ip_network(item, strict=False) for item in internal]
        self.never = [ipaddress.ip_network(item) for item in NEVER_REMOTE]
        self.is_inside = lru_cache(maxsize=None)(self._is_inside)
        self.is_outside = lru_cache(maxsize=None)(self._is_outside)

    def _is_inside(self, address: str) -> bool:
        try:
            value = ipaddress.ip_address(address)
        except ValueError:
            return False
        return address in self.local or any(value in network for network in self.inside)

    def _is_outside(self, address: str) -> bool:
        try:
            value = ipaddress.ip_address(address)
        except ValueError:
            return False
        return address not in self.local and not any(value in network for network in self.inside + self.never)


def times_in_words(seconds: float) -> str:
    """`about` is left to the caller: 300 -> 5 minutes."""
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size * (1 if seconds % size == 0 else 1.5):
            value = seconds / size
            shown = f"{value:.0f}" if value >= 10 or abs(value - round(value)) < 0.05 else f"{value:.1f}"
            return f"{shown} {name}" + ("" if shown == "1" else "s")
    shown = f"{seconds:.0f}" if seconds >= 10 or abs(seconds - round(seconds)) < 0.05 else f"{seconds:.1f}"
    return f"{shown} second" + ("" if shown == "1" else "s")


def size_in_words(size: float) -> str:
    for step, name in ((1e9, "GB"), (1e6, "MB"), (1e3, "kB")):
        if size >= step:
            return f"{size / step:.1f} {name}"
    return f"{size:.0f} bytes"
