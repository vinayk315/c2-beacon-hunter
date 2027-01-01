"""Finds connections that stay open for hours. Remote control tools often keep one line open all day."""

import math
from collections import defaultdict

from .findings import Finding, Network, Reason, between, size_in_words, times_in_words, total
from .rarity import Popularity, leaves
from .records import Connection, Traffic

DURATION, RARITY = 60, 40
SHORTEST, LONGEST = 3600.0, 12 * 3600.0


def find_long(traffic: Traffic, network: Network, popularity: Popularity) -> list[Finding]:
    pairs: dict[tuple[str, str, int, str], list[Connection]] = defaultdict(list)
    for item in traffic.connections:
        if item.duration >= SHORTEST and leaves(item, network):
            pairs[item.source, item.name or item.destination, item.port, item.protocol].append(item)
    findings = []
    for (source, destination, port, protocol), connections in pairs.items():
        longest = max(connections, key=lambda item: item.duration)
        part = between(math.log(longest.duration), math.log(SHORTEST), math.log(LONGEST))
        lasted = times_in_words(longest.duration)
        moved = sum(item.sent + item.received for item in connections)
        reasons = [
            Reason("Duration", DURATION * part, DURATION, f"One connection stayed open for {lasted}."),
            popularity.reason(destination, RARITY),
        ]
        computer = traffic.computers.get(source, source)
        findings.append(
            Finding(
                "long", source, computer, destination, sorted({item.destination for item in connections}), port, protocol,
                total(reasons),
                f"{computer} kept a connection to {destination} open for {lasted} and moved {size_in_words(moved)}.",
                reasons, ["T1071"], min(item.time for item in connections),
                max(item.time + item.duration for item in connections),
                len(connections), 0.0, [item.time for item in connections], [item.sent for item in connections],
                [item.duration for item in connections],
            )
        )  # fmt: skip
    return findings
