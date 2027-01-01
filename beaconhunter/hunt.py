"""Runs every detector and puts the results in order."""

import ipaddress
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from statistics import median

from .beacons import find_beacons
from .findings import INTERNAL, REPORT_FROM, Finding, Network, times_in_words
from .long_lived import find_long
from .rarity import Popularity, place
from .records import Connection, Traffic
from .trusted import Trusted, check_names, reason_to_trust
from .tunnels import find_tunnels


def name_destinations(traffic: Traffic) -> Traffic:
    """Uses the computer's own DNS lookups to name destinations that did not name themselves."""
    asked: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
    for lookup in sorted(traffic.lookups):
        for answer in lookup.answers:
            asked[lookup.source, answer].append((lookup.time, lookup.query))

    def named(item: Connection) -> Connection:
        if item.name or not (known := asked.get((item.source, item.destination))):
            return item
        at = bisect_right(known, item.time, key=lambda entry: entry[0])
        return item._replace(name=known[max(0, at - 1)][1])

    return replace(traffic, connections=[named(item) for item in traffic.connections])


@dataclass(frozen=True)
class Shared:
    """A steady service that many computers use. One line instead of an alert for each computer."""

    destination: str
    computers: int
    summary: str


@dataclass
class Result:
    findings: list[Finding] = field(default_factory=list)  # most suspicious first
    trusted: list[Finding] = field(default_factory=list)
    shared: list[Shared] = field(default_factory=list)
    computers: int = 0
    suggestion: str = ""  # the range that is probably inside, when no computer was recognised


def used_by_many(finding: Finding) -> bool:
    return any(reason.check == "Rarity" and reason.out_of and not reason.points for reason in finding.reasons)


def group(findings: list[Finding], popularity: Popularity) -> list[Shared]:
    places: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for item in findings:
        places[place(item.destination), item.kind].append(item)
    shared = []
    for (destination, kind), members in places.items():
        count = len({item.source for item in members})
        words = f"Used by {len(popularity.users[destination])} of {popularity.computers} computers. {count} of them "
        if kind == "beacon":
            words += f"checked in steadily, typically every {times_in_words(median(item.interval for item in members))}."
        else:
            words += "kept a connection open for hours."
        shared.append(Shared(destination, count, words))
    return sorted(shared, key=lambda item: (-item.computers, item.destination))


def likely_inside(traffic: Traffic) -> str:
    """The range most connections start in. Some companies and universities use public addresses inside."""
    starts: Counter[str] = Counter()
    for item in traffic.connections:
        try:
            address = ipaddress.ip_address(item.source)
        except ValueError:
            continue
        if not (address.is_unspecified or address.is_link_local or address.is_loopback):
            starts[str(ipaddress.ip_network((address, 16 if address.version == 4 else 48), strict=False))] += 1
    return starts.most_common(1)[0][0] if starts else ""


class Hunt:
    """One run over the traffic. The result can be sorted again when the trusted list changes."""

    def __init__(self, traffic: Traffic, internal: tuple[str, ...] = INTERNAL) -> None:
        network = Network(internal, traffic.local)
        traffic = name_destinations(traffic)
        self.popularity = Popularity(traffic.connections, network)
        found = find_beacons(traffic, network, self.popularity)
        found += find_long(traffic, network, self.popularity)
        found += find_tunnels(traffic, network)
        self.found = sorted((item for item in found if item.score >= REPORT_FROM), key=lambda item: (-item.score, item.first))
        check_names(self.found, traffic)
        self.suggestion = "" if self.popularity.computers or not traffic.connections else likely_inside(traffic)

    def result(self, trusted: list[Trusted] | None = None) -> Result:
        findings, allowed, common = [], [], []
        for item in self.found:
            if why := reason_to_trust(item, trusted or []):
                allowed.append(replace(item, trusted=why))
            elif used_by_many(item):
                common.append(item)
            else:
                findings.append(item)
        return Result(findings, allowed, group(common, self.popularity), self.popularity.computers, self.suggestion)


def hunt(traffic: Traffic, internal: tuple[str, ...] = INTERNAL, trusted: list[Trusted] | None = None) -> Result:
    return Hunt(traffic, internal).result(trusted)
