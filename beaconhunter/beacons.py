"""Finds steady check-ins: the same computer contacting the same place, at a regular pace, for a long time.

Every measure is built on medians. A few missed check-ins, or a few large downloads, do not hide the rhythm.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from statistics import median

from .findings import Finding, Network, Reason, between, size_in_words, times_in_words, total
from .rarity import Popularity, leaves
from .records import Connection, Traffic

TIMING, RARITY, SIZE, PERSISTENCE = 35, 25, 20, 20
FEWEST_CONTACTS = 12
COVERS = 0.2  # a rhythm has to explain at least this much of the time, or it is only the gap between quick retries
FASTEST = 0.25  # seconds; malware that is refused can retry twice a second, but anything quicker is a transfer
STEADY, IRREGULAR = 0.05, 0.40  # typical deviation as a share of the interval: full points, no points
SAME_SIZE, MIXED_SIZE = 0.02, 0.30
LEAST_TIMING = 0.5  # without half of the timing points it is not a beacon, whatever the rest says
LONG_ENOUGH = 12 * 3600
EVEN, UNEVEN = 0.10, 0.50  # the same idea for the number of contacts in each part of the day
PARTS, PACE_NEEDS, FEWEST_IN_PART = 24, 6 * 3600, 5
PACE_WORTH = 0.8  # an even pace is good evidence, but weaker than a fixed interval
SLOTS = 48
BURSTS = (0.1, 0.5, 2.0, 10.0, 60.0)  # seconds; one check-in can open several connections


@dataclass
class Pair:
    connections: list[Connection] = field(default_factory=list)


@dataclass(frozen=True)
class Rhythm:
    starts: list[float]
    sizes: list[int]
    interval: float
    deviation: float

    @property
    def spread(self) -> float:
        return self.deviation / self.interval


def typical(values: list[float]) -> tuple[float, float]:
    """The median, and the median distance from it."""
    middle = median(values)
    return middle, median(abs(value - middle) for value in values)


def find_rhythm(times: list[float], sizes: list[int]) -> Rhythm | None:
    """The steadiest reading of the contacts, treating quick bursts as one check-in."""
    best = None
    for quiet in BURSTS:
        starts, sums, last = [times[0]], [0], times[0]
        for time, size in zip(times, sizes, strict=True):
            if time - last > quiet:
                starts.append(time)
                sums.append(0)
            sums[-1] += size
            last = time
        if len(starts) < FEWEST_CONTACTS:
            break
        interval, deviation = typical([after - before for before, after in zip(starts, starts[1:], strict=False)])
        # Joining random contacts makes their gaps look more even, so the pace must be far slower than the joining.
        if interval < FASTEST or (quiet > BURSTS[0] and interval < 5 * quiet):
            continue
        if interval * (len(starts) - 1) < COVERS * (starts[-1] - starts[0]):
            continue
        found = Rhythm(starts, sums, interval, deviation)
        if best is None or timing(found).points > timing(best).points:
            best = found
    return best


def pace(rhythm: Rhythm) -> tuple[float, float]:
    """How even the number of contacts is through the day, from 0 to 1, and the contacts in an hour.

    Malware can make its waiting time random. It still keeps the same pace day and night, and people do not.
    """
    first, lasted = rhythm.starts[0], rhythm.starts[-1] - rhythm.starts[0]
    if lasted < PACE_NEEDS or len(rhythm.starts) < PARTS * FEWEST_IN_PART:
        return 0.0, 0.0
    counts = [0.0] * PARTS
    for time in rhythm.starts:
        counts[min(PARTS - 1, int((time - first) / lasted * PARTS))] += 1
    middle, deviation = typical(counts)
    return (1 - between(deviation / middle, EVEN, UNEVEN) if middle else 0.0), len(rhythm.starts) / lasted * 3600


def timing(rhythm: Rhythm) -> Reason:
    part = 1 - between(rhythm.spread, STEADY, IRREGULAR)
    evenness, hourly = pace(rhythm)
    if part < PACE_WORTH * evenness:
        words = f"No fixed interval, but the same pace all day: about {hourly:.0f} contacts every hour."
        return Reason("Timing", TIMING * PACE_WORTH * evenness, TIMING, words)
    words = f"Every {times_in_words(rhythm.interval)}"
    words += f", give or take {times_in_words(rhythm.deviation)}." if rhythm.deviation >= 0.5 else ", almost to the second."
    return Reason("Timing", TIMING * part, TIMING, words)


def size(rhythm: Rhythm) -> Reason:
    middle, deviation = typical([float(value) for value in rhythm.sizes])
    if middle == 0:
        return Reason("Size", SIZE, SIZE, "No data was sent. The other side may be switched off.")
    part = 1 - between(deviation / middle, SAME_SIZE, MIXED_SIZE)
    words = f"Usually sends {size_in_words(middle)}"
    words += f", give or take {size_in_words(deviation)}." if deviation >= 1 else ", the same every time."
    return Reason("Size", SIZE * part, SIZE, words)


def persistence(rhythm: Rhythm, window: float) -> Reason:
    first, last = rhythm.starts[0], rhythm.starts[-1]
    lasted = last - first
    slot = max(lasted / SLOTS, 3 * rhythm.interval)
    slots = max(1, round(lasted / slot))
    used = len({min(slots - 1, int((time - first) / slot)) for time in rhythm.starts})
    part = used / slots * min(1.0, lasted / max(1.0, min(window, LONG_ENOUGH)))
    words = f"Went on for {times_in_words(lasted)}"
    words += " without a break." if used == slots else f", active {100 * used / slots:.0f}% of that time."
    return Reason("Persistence", PERSISTENCE * part, PERSISTENCE, words)


def techniques(connection: Connection) -> list[str]:
    if connection.service in ("http", "ssl") or connection.port in (80, 443):
        usual = {"http": (80, 8080), "ssl": (443, 8443)}.get(connection.service, (80, 443))
        return ["T1071.001"] + ([] if connection.port in usual else ["T1571"])
    return ["T1071"]


def is_time_sync(connections: list[Connection]) -> bool:
    """Clock checks are regular by design. Real ones carry exactly 48 bytes (or a few signed multiples)."""
    return all(item.protocol == "udp" and item.port == 123 and item.sent % 48 == 0 for item in connections)


def find_beacons(traffic: Traffic, network: Network, popularity: Popularity) -> list[Finding]:
    pairs: dict[tuple[str, str, int, str], list[Connection]] = defaultdict(list)
    for item in traffic.connections:
        if item.port != 53 and leaves(item, network):
            pairs[item.source, item.name or item.destination, item.port, item.protocol].append(item)
    start, end = traffic.window()
    findings = []
    for (source, destination, port, protocol), connections in pairs.items():
        if len(connections) < FEWEST_CONTACTS or is_time_sync(connections):
            continue
        connections.sort(key=lambda item: item.time)
        rhythm = find_rhythm([item.time for item in connections], [item.sent for item in connections])
        if rhythm is None:
            continue
        when = timing(rhythm)
        if when.points < LEAST_TIMING * TIMING:
            continue
        reasons = [when, popularity.reason(destination, RARITY), size(rhythm), persistence(rhythm, end - start)]
        computer = traffic.computers.get(source, source)
        lasted = times_in_words(rhythm.starts[-1] - rhythm.starts[0])
        findings.append(
            Finding(
                "beacon", source, computer, destination, sorted({item.destination for item in connections}), port, protocol,
                total(reasons),
                f"{computer} contacted {destination} {len(rhythm.starts)} times in {lasted}, "
                f"{when.text[0].lower()}{when.text[1:]}",
                reasons, techniques(connections[0]), rhythm.starts[0], rhythm.starts[-1], len(rhythm.starts),
                rhythm.interval, rhythm.starts, rhythm.sizes,
            )
        )  # fmt: skip
    return findings
