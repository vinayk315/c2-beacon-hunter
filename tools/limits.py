"""Measures where detection starts to fail, with artificial traffic. The results are in docs/RESULTS.md.

python tools/limits.py
"""

import random
import sys
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from beaconhunter.hunt import hunt
from beaconhunter.records import Connection, Traffic

DAY, pick = 86400.0, random.Random(1)


def crowd() -> list[Connection]:
    return [
        Connection(pick.uniform(0, DAY), f"10.0.1.{host}", "198.51.100.1", 443, "tcp", "ssl", 1, 500, 900, "big.example")
        for host in range(1, 21)
        for _ in range(5)
    ]


def share(times: Callable[[], list[float]], size: Callable[[], int], runs: int = 200) -> str:
    found = 0
    for _ in range(runs):
        suspect = [Connection(at, "10.0.0.5", "203.0.113.9", 443, "tcp", "ssl", 0.2, size(), 100, "") for at in times()]
        found += bool(hunt(Traffic(crowd() + suspect)).findings)
    return f"{100 * found / runs:.0f}%"


def beacon(interval: float, delay: float, missed: float = 0.0) -> list[float]:
    time, times = pick.uniform(0, interval), []
    while time < DAY:
        if pick.random() >= missed:
            times.append(time)
        time += interval * (1 - pick.uniform(0, delay))
    return times


def person() -> list[float]:
    """Bursts of clicks on one website during a working day."""
    time, times = pick.uniform(8, 10) * 3600, []
    while time < 17.5 * 3600:
        for _ in range(pick.randint(1, 8)):
            time += pick.expovariate(1 / 20)
            times.append(time)
        time += pick.expovariate(1 / 900)
    return times


def main() -> None:
    delays = (0.0, 0.2, 0.4, 0.5, 0.6, 0.8, 0.95)
    print("Found when the random part of the waiting time is  " + "  ".join(f"{100 * delay:4.0f}%" for delay in delays))
    for interval, name in ((60.0, "1 minute"), (300.0, "5 minutes"), (3600.0, "1 hour")):
        cells = [share(lambda i=interval, d=delay: beacon(i, d), lambda: 230) for delay in delays]  # type: ignore[misc]
        print(f"  calls about every {name:<30}  " + "  ".join(f"{cell:>5}" for cell in cells))
    print("Found when half of the calls are missing:          ", share(lambda: beacon(300, 0.2, 0.5), lambda: 230))
    print("Found when every call has a different size:        ", share(lambda: beacon(300, 0.2), lambda: pick.randint(200, 4000)))
    mixed = lambda: int(pick.lognormvariate(7, 0.8))  # noqa: E731
    print("False alarms for a person on a site of their own:  ", share(person, mixed, 1000))


if __name__ == "__main__":
    main()
