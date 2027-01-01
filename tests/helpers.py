import random

from beaconhunter.records import Connection, Lookup, Traffic

DAY = 86400.0
INFECTED, ATTACKER = "10.0.0.5", "203.0.113.9"


def crowd(computers=20, seed=1):
    """Enough other computers to judge what is rare."""
    pick = random.Random(seed)
    return [
        Connection(pick.uniform(0, DAY), f"10.0.1.{host}", "198.51.100.1", 443, "tcp", "ssl", 1, 500, 900, "big.example")
        for host in range(1, computers + 1)
        for _ in range(5)
    ]


def contacts(times, size=lambda: 230, source=INFECTED, destination=ATTACKER, port=443, name="", duration=0.2, protocol="tcp"):
    return [
        Connection(time, source, destination, port, protocol, "ssl" if port == 443 else "", duration, size(), 100, name)
        for time in times
    ]


def steps(interval, jitter=0.0, missed=0.0, start=0.0, end=DAY, seed=1):
    pick, time, times = random.Random(seed), start + interval / 2, []
    while time < end:
        if pick.random() >= missed:
            times.append(time)
        time += interval * (1 - pick.uniform(0, jitter))
    return times


def workday(seed=1):
    """When a person uses one website: bursts of clicks between 9 and 17:30."""
    pick, time, times = random.Random(seed), 9 * 3600.0, []
    while time < 17.5 * 3600:
        for _ in range(pick.randint(1, 8)):
            time += pick.expovariate(1 / 20)
            times.append(time)
        time += pick.expovariate(1 / 900)
    return times


def lookups(names, source=INFECTED, kind="A", answers=(), start=0.0, gap=5.0):
    return [Lookup(start + index * gap, source, name, kind, tuple(answers)) for index, name in enumerate(names)]


def traffic(*groups, dns=(), computers=None):
    return Traffic([item for group in groups for item in group], list(dns), computers or {})
