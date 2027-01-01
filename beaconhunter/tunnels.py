"""Finds data hidden in name lookups: many different, long, random-looking names under one domain."""

import math
from collections import defaultdict

from .findings import Finding, Network, Reason, between, total
from .rarity import place
from .records import Lookup, Traffic

NAMES, LENGTH, RANDOM, KIND = 35, 25, 25, 15
FEWEST_NAMES = 30
UNUSUAL = {"TXT", "NULL", "CNAME", "MX", "SRV", "KEY", "PRIVATE"}
LOCAL = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain")
WORD_PAIRS = {
    "th", "he", "in", "er", "an", "re", "nd", "at", "on", "nt", "ha", "es", "st", "en", "ed", "to", "it", "ou", "ea",
    "hi", "is", "or", "ti", "as", "te", "et", "ng", "of", "al", "de", "se", "le", "sa", "si", "ar", "ve", "ra", "ld",
    "ur", "ro", "ri", "io", "ic", "ne", "me", "co", "li", "ll", "be", "ma", "ca", "la", "ta", "el", "ce",
}  # fmt: skip


def split(query: str) -> tuple[str, str]:
    """a.b.example.co.uk -> (a.b, example.co.uk)"""
    domain = place(query)
    return query[: -len(domain) - 1], domain


def readable(names: list[str]) -> float:
    """The share of neighbouring characters that often stand together in real words.

    Counting how evenly characters are used does not work here: long English text and hex data both score about 4 bits.
    """
    pairs = [left + right for name in names for left, right in zip(name, name[1:], strict=False) if (left + right).isalnum()]
    return sum(pair in WORD_PAIRS for pair in pairs) / len(pairs) if pairs else 0.0


def find_tunnels(traffic: Traffic, network: Network) -> list[Finding]:
    groups: dict[tuple[str, str], list[tuple[Lookup, str]]] = defaultdict(list)
    for item in traffic.lookups:
        if not item.query.endswith(LOCAL) and network.is_inside(item.source):
            below, domain = split(item.query)
            if below:
                groups[item.source, domain].append((item, below))
    findings = []
    for (source, domain), lookups in groups.items():
        names = {below for _, below in lookups}
        if len(names) < FEWEST_NAMES:
            continue
        length = sum(map(len, names)) / len(names)
        words = readable(sorted(names, key=lambda name: (-len(name), name))[:200])
        unusual = sum(item.kind in UNUSUAL for item, _ in lookups) / len(lookups)
        reasons = [
            Reason(
                "Different names", NAMES * between(math.log(len(names)), math.log(FEWEST_NAMES), math.log(500)), NAMES,
                f"Looked up {len(names)} different names under one domain.",
            ),
            Reason("Long names", LENGTH * between(length, 12, 40), LENGTH, f"The names average {length:.0f} characters."),
            Reason(
                "Random letters", RANDOM * between(words, 0.35, 0.12), RANDOM,
                "The names look like encoded data." if words < 0.2 else "The names are partly readable.",
            ),
            Reason(
                "Record type", KIND * between(unusual, 0, 0.5), KIND,
                f"{100 * unusual:.0f}% asked for record types that carry extra data, such as TXT.",
            ),
        ]  # fmt: skip
        computer = traffic.computers.get(source, source)
        times = sorted(item.time for item, _ in lookups)
        carried = sum(map(len, names))
        findings.append(
            Finding(
                "tunnel", source, computer, domain, [], 53, "udp", total(reasons),
                f"{computer} looked up {len(names)} different names under {domain}, enough to carry about {carried} characters.",
                reasons, ["T1071.004"], times[0], times[-1], len(times), 0.0, times, [len(item.query) for item, _ in lookups],
            )
        )  # fmt: skip
    return findings
