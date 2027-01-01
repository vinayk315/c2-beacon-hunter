"""How many computers use a destination. Shared by every detector."""

import ipaddress
from collections import defaultdict
from functools import lru_cache

from publicsuffixlist import PublicSuffixList

from .findings import Network, Reason, between
from .records import Connection

ENOUGH_COMPUTERS = 5
COMMON_FROM = 0.25  # used by a quarter of the computers

suffixes = PublicSuffixList()


@lru_cache(maxsize=200_000)
def place(destination: str) -> str:
    """Who is behind a destination: the registered domain, or the block of addresses around an address.

    bn4.wns.windows.com and bn5.wns.windows.com are one organisation. On hosts where anyone can rent a name, such as
    cloudfront.net, every customer counts separately, because the list knows those too.
    """
    try:
        address = ipaddress.ip_address(destination)
    except ValueError:
        return suffixes.privatesuffix(destination) or destination
    return str(ipaddress.ip_network((address, 24 if address.version == 4 else 48), strict=False))


def leaves(item: Connection, network: Network) -> bool:
    """A computer inside talks to an address outside. ICMP is left out: most of it is error messages, not contacts."""
    return item.protocol in ("tcp", "udp") and network.is_inside(item.source) and network.is_outside(item.destination)


class Popularity:
    def __init__(self, connections: list[Connection], network: Network) -> None:
        self.users: dict[str, set[str]] = defaultdict(set)
        computers = set()
        for item in connections:
            if leaves(item, network):
                computers.add(item.source)
                self.users[place(item.name or item.destination)].add(item.source)
        self.computers = len(computers)

    def reason(self, destination: str, points: int) -> Reason:
        if self.computers < ENOUGH_COMPUTERS:
            return Reason("Rarity", 0, 0, f"Not checked. Only {self.computers} computers were seen, too few to compare.")
        users, alone = len(self.users[place(destination)]), 1 / self.computers
        part = 1 - between(users / self.computers, alone, max(COMMON_FROM, alone * 2))
        if users <= 1:
            words = "No other computer contacted this organisation."
        else:
            words = f"{users} of {self.computers} computers contacted this organisation."
        return Reason("Rarity", points * part, points, words)
