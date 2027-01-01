"""Places that are allowed to beacon. A trusted finding is never thrown away: it is listed separately."""

import ipaddress
from dataclasses import dataclass

from .findings import Finding
from .records import Traffic


@dataclass(frozen=True)
class Trusted:
    place: str  # a domain (with everything below it), an address, or a range such as 203.0.113.0/24
    why: str
    computer: str = ""  # an address, when only one computer is allowed to

    def covers(self, finding: Finding) -> bool:
        if self.computer and self.computer != finding.source:
            return False
        if finding.destination == self.place or finding.destination.endswith("." + self.place):
            return True
        try:
            network = ipaddress.ip_network(self.place, strict=False)
        except ValueError:
            return False
        return bool(finding.addresses) and all(ipaddress.ip_address(item) in network for item in finding.addresses)


# Kept short on purpose. Each of these is a service that checks in by design and that a customer cannot rent.
# Cloud and CDN domains are left out, because attackers can rent space there.
BUILT_IN = (
    Trusted("windowsupdate.com", "Windows Update"),
    Trusted("update.microsoft.com", "Windows Update"),
    Trusted("msftconnecttest.com", "Windows internet check"),
    Trusted("msftncsi.com", "Windows internet check"),
    Trusted("connectivitycheck.gstatic.com", "Android internet check"),
    Trusted("mtalk.google.com", "Google push messages"),
    Trusted("push.apple.com", "Apple push messages"),
    Trusted("captive.apple.com", "Apple internet check"),
    Trusted("detectportal.firefox.com", "Firefox internet check"),
    Trusted("avqs.mcafee.com", "Antivirus lookups"),
    Trusted("avts.mcafee.com", "Antivirus lookups"),
    Trusted("sophosxl.net", "Antivirus lookups"),
    Trusted("spamhaus.org", "Mail filter lookups"),
)


def clean_place(text: str) -> str:
    """Returns the place in its normal form, or raises ValueError with a message for the person."""
    place = text.strip().lower().rstrip(".")
    try:
        network = ipaddress.ip_network(place, strict=False)
    except ValueError:
        labels = place.split(".")
        valid = len(labels) > 1 and len(place) <= 253
        for label in labels:
            valid = valid and 0 < len(label) <= 63 and label.replace("-", "").replace("_", "").isalnum() and label.isascii()
        if not valid or labels[-1].isdigit():
            raise ValueError("Enter a domain such as example.com, or an address such as 203.0.113.10.") from None
        return place
    if network.prefixlen < (8 if network.version == 4 else 24):
        raise ValueError("That range is too large to trust.")
    return str(network.network_address) if network.num_addresses == 1 else str(network)


def check_names(findings: list[Finding], traffic: Traffic) -> None:
    """A computer can claim any name, so a name that its own DNS answers contradict gets a warning."""
    answers: dict[tuple[str, str], set[str]] = {}
    for item in traffic.lookups:
        if item.answers:
            known = answers.setdefault((item.source, item.query), set())
            for answer in item.answers:
                try:
                    known.add(str(ipaddress.ip_address(answer)))
                except ValueError:
                    continue  # an alias
    for finding in findings:
        known = answers.get((finding.source, finding.destination), set())
        if finding.addresses and known and not known.intersection(finding.addresses):
            finding.warning = f"DNS gave other addresses for {finding.destination}. The name may be faked."


def reason_to_trust(finding: Finding, extra: list[Trusted]) -> str:
    """Why this finding is trusted, or "". A name that may be faked is never trusted."""
    if finding.warning:
        return ""
    return next((item.why for item in (*extra, *BUILT_IN) if item.covers(finding)), "")
