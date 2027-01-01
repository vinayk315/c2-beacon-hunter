"""Writes a made-up working day of an office as Zeek logs. Nothing is sent: these are only lines in text files.

Every outside address and name is from the ranges reserved for examples (RFC 5737 and RFC 2606).
"""

import json
import math
import random
from base64 import b32encode
from dataclasses import dataclass
from pathlib import Path

DAY = 86400
START = 1767225600.0  # 1 January 2026, 00:00 UTC
RESOLVER = "10.20.0.2"
PEOPLE = [f"10.20.0.{number}" for number in range(11, 35)]
COMPUTERS = {address: f"PC-{index:02d}" for index, address in enumerate(PEOPLE, 1)} | {
    "10.20.0.50": "SRV-FILES",
    "10.20.0.51": "SRV-MAIL",
    "10.20.0.60": "PRINTER-1",
}
SITE_NAMES = (
    "news", "mail", "search", "video", "maps", "shop", "wiki", "forum", "music", "bank", "travel", "weather",
    "code", "docs", "photos", "recipes", "sport", "jobs", "radio", "games", "cinema", "school", "health", "city",
)  # fmt: skip
SITES = {f"{name}.example": f"198.51.100.{index}" for index, name in enumerate(SITE_NAMES, 10)}


@dataclass(frozen=True)
class Attack:
    """What was hidden in the day, so that a test can check what was found."""

    kind: str
    computer: str
    destination: str
    story: str


ATTACKS = (
    Attack("beacon", "PC-14", "cdn-sync.example", "checks in every 5 minutes, with 20% random delay"),
    Attack("beacon", "SRV-FILES", "203.0.113.77", "checks in once an hour, with 30% random delay, without a name"),
    Attack("tunnel", "PC-07", "telemetry-relay.example", "sends a stolen file out inside name lookups"),
    Attack("long", "PC-21", "192.0.2.140", "keeps a remote control line open for 7 hours"),
)
LOOKALIKE = ("PRINTER-1", "ink-status.example")  # harmless, but only a person can know that


class Day:
    def __init__(self, seed: int) -> None:
        self.random = random.Random(seed)
        self.conn: list[dict[str, object]] = []
        self.dns: list[dict[str, object]] = []
        self.ssl: list[dict[str, object]] = []

    def lookup(self, time: float, source: str, name: str, answer: str = "", kind: str = "A") -> None:
        row: dict[str, object] = {"ts": time, "uid": self.uid(), "id.orig_h": source, "id.orig_p": 50000, "id.resp_h": RESOLVER}
        row |= {"id.resp_p": 53, "proto": "udp", "query": name, "qtype_name": kind, "rcode_name": "NOERROR"}
        self.dns.append(row | ({"answers": [answer]} if answer else {}))

    def uid(self) -> str:
        return f"C{self.random.getrandbits(64):016x}"

    def connect(
        self, time: float, source: str, address: str, sent: int, received: int, duration: float,
        port: int = 443, name: str = "", protocol: str = "tcp", service: str = "ssl",
    ) -> None:  # fmt: skip
        uid = self.uid()
        ends = {"id.orig_h": source, "id.orig_p": self.random.randint(49152, 65535), "id.resp_h": address, "id.resp_p": port}
        self.conn.append(
            {"ts": time, "uid": uid, **ends, "proto": protocol, "service": service, "duration": round(duration, 6),
             "orig_bytes": sent, "resp_bytes": received, "conn_state": "SF"}
        )  # fmt: skip
        if name:
            self.ssl.append({"ts": time, "uid": uid, **ends, "version": "TLSv13", "server_name": name})

    def visit(self, time: float, source: str, name: str, address: str, sent: int, received: int, duration: float) -> None:
        self.lookup(time - 0.05, source, name, address)
        self.connect(time, source, address, sent, received, duration, name=name)

    def browsing(self, source: str) -> None:
        """People arrive, read in bursts, have lunch and go home."""
        arrive, leave = self.random.gauss(8.8, 0.5) * 3600, self.random.gauss(17.5, 0.7) * 3600
        favourites = self.random.sample(sorted(SITES), 9)
        time = arrive
        while time < leave:
            time += self.random.expovariate(1 / 420)
            if 12.3 * 3600 < time < 13 * 3600 and self.random.random() < 0.8:
                continue
            name = self.random.choice(favourites)
            for _ in range(self.random.randint(1, 9)):
                time += self.random.expovariate(1 / 6)
                sent = int(self.random.lognormvariate(7, 0.9))
                received = int(self.random.lognormvariate(10, 1.6))
                self.visit(START + time, source, name, SITES[name], sent, received, self.random.uniform(0.1, 40))

    def every(self, source: str, interval: float, delay: float, begin: float = 0, end: float = DAY) -> list[float]:
        """Check-in times. `delay` is the largest random part, as a share of the interval."""
        times, time = [], begin + self.random.uniform(0, interval)
        while time < end:
            times.append(START + time)
            time += interval * (1 - self.random.uniform(0, delay))
        return times

    def background(self) -> None:
        """Healthy software that also keeps a rhythm."""
        for source in COMPUTERS:
            for time in self.every(source, 1024, 0.01):
                self.connect(time, source, "198.51.100.200", 48, 48, 0.02, 123, "", "udp", "ntp")
            for time in self.every(source, 3600, 0.1):
                self.visit(time, source, "updates.os-vendor.example", "198.51.100.201", 910, 5200, 0.6)
        for source in PEOPLE:
            self.browsing(source)
            for time in self.every(source, 300, 0.05, 8.5 * 3600, 18 * 3600):
                self.visit(time, source, "mail.example", SITES["mail.example"], self.random.randint(600, 900), 2100, 0.4)
            start = self.random.uniform(8, 9) * 3600
            self.visit(START + start, source, "push.chat.example", "198.51.100.202", 9000, 42000, 8 * 3600)
            for _ in range(self.random.randint(20, 80)):  # antivirus: odd names, harmless, used by everyone
                name = f"{self.random.getrandbits(48):012x}.av-vendor.example"
                self.lookup(START + self.random.uniform(8, 18) * 3600, source, name, "198.51.100.203")
        for time in self.every("10.20.0.60", 900, 0.02):
            self.visit(time, "10.20.0.60", LOOKALIKE[1], "198.51.100.204", 412, 180, 0.3)

    def attacks(self) -> None:
        by_name = {name: address for address, name in COMPUTERS.items()}
        for time in self.every(by_name["PC-14"], 300, 0.2, 9.6 * 3600):
            sent, received = self.random.randint(228, 236), 160
            if self.random.random() < 0.02:
                received = self.random.randint(20_000, 400_000)  # now and then it does get an order
            self.visit(time, by_name["PC-14"], ATTACKS[0].destination, "203.0.113.50", sent, received, 0.3)
        for time in self.every(by_name["SRV-FILES"], 3600, 0.3):
            self.connect(time, by_name["SRV-FILES"], ATTACKS[1].destination, 310, 120, 0.2, 8443)
        time = 14.2 * 3600
        for _ in range(900):
            time += self.random.expovariate(1 / 4)
            data = b32encode(self.random.randbytes(30)).decode().lower().rstrip("=")
            self.lookup(START + time, by_name["PC-07"], f"{data}.{ATTACKS[2].destination}", kind="TXT")
        self.connect(
            START + 10.4 * 3600, by_name["PC-21"], ATTACKS[3].destination, 2_400_000, 9_100_000, 7 * 3600, 4444, service=""
        )


def write(folder: Path, seed: int = 7, attacks: bool = True) -> Path:
    """Writes the logs and returns the folder."""
    day = Day(seed)
    day.background()
    if attacks:
        day.attacks()
    folder.mkdir(parents=True, exist_ok=True)
    dhcp = [
        {"ts": START, "client_addr": address, "assigned_addr": address, "host_name": name, "mac": f"02:00:00:00:00:{index:02x}"}
        for index, (address, name) in enumerate(COMPUTERS.items(), 1)
    ]
    logs = {"conn": day.conn, "dns": day.dns, "ssl": day.ssl, "dhcp": dhcp}
    for name, rows in logs.items():
        # Zeek writes a connection down when it ends.
        rows.sort(key=lambda row: float(str(row["ts"])) + float(str(row.get("duration", 0))))
        with (folder / f"{name}.log").open("w", encoding="utf-8", newline="\n") as file:
            file.writelines(json.dumps(row) + "\n" for row in rows if not math.isnan(float(str(row["ts"]))))
    return folder
