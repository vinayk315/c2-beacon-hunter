"""Runs the engine on public recordings and checks that the published results still hold.

    python tools/evaluate.py [folder to keep the recordings in]

It needs git and about 60 MB. The recordings belong to their authors and are not part of this repository.
"""

import csv
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from beaconhunter.hunt import hunt
from beaconhunter.load import load
from beaconhunter.records import Connection, Traffic

RITA = ("rita", "https://github.com/activecm/rita", "test_data")
SLIPS = ("slips", "https://github.com/stratosphereips/StratosphereLinuxIPS", "dataset")
COMMITS = {"rita": "409f18ef9b674e86602812ed76bbc82a3ce88e7a", "slips": "b5061a961b8348353070e168e8ea3c9101961f4b"}

# name, recording, what must be found as (computer, destination), and the largest number of alerts
CASES: tuple[tuple[str, str, set[tuple[str, str]], int], ...] = (
    ("Lab network for 24 hours, with a DNS tunnel (dnscat2) and a beacon", "rita/test_data/dnscat2-ja3-strobe-agent",
     {("192.168.88.2", "r-1x.com"), ("10.55.100.111", "165.227.216.194")}, 10),
    ("Windows 7 infected with Remcos RAT", "slips/dataset/test18-malicious-ctu-sme-11-win", {("NWin3", "66.63.168.35")}, 1),
    ("Test beacon, every 2.2 seconds", "slips/dataset/test-cc/test-cc-capture-1.pcap", {("147.32.80.37", "testing.com")}, 1),
    ("Test beacon, 22 contacts with random delay", "slips/dataset/test-cc/test-cc-capture-2.pcap",
     {("147.32.80.37", "testing.com")}, 1),
    ("One device for 24 hours, called malicious without a reason", "slips/dataset/test2-malicious.binetflow", set(), 0),
    ("A cloud server for 3 days, nothing known to be wrong", "rita/test_data/missing_host", set(), 1),
)  # fmt: skip


def fetch(folder: Path, name: str, address: str, part: str) -> None:
    target = folder / name
    if (target / part).exists():
        return
    git = ["git", "-c", "gc.auto=0", "-C", str(target)]
    target.mkdir(parents=True, exist_ok=True)
    wanted = sorted({case[1].split("/", 1)[1] for case in CASES if case[1].startswith(name)})
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "fetch", "-q", "--depth", "1", "--filter=blob:none", address, COMMITS[name]], check=True)
    subprocess.run([*git, "checkout", "-q", "FETCH_HEAD", "--", *wanted], check=True)


def read_argus(path: Path) -> Traffic:
    """The flow format of the Czech Technical University."""
    traffic = Traffic()
    with path.open(encoding="utf-8") as file:
        for row in csv.DictReader(file):
            start = datetime.strptime(row["StartTime"], "%Y/%m/%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
            sent, port = int(row["SrcBytes"] or 0), int(row["Dport"] or "0", 0)
            both = int(row["TotBytes"])
            item = (start, row["SrcAddr"], row["DstAddr"], port, row["Proto"], "", float(row["Dur"]), sent, both - sent, "")
            traffic.connections.append(Connection(*item))
    return traffic


def main() -> int:
    failed = False
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(sys.argv[1] if len(sys.argv) > 1 else temporary)
        for source in (RITA, SLIPS):
            fetch(folder, *source)
        for name, place, expected, most in CASES:
            path = folder / place
            traffic = read_argus(path) if path.suffix == ".binetflow" else load([path])
            start = time.perf_counter()
            result = hunt(traffic)
            if result.suggestion:
                result = hunt(traffic, (result.suggestion,))
            took = time.perf_counter() - start
            found = {(item.computer, item.destination) for item in result.findings}
            good = expected <= found and len(result.findings) <= most
            failed |= not good
            first, last = traffic.window()
            size = (
                f"{len(traffic.connections):,} connections, {len(traffic.lookups):,} lookups, {(last - first) / 3600:.1f} hours"
            )
            score = f"{len(expected & found)} of {len(expected)} known attacks found, {len(result.findings)} alerts, {took:.1f} s"
            print(f"{'PASS' if good else 'FAIL'}  {name}\n      {size}\n      {score}")
            for item in result.findings:
                print(f"      {item.score:3}  {item.summary}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
