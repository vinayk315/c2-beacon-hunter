"""The command line. Without a command it starts the dashboard."""

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

from . import __version__, report, simulate
from .alerts import BreachGrid, LogFile, Target, event, send_new
from .findings import INTERNAL, Network
from .hunt import Hunt, Result
from .load import Unreadable, load
from .store import Store
from .trusted import Trusted, clean_place

PORT = 8070


def build() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--internal", metavar="RANGE", action="append", help="a range inside your network; can be repeated")
    shared.add_argument(
        "--data", metavar="FOLDER", type=Path, default=Path("data"), help="where decisions are kept (default: data)"
    )
    sending = argparse.ArgumentParser(add_help=False)
    sending.add_argument("--alert-file", metavar="FILE", type=Path, help="add alerts to this file, for Wazuh")
    sending.add_argument("--breachgrid", metavar="ADDRESS", help="send alerts to BreachGrid; the key comes from BREACHGRID_KEY")

    parser = argparse.ArgumentParser("beaconhunter", description="Finds infected computers by the rhythm of their connections.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", metavar="command")
    page = commands.add_parser("dashboard", parents=[shared, sending], help="start the dashboard (this is the default)")
    page.add_argument("--port", type=int, default=PORT)
    page.add_argument("--no-browser", action="store_true", help="do not open the browser")
    page.add_argument("--watch", metavar="FOLDER", type=Path, help="follow the logs that Zeek writes to this folder")
    once = commands.add_parser("analyse", parents=[shared, sending], help="check recordings and print the result")
    once.add_argument("paths", nargs="+", type=Path, metavar="FILE", help="captures, Zeek logs, or folders of logs")
    once.add_argument("--json", action="store_true", help="print one JSON object for each finding")
    once.add_argument("--report", metavar="FILE", type=Path, help="write a report")
    follow = commands.add_parser("watch", parents=[shared, sending], help="follow a folder without a dashboard")
    follow.add_argument("folder", type=Path)
    trust = commands.add_parser("trust", parents=[shared], help="allow a domain or an address to check in")
    trust.add_argument("place")
    trust.add_argument("--why", required=True)
    trust.add_argument("--computer", default="", help="only for this address")
    made = commands.add_parser("simulate", help="write a made-up day as Zeek logs; nothing is sent")
    made.add_argument("folder", type=Path)
    made.add_argument("--seed", type=int, default=7)
    made.add_argument("--clean", action="store_true", help="leave the attacks out")
    return parser


def targets(options: argparse.Namespace) -> list[Target]:
    found: list[Target] = []
    if options.alert_file:
        found.append(LogFile(options.alert_file))
    if options.breachgrid:
        found.append(BreachGrid(options.breachgrid, os.environ.get("BREACHGRID_KEY", "")))
    return found


def show(result: Result, unreadable: int) -> None:
    for item in result.findings:
        print(f"{item.level.upper():6} {item.score:3}  {item.summary}")
        for reason in item.reasons:
            points = f"{reason.points:.0f}/{reason.out_of}" if reason.out_of else "-"
            print(f"            {reason.check:<16}{points:>6}  {reason.text}")
        if item.warning:
            print(f"            {item.warning}")
    if not result.findings:
        print("Nothing suspicious was found.")
    for entry in result.shared:
        print(f"shared      {entry.destination}: {entry.summary}")
    if result.trusted:
        print(f"trusted     {len(result.trusted)} steady connections are on the trusted list.")
    if unreadable:
        print(f"note        {unreadable} lines or packets could not be read.")
    if result.suggestion:
        print("note        No computers inside your network were recognised.")
        print(f"            If {result.suggestion} is yours, add --internal {result.suggestion}")


def analyse(options: argparse.Namespace, internal: tuple[str, ...], store: Store) -> int:
    sending = targets(options)
    traffic = load(options.paths)
    result = Hunt(traffic, internal).result(store.trusted())
    if options.json:
        for item in result.findings:
            print(json.dumps(event(item)))
    else:
        show(result, traffic.unreadable)
    if options.report:
        title = ", ".join(path.name for path in options.paths)
        options.report.write_text(report.write(title, traffic, result, store.decisions()), encoding="utf-8")
    delivered = send_new(result.findings, sending, store)
    if sending and not options.json:
        print(f"note        {delivered} new alerts were sent.")
    return 0


def watch(options: argparse.Namespace, internal: tuple[str, ...], store: Store) -> int:
    from .session import Session

    session = Session(store, targets(options), internal)
    session.follow(options.folder)
    print(f"Following {options.folder}. Press Ctrl+C to stop.", flush=True)
    seen: set[str] = set()
    try:
        while True:
            time.sleep(2)
            for step in session.data().get("steps", []):
                for item in step["findings"]:
                    if item["id"] not in seen:
                        seen.add(item["id"])
                        print(f"{item['level'].upper():6} {item['score']:3}  {item['summary']}", flush=True)
    except KeyboardInterrupt:
        session.close()
    return 0


def dashboard(options: argparse.Namespace, internal: tuple[str, ...], store: Store) -> int:
    from .server import create_app, serve
    from .session import Session

    session = Session(store, targets(options), internal)
    if options.watch:
        session.follow(options.watch)
    serve(create_app(session), options.port, not options.no_browser)
    return 0


def main(arguments: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    given = sys.argv[1:] if arguments is None else arguments
    parser = build()
    commands = ("dashboard", "analyse", "watch", "trust", "simulate", "-h", "--help", "--version")
    options = parser.parse_args(given if given and given[0] in commands else ["dashboard", *given])
    if options.command == "simulate":
        simulate.write(options.folder, options.seed, not options.clean)
        print(f"Wrote a made-up day to {options.folder}")
        return 0
    internal = tuple(options.internal or INTERNAL)
    try:
        Network(internal)
        store = Store(options.data / "decisions.db")
        try:
            if options.command == "trust":
                place = clean_place(options.place)
                store.trust(Trusted(place, options.why, options.computer))
                print(f"{place} is now trusted.")
                return 0
            return {"analyse": analyse, "watch": watch, "dashboard": dashboard}[options.command](options, internal, store)
        finally:
            store.close()
    except (Unreadable, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
