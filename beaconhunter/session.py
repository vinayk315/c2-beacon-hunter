"""What the dashboard is looking at: one recording that can be replayed, or a folder that is followed live."""

import logging
import random
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .alerts import Target, send_new
from .findings import INTERNAL, Finding, Network
from .hunt import Hunt, name_destinations
from .load import Unreadable
from .rarity import leaves, place
from .records import Traffic
from .report import ADVICE
from .store import Store
from .watch import Watcher

log = logging.getLogger("beaconhunter.session")

STEPS, FEWER_STEPS, MANY_CONNECTIONS = 72, 16, 60_000
POLL, ANALYSE = 5.0, 30.0
MOST_MARKS, MOST_FLOW, MOST_PLACES, MOST_COMPUTERS, MOST_FINDINGS = 2500, 9000, 22, 40, 200


@dataclass
class Step:
    time: float
    hunt: Hunt | None = None


@dataclass
class View:
    """Everything belonging to one recording. A new recording gets a new view, so old work cannot mix in."""

    title: str
    live: bool = False
    state: str = "reading"  # reading, ready or failed
    error: str = ""
    note: str = ""  # shown when the replay reaches the end
    traffic: Traffic = field(default_factory=Traffic)
    internal: tuple[str, ...] = INTERNAL
    steps: list[Step] = field(default_factory=list)
    stop: threading.Event = field(default_factory=threading.Event)


def thin(values: list[Any], most: int) -> list[Any]:
    """Every n-th value, so that the shape stays the same."""
    step = -(-len(values) // most) or 1
    return values[::step]


class Session:
    def __init__(self, store: Store, targets: list[Target] | None = None, internal: tuple[str, ...] = INTERNAL) -> None:
        self.store, self.targets, self.internal = store, targets or [], internal
        self.lock = threading.RLock()
        self.view: View | None = None
        self.version = 0
        self.thread: threading.Thread | None = None

    def begin(self, view: View, work: Callable[[View], None]) -> None:
        with self.lock:
            self.close()
            view.internal = self.internal
            self.view = view
            self.version += 1
            self.thread = threading.Thread(target=self.guard, args=(view, work), daemon=True)
            self.thread.start()

    def guard(self, view: View, work: Callable[[View], None]) -> None:
        try:
            work(view)
        except Unreadable as error:
            self.fail(view, str(error))
        except Exception:
            log.exception("The analysis stopped")
            self.fail(view, "Something went wrong while reading this. The details are in the window where the program runs.")

    def fail(self, view: View, message: str) -> None:
        view.state, view.error = "failed", message
        self.version += 1

    def close(self) -> None:
        with self.lock:
            if self.view:
                self.view.stop.set()
            self.view = None
            self.version += 1

    def open(self, title: str, read: Callable[[], Traffic], note: str = "") -> None:
        def work(view: View) -> None:
            view.traffic = read()
            self.analyse(view)

        self.begin(View(title, note=note), work)

    def analyse(self, view: View) -> None:
        """The whole recording first, so there is an answer at once. Then the steps for the replay."""
        start, end = view.traffic.window()
        count = FEWER_STEPS if len(view.traffic.connections) > MANY_CONNECTIONS else STEPS
        internal = view.internal
        steps = [Step(start + (end - start) * (index + 1) / count) for index in range(count)]
        steps[-1].hunt = Hunt(view.traffic, internal)
        view.steps, view.state = steps, "ready"
        self.version += 1
        for step in steps[:-1]:
            if view.stop.is_set() or view.steps is not steps:
                return
            step.hunt = Hunt(view.traffic.between(start, step.time), internal)
            self.version += 1

    def use_internal(self, ranges: tuple[str, ...]) -> None:
        Network(ranges)  # raises ValueError when a range makes no sense
        with self.lock:
            self.internal = ranges
            view = self.view
            if view is None or view.live or view.state != "ready":
                if view:
                    view.internal = ranges
                return
            view.internal, view.state = ranges, "reading"
            self.version += 1
            threading.Thread(target=self.guard, args=(view, self.analyse), daemon=True).start()

    def follow(self, folder: Path) -> None:
        watcher = Watcher(folder)  # raises Unreadable for a wrong folder before anything is closed

        def work(view: View) -> None:
            due = 0.0
            try:
                while not view.stop.is_set():
                    was_empty = not view.traffic.connections
                    view.traffic = watcher.poll()
                    if time.monotonic() >= due or (was_empty and view.traffic.connections):
                        self.look(view)
                        due = time.monotonic() + ANALYSE
                    view.stop.wait(POLL)
            finally:
                watcher.close()

        self.begin(View(str(folder), live=True), work)

    def look(self, view: View) -> None:
        current = Hunt(view.traffic, view.internal)
        view.steps, view.state = [Step(view.traffic.window()[1], current)], "ready"
        self.version += 1
        send_new(current.result(self.store.trusted()).findings, self.targets, self.store)

    # --- what the page gets -----------------------------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        view = self.view
        if view is None:
            return {"version": self.version, "state": "empty"}
        return {"version": self.version, "state": view.state, "title": view.title, "live": view.live, "error": view.error}

    def data(self) -> dict[str, Any]:
        view, version = self.view, self.version
        if view is None or view.state != "ready" or not view.steps:
            return self.status()
        trusted, decisions = self.store.trusted(), self.store.decisions()
        last = view.steps[-1].hunt
        assert last is not None  # noqa: S101 (the last step is always done first)
        final = last.result(trusted)
        start, end = view.traffic.window()
        tracks: dict[str, Finding] = {}
        steps = []
        for step in view.steps:
            if step.hunt is None:
                continue
            result = step.hunt.result(trusted)
            shown = result.findings[:MOST_FINDINGS]
            for item in shown:
                if item.id not in tracks or tracks[item.id].contacts <= item.contacts:
                    tracks[item.id] = item
            steps.append({"time": step.time, "findings": [self.describe(item, decisions) for item in shown]})
        return {
            **self.status(),
            "version": version,
            "note": view.note,
            "start": start,
            "end": end,
            "ready": len(steps),
            "planned": len(view.steps),
            "connections": len(view.traffic.connections),
            "lookups": len(view.traffic.lookups),
            "unreadable": view.traffic.unreadable,
            "skipped": view.traffic.skipped[:20],
            "computers": final.computers,
            "suggestion": final.suggestion,
            "steps": steps,
            "tracks": {key: self.track(item) for key, item in tracks.items()},
            "shared": [vars(item) for item in final.shared],
            "trusted": [self.describe(item, decisions) | {"why": item.trusted} for item in final.trusted[:MOST_FINDINGS]],
            "rules": [{"place": item.place, "why": item.why, "computer": item.computer} for item in trusted],
            "targets": [target.name.split(":", 1)[0] for target in self.targets],
        }

    def describe(self, item: Finding, decisions: dict[str, str]) -> dict[str, Any]:
        return {
            "id": item.id,
            "kind": item.kind,
            "level": item.level,
            "score": item.score,
            "source": item.source,
            "computer": item.computer,
            "destination": item.destination,
            "addresses": item.addresses[:8],
            "port": item.port,
            "protocol": item.protocol,
            "summary": item.summary,
            "reasons": [vars(reason) for reason in item.reasons],
            "techniques": item.techniques,
            "contacts": item.contacts,
            "interval": item.interval,
            "first": item.first,
            "last": item.last,
            "warning": item.warning,
            "decision": decisions.get(item.id, "new"),
            "advice": ADVICE[item.kind],
        }

    def track(self, item: Finding) -> dict[str, Any]:
        marks = thin(list(zip(item.times, item.sizes, strict=True)), MOST_MARKS)
        gaps = [(round(time, 1), round(time - last, 2)) for last, time in zip(item.times, item.times[1:], strict=False)]
        return {
            "times": [round(time, 1) for time, _ in marks],
            "gaps": thin(gaps, MOST_MARKS),  # measured before thinning, or they would be too long
            "sizes": [size for _, size in marks],
            "lasted": thin(item.lasted, MOST_MARKS),
        }

    def flow(self) -> dict[str, Any]:
        """Contacts for the moving picture: who, where to, and when. A sample when there are very many."""
        view = self.view
        if view is None or view.state != "ready" or not view.steps or view.steps[-1].hunt is None:
            return {"computers": [], "places": [], "marks": []}
        found = view.steps[-1].hunt.result(self.store.trusted()).findings[:30]
        network = Network(view.internal, view.traffic.local)
        named = name_destinations(view.traffic)
        going = [item for item in named.connections if leaves(item, network)]
        suspects = {(item.source, place(item.destination)) for item in found}
        busy = Counter(place(item.name or item.destination) for item in going)
        places = list(dict.fromkeys([place(item.destination) for item in found] + [name for name, _ in busy.most_common()]))
        active = Counter(item.source for item in going)
        computers = list(dict.fromkeys([item.source for item in found] + [name for name, _ in active.most_common()]))
        computers = sorted(computers[:MOST_COMPUTERS], key=lambda address: (named.computers.get(address, "~"), address))
        places = places[:MOST_PLACES]
        row, column = {name: at for at, name in enumerate(computers)}, {name: at for at, name in enumerate(places)}
        marked: list[tuple[float, int, int]] = []
        plain: list[tuple[float, int, int]] = []
        for item in going:
            where = place(item.name or item.destination)
            if item.source in row and where in column:
                mark = (round(item.time, 1), row[item.source], column[where])
                (marked if (item.source, where) in suspects else plain).append(mark)
        for finding in found:
            if finding.kind == "tunnel" and finding.source in row and place(finding.destination) in column:
                ends = row[finding.source], column[place(finding.destination)]
                marked += [(round(time, 1), *ends) for time in thin(finding.times, 400)]
        if len(plain) > MOST_FLOW:
            plain = random.Random(1).sample(plain, MOST_FLOW)
        return {
            "version": self.version,
            "computers": [{"address": name, "name": named.computers.get(name, name)} for name in computers],
            "places": places,
            "marks": sorted(thin(marked, MOST_FLOW) + plain),
        }
