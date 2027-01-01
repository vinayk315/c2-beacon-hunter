"""Hands findings to other tools: a log file that Wazuh reads, and BreachGrid."""

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from .findings import Finding
from .store import Store

log = logging.getLogger("beaconhunter.alerts")
NAMES = {"beacon": "Steady check-ins", "tunnel": "Data hidden in name lookups", "long": "Connection open for hours"}
LOCAL = ("localhost", "127.0.0.1", "::1")


def moment(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")


def event(finding: Finding) -> dict[str, Any]:
    return {
        "timestamp": moment(finding.last),
        "beaconhunter": {
            "id": finding.id,
            "kind": finding.kind,
            "score": finding.score,
            "level": finding.level,
            "computer": finding.computer,
            "source": finding.source,
            "destination": finding.destination,
            "port": finding.port,
            "contacts": finding.contacts,
            "first": moment(finding.first),
            "last": moment(finding.last),
            "technique": finding.techniques[0],
            "summary": finding.summary,
            "warning": finding.warning,
        },
    }


class Target(Protocol):
    name: str

    def send(self, finding: Finding) -> None: ...


class LogFile:
    """One JSON object on each line. The rules for Wazuh are in integrations/wazuh."""

    def __init__(self, path: Path) -> None:
        self.name, self.path = f"file:{path.resolve()}", path

    def send(self, finding: Finding) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(event(finding)) + "\n")


class StayHere(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the key to another server, so none is followed."""

    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


class BreachGrid:
    def __init__(self, address: str, key: str) -> None:
        parts = urllib.parse.urlsplit(address)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("The BreachGrid address must look like https://breachgrid.example.com")
        if parts.scheme == "http" and parts.hostname not in LOCAL:
            raise ValueError("Use https for BreachGrid on another computer, or the key could be read on the way.")
        if not key:
            raise ValueError("Set BREACHGRID_KEY to the key that `breachgrid add-source` printed.")
        self.name, self.key = f"breachgrid:{parts.netloc}", key
        self.url = address.rstrip("/") + "/api/v1/ingest/alerts"
        self.opener = urllib.request.build_opener(StayHere)

    def send(self, finding: Finding) -> None:
        body = {
            "external_id": f"{finding.id}-{finding.level}",
            "host": finding.computer[:253],
            "rule": f"beaconhunter-{finding.kind}",
            "title": f"{NAMES[finding.kind]}: {finding.destination}"[:200],
            "severity": finding.level,
            "technique": finding.techniques[0],
            "occurred_at": moment(finding.last),
            "evidence": {
                "score": finding.score,
                "summary": finding.summary,
                "address": finding.source,
                "port": finding.port,
                "reasons": [reason.text for reason in finding.reasons],
            },
        }
        headers = {"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"}
        request = urllib.request.Request(self.url, json.dumps(body).encode(), headers)  # noqa: S310 (checked above)
        for attempt in range(3):
            try:
                with self.opener.open(request, timeout=10):
                    return
            except urllib.error.HTTPError as error:
                error.close()
                if error.code not in (429, 500, 502, 503) or attempt == 2:
                    raise
            except OSError:
                if attempt == 2:
                    raise
            time.sleep(2**attempt)


def send_new(findings: Iterable[Finding], targets: Iterable[Target], store: Store) -> int:
    """Sends each finding once, and once more if it gets more serious. Returns how many were delivered."""
    delivered = 0
    for target in targets:
        for finding in findings:
            if store.was_sent(finding.id, target.name, finding.level):
                continue
            try:
                target.send(finding)
            except (OSError, ValueError) as error:  # it is tried again on the next round
                log.warning("An alert was not delivered to %s: %s", target.name, error)
                break
            store.mark_sent(finding.id, target.name, finding.level)
            delivered += 1
    return delivered
