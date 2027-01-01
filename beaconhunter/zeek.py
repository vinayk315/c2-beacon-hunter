"""Reads the Zeek logs that matter here: conn, dns, ssl, http and dhcp, as text or JSON, plain or gzip."""

import gzip
import io
import json
import zlib
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from .records import Connection, Lookup, Traffic

Row = dict[str, Any]
EMPTY = ("-", "(empty)", "", None)


class NotZeek(ValueError):
    pass


def open_text(path: Path) -> io.TextIOBase:
    with path.open("rb") as file:
        packed = file.read(2) == b"\x1f\x8b"
    if packed:
        return io.TextIOWrapper(gzip.open(path), encoding="utf-8", errors="replace")
    return path.open(encoding="utf-8", errors="replace")


def text(row: Row, key: str) -> str:
    value = row.get(key)
    return "" if value in EMPTY else str(value)


def number(row: Row, key: str) -> float:
    value = row.get(key)
    return 0.0 if value in EMPTY else float(value)


def moment(row: Row) -> float:
    value = row["ts"]
    try:
        return float(value)
    except ValueError:
        text, fraction = str(value), "%S.%f" if "." in str(value) else "%S"
        return datetime.strptime(text, f"%Y-%m-%dT%H:%M:{fraction}%z").timestamp()  # fromisoformat is stricter in Python 3.10


def items(row: Row, key: str) -> tuple[str, ...]:
    value = row.get(key)
    if isinstance(value, list):
        return tuple(str(item) for item in value)
    return () if value in EMPTY else tuple(str(value).split(","))


def kind_of(fields: Iterable[str]) -> str:
    """Zeek files are often renamed, so the columns decide."""
    names = set(fields)
    if {"query", "id.orig_h"} <= names:
        return "dns"
    if {"server_name", "id.orig_h"} <= names or {"cipher", "id.orig_h"} <= names:
        return "ssl"
    if {"uri", "id.orig_h"} <= names or {"method", "host", "id.orig_h"} <= names:
        return "http"
    if {"host_name", "mac"} <= names or "assigned_addr" in names:
        return "dhcp"
    if {"id.orig_h", "id.resp_h", "proto"} <= names:
        return "conn"
    return ""


class Reader:
    """Turns lines into traffic. Keeps the column names, so a growing file can be fed in pieces."""

    def __init__(self, names: dict[str, str] | None = None) -> None:
        self.columns: list[str] = []
        self.separator = "\t"
        self.names = {} if names is None else names  # connection ID -> destination name

    def rows(self, lines: Iterable[str], traffic: Traffic) -> Iterator[Row]:
        for line in lines:
            line = line.rstrip("\r\n")
            if line.lstrip("\ufeff\t ").startswith("#"):
                line = line.lstrip("\ufeff\t ")
                if line.startswith("#separator"):
                    self.separator = line.split(" ", 1)[1].encode().decode("unicode_escape")
                elif line.startswith("#fields"):
                    self.columns = line.split(self.separator)[1:]
            elif line.startswith("{"):
                try:
                    row = json.loads(line)
                except ValueError:
                    traffic.unreadable += 1
                    continue
                yield row
            elif line:
                values = line.split(self.separator)
                if not self.columns:
                    raise NotZeek("This is not a Zeek log: the #fields line is missing.")
                if len(values) < len(self.columns):  # extra columns do happen, and are harmless
                    traffic.unreadable += 1
                    continue
                yield dict(zip(self.columns, values, strict=False))

    def read(self, lines: Iterable[str]) -> Traffic:
        traffic = Traffic()
        for row in self.rows(lines, traffic):
            handle = HANDLERS.get(kind_of(row))
            if handle is None:
                continue
            try:
                handle(row, traffic, self.names)
            except (KeyError, TypeError, ValueError, OverflowError):
                traffic.unreadable += 1
        return traffic


def read_connection(row: Row, traffic: Traffic, names: dict[str, str]) -> None:
    for side, address in (("local_orig", "id.orig_h"), ("local_resp", "id.resp_h")):
        if row.get(side) in ("T", True):
            traffic.local.add(str(row[address]))
    traffic.connections.append(
        Connection(
            moment(row),
            str(row["id.orig_h"]),
            str(row["id.resp_h"]),
            int(number(row, "id.resp_p")),
            text(row, "proto"),
            text(row, "service"),
            max(0.0, number(row, "duration")),
            max(0, int(number(row, "orig_bytes"))),
            max(0, int(number(row, "resp_bytes"))),
            text(row, "uid"),  # replaced by the name once every file has been read
        )
    )


def read_lookup(row: Row, traffic: Traffic, names: dict[str, str]) -> None:
    query = text(row, "query").rstrip(".").lower()
    if query:
        traffic.lookups.append(
            Lookup(moment(row), str(row["id.orig_h"]), query, text(row, "qtype_name") or "A", items(row, "answers"))
        )


def read_name(key: str) -> Callable[[Row, Traffic, dict[str, str]], None]:
    def read(row: Row, traffic: Traffic, names: dict[str, str]) -> None:
        if name := text(row, key):
            names[text(row, "uid")] = name.rstrip(".").lower()

    return read


def read_computer(row: Row, traffic: Traffic, names: dict[str, str]) -> None:
    address = text(row, "assigned_addr") or text(row, "client_addr")
    if address and (name := text(row, "host_name")):
        traffic.computers[address] = name


HANDLERS: dict[str, Callable[[Row, Traffic, dict[str, str]], None]] = {
    "conn": read_connection,
    "dns": read_lookup,
    "ssl": read_name("server_name"),
    "http": read_name("host"),
    "dhcp": read_computer,
}


def with_names(connections: list[Connection], names: dict[str, str]) -> list[Connection]:
    return [item._replace(name=names.get(item.name, "")) for item in connections]


def read_files(paths: Iterable[Path]) -> Traffic:
    traffic, names = Traffic(), {}  # type: tuple[Traffic, dict[str, str]]
    for path in paths:
        try:
            with open_text(path) as file:
                traffic.add(Reader(names).read(file))
        except (NotZeek, OSError, EOFError, zlib.error):  # one strange file must not spoil a whole folder
            traffic.skipped.append(path.name)
    traffic.connections = with_names(traffic.connections, names)
    return traffic
