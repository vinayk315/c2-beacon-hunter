"""Reads packet captures (pcap and pcapng) and joins the packets into connections."""

import ipaddress
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dpkt

from .records import Connection, Lookup, Traffic

QUIET = {"tcp": 300.0, "udp": 60.0}  # seconds of silence that end a connection, as in Zeek
HELLO_LIMIT = 8192
RECORD_KINDS = {1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


class NotCapture(ValueError):
    pass


@dataclass(slots=True)
class Flow:
    key: tuple[str, int, str, int, str]  # source, its port, destination, its port, protocol
    first: float
    last: float
    sent: int = 0
    received: int = 0
    hello: bytes = b""
    closing: bool = False


def link_layer(kind: int, data: bytes) -> Any:
    """The IP packet inside, whatever the capture was taken on."""
    if kind == dpkt.pcap.DLT_EN10MB:
        layer = dpkt.ethernet.Ethernet(data).data
    elif kind in (dpkt.pcap.DLT_RAW, 12, 14, 228, 229):
        layer = dpkt.ip.IP(data) if data[0] >> 4 == 4 else dpkt.ip6.IP6(data)
    elif kind == dpkt.pcap.DLT_LINUX_SLL:
        layer = dpkt.sll.SLL(data).data
    elif kind == dpkt.pcap.DLT_LINUX_SLL2:
        layer = dpkt.sll2.SLL2(data).data
    elif kind in (dpkt.pcap.DLT_NULL, dpkt.pcap.DLT_LOOP):
        layer = dpkt.loopback.Loopback(data).data
    else:
        raise NotCapture(f"This capture type (link layer {kind}) is not supported.")
    return layer


def server_name(hello: bytes) -> str:
    """The name in a TLS Client Hello, or the Host header of a plain web request."""
    if hello[:1] == b"\x16":
        try:
            return tls_name(hello)
        except (IndexError, struct.error, UnicodeDecodeError):
            return ""
    head = hello.split(b"\r\n\r\n")[0]
    if b" HTTP/1." in head[:HELLO_LIMIT]:
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"host:"):
                return line[5:].strip().decode("ascii", "replace").split(":")[0].lower()
    return ""


def tls_name(data: bytes) -> str:
    if data[5] != 1:
        return ""
    at = 5 + 4 + 2 + 32  # record header, handshake header, version, random
    at += 1 + data[at]
    at += 2 + struct.unpack_from("!H", data, at)[0]
    at += 1 + data[at]
    end = at + 2 + struct.unpack_from("!H", data, at)[0]
    at += 2
    while at + 4 <= end:
        kind, size = struct.unpack_from("!HH", data, at)
        if kind == 0:
            length = struct.unpack_from("!H", data, at + 7)[0]
            return data[at + 9 : at + 9 + length].decode("ascii").lower()
        at += 4 + size
    return ""


class Joiner:
    def __init__(self) -> None:
        self.traffic = Traffic()
        self.open: dict[tuple[str, int, str, int, str], Flow] = {}
        self.questions: dict[tuple[str, int, int], Lookup] = {}

    def packet(self, time: float, layer: Any) -> None:
        if isinstance(layer, dpkt.ip.IP):
            if layer.offset:
                return  # a later fragment has no port numbers
            length = layer.len - layer.hl * 4
        elif isinstance(layer, dpkt.ip6.IP6):
            length = layer.plen - sum(len(header) for header in layer.extension_hdrs.values() if header)
        else:
            return
        inner = layer.data
        if isinstance(inner, dpkt.tcp.TCP):
            protocol, size, flags = "tcp", length - inner.off * 4, inner.flags
        elif isinstance(inner, dpkt.udp.UDP):
            protocol, size, flags = "udp", length - 8, 0
        else:
            return
        source, destination = str(ipaddress.ip_address(layer.src)), str(ipaddress.ip_address(layer.dst))
        if protocol == "udp" and 53 in (inner.sport, inner.dport):
            self.name_lookup(time, source, destination, inner)
        self.count(time, (source, inner.sport, destination, inner.dport, protocol), max(0, size), flags, bytes(inner.data))

    def count(self, time: float, key: tuple[str, int, str, int, str], size: int, flags: int, payload: bytes) -> None:
        source, source_port, destination, port, protocol = key
        back = (destination, port, source, source_port, protocol)
        opening = flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK
        flow, answer = self.open.get(key), False
        if flow is None and (flow := self.open.get(back)) is not None:
            answer = True
        if flow is not None and (time - flow.last > QUIET[protocol] or (opening and flow.closing)):
            self.finish(flow)
            flow, answer = None, False
        if flow is None:
            # Without the opening packet, the side with the well-known port is taken to be the server.
            reply_first = flags & dpkt.tcp.TH_SYN and flags & dpkt.tcp.TH_ACK
            if reply_first or (not opening and source_port < 1024 <= port):
                key, answer = back, True
            flow = self.open[key] = Flow(key, time, time)
        flow.last = max(flow.last, time)
        if answer:
            flow.received += size
        else:
            flow.sent += size
            if protocol == "tcp" and payload and len(flow.hello) < HELLO_LIMIT:
                flow.hello += payload[:HELLO_LIMIT]
        if flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST):
            flow.closing = True

    def finish(self, flow: Flow) -> None:
        self.open.pop(flow.key, None)
        source, _, destination, port, protocol = flow.key
        service = {53: "dns", 80: "http", 123: "ntp", 443: "ssl"}.get(port, "")
        if flow.hello[:1] == b"\x16":
            service = "ssl"
        elif b" HTTP/1." in flow.hello[:HELLO_LIMIT]:
            service = "http"
        self.traffic.connections.append(
            Connection(
                flow.first, source, destination, port, protocol, service, flow.last - flow.first,
                flow.sent, flow.received, server_name(flow.hello),
            )
        )  # fmt: skip

    def name_lookup(self, time: float, source: str, destination: str, inner: Any) -> None:
        message = dpkt.dns.DNS(bytes(inner.data))
        if not message.qd:
            return
        question = message.qd[0]
        kind = RECORD_KINDS.get(question.type, str(question.type))
        if message.qr == dpkt.dns.DNS_Q:
            lookup = Lookup(time, source, question.name.rstrip(".").lower(), kind, ())
            if lookup.query:
                self.questions[source, inner.sport, message.id] = lookup
            return
        asked = self.questions.pop((destination, inner.dport, message.id), None)
        if asked:
            answers = [
                str(ipaddress.ip_address(item.rdata)) for item in message.an if item.type in (dpkt.dns.DNS_A, dpkt.dns.DNS_AAAA)
            ]
            self.traffic.lookups.append(asked._replace(answers=tuple(answers)))

    def done(self) -> Traffic:
        for flow in list(self.open.values()):
            self.finish(flow)
        self.traffic.lookups += self.questions.values()
        self.traffic.connections.sort()
        self.traffic.lookups.sort()
        return self.traffic


def read_capture(path: Path) -> Traffic:
    joiner = Joiner()
    with path.open("rb") as file:
        try:
            reader = dpkt.pcap.UniversalReader(file)
            kind = reader.datalink()
        except (ValueError, dpkt.dpkt.Error, struct.error) as error:
            raise NotCapture("This is not a packet capture (pcap or pcapng).") from error
        packets = iter(reader)
        while True:
            try:
                time, data = next(packets)
            except StopIteration:
                break
            except (ValueError, dpkt.dpkt.Error, struct.error, EOFError):
                joiner.traffic.unreadable += 1  # the file ends in the middle of a packet
                break
            try:
                joiner.packet(float(time), link_layer(kind, data))
            except NotCapture:
                raise
            except Exception:  # damaged packets are normal in captures, and one must never stop the hunt
                joiner.traffic.unreadable += 1
    return joiner.done()
