import contextlib
import gzip
import json
import struct

import dpkt
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from beaconhunter import simulate
from beaconhunter.capture import NotCapture, read_capture, server_name
from beaconhunter.hunt import hunt
from beaconhunter.load import Unreadable, load

HEAD = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
CONN = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\n"
ROW = "1700000000.5\tC1\t10.0.0.5\t50000\t203.0.113.9\t443\ttcp\tssl\t1.5\t230\t100\n"


class TestZeek:
    def read(self, tmp_path, text, name="conn.log"):
        (tmp_path / name).write_text(text, encoding="utf-8")
        return load([tmp_path])

    def test_text_log(self, tmp_path):
        (tmp_path / "ssl.log").write_text(
            HEAD + "#fields\tts\tuid\tid.orig_h\tcipher\tserver_name\n1\tC1\t10.0.0.5\tx\tEvil.Example\n"
        )
        item = self.read(tmp_path, HEAD + CONN + ROW).connections[0]
        assert (item.time, item.source, item.port, item.duration, item.sent, item.name) == (
            1700000000.5, "10.0.0.5", 443, 1.5, 230, "evil.example",
        )  # fmt: skip

    def test_missing_values(self, tmp_path):
        item = self.read(tmp_path, HEAD + CONN + ROW.replace("1.5\t230\t100", "-\t-\t-")).connections[0]
        assert (item.duration, item.sent, item.received, item.name) == (0, 0, 0, "")

    def test_an_extra_column_at_the_end_is_harmless(self, tmp_path):
        """Seen in real logs."""
        found = self.read(tmp_path, HEAD + CONN + ROW.replace("\n", "\t\n"))
        assert len(found.connections) == 1 and not found.unreadable

    def test_marks_of_local_addresses(self, tmp_path):
        head = HEAD + CONN.replace("\tresp_bytes\n", "\tresp_bytes\tlocal_orig\tlocal_resp\n")
        assert self.read(tmp_path, head + ROW.replace("\n", "\tT\tF\n")).local == {"10.0.0.5"}

    def test_something_before_the_first_line(self, tmp_path):
        assert len(self.read(tmp_path, "\ufeff\t" + HEAD + CONN + ROW).connections) == 1

    def test_damaged_lines_are_counted_and_skipped(self, tmp_path):
        found = self.read(tmp_path, HEAD + CONN + ROW + "1700000001\tC2\t10.0\n" + ROW.replace("443", "web") + ROW)
        assert (len(found.connections), found.unreadable) == (2, 2)

    def test_json_with_written_dates(self, tmp_path):
        row = {"ts": "2023-11-14T22:13:20.5Z", "uid": "C1", "id.orig_h": "10.0.0.5", "id.resp_h": "203.0.113.9", "id.resp_p": 443}
        found = self.read(tmp_path, json.dumps(row | {"proto": "tcp"}) + '\n{"broken\n')
        assert found.connections[0].time == 1700000000.5 and found.unreadable == 1
        assert (
            self.read(tmp_path, json.dumps(row | {"ts": "2023-11-14T22:13:20+00:00", "proto": "tcp"})).connections[0].time
            == 1700000000
        )

    def test_gzip_in_dated_folders(self, tmp_path):
        folder = tmp_path / "2023-11-14"
        folder.mkdir()
        with gzip.open(folder / "conn.00:00:00-01:00:00.log.gz".replace(":", "-"), "wt") as file:
            file.write(HEAD + CONN + ROW)
        assert len(load([tmp_path]).connections) == 1

    def test_computer_names_come_from_dhcp(self, tmp_path):
        (tmp_path / "dhcp.log").write_text('{"ts": 1, "assigned_addr": "10.0.0.5", "host_name": "PC-05", "mac": "x"}\n')
        assert self.read(tmp_path, HEAD + CONN + ROW).computers == {"10.0.0.5": "PC-05"}

    def test_dns(self, tmp_path):
        rows = "1\tC1\t10.0.0.5\tWWW.Example.com.\tA\talias.example,203.0.113.9\n"
        found = self.read(tmp_path, HEAD + "#fields\tts\tuid\tid.orig_h\tquery\tqtype_name\tanswers\n" + rows, "dns.log")
        assert found.lookups[0].query == "www.example.com" and found.lookups[0].answers[1] == "203.0.113.9"


@pytest.mark.parametrize("content", [b"", b"hello\nworld\n", b"\x1f\x8bnot gzip", b"\x00" * 100, b"PK\x03\x04", HEAD.encode()])
def test_other_files_get_a_clear_message(tmp_path, content):
    path = tmp_path / "file.log"
    path.write_bytes(content)
    with pytest.raises(Unreadable, match="Zeek|read|connections"):
        load([path])


def test_one_strange_file_does_not_spoil_a_folder(tmp_path):
    (tmp_path / "conn.log").write_text(HEAD + CONN + ROW)
    (tmp_path / "other.log").write_text("something else\n")
    (tmp_path / "broken.log.gz").write_bytes(gzip.compress(b"x" * 9000)[:20])
    found = load([tmp_path])
    assert len(found.connections) == 1 and sorted(found.skipped) == ["broken.log.gz", "other.log"]


def test_a_missing_file(tmp_path):
    with pytest.raises(Unreadable, match="does not exist"):
        load([tmp_path / "nothing"])


@settings(max_examples=150, deadline=None)
@given(
    st.binary(max_size=400),
    st.sampled_from([b"", b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 12 + b"\x01\x00\x00\x00", b"\x0a\x0d\x0d\x0a", b"{"]),
)
def test_damaged_files_never_crash(tmp_path_factory, content, start):
    path = tmp_path_factory.mktemp("fuzz") / "x.log"
    path.write_bytes(start + content)
    with contextlib.suppress(Unreadable):
        load([path])


# --- captures -------------------------------------------------------------------------------------------------------


def hello(name: bytes) -> bytes:
    entry = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    extensions = struct.pack("!HH", 0x0A0A, 0) + struct.pack("!HH", 0, len(entry)) + entry
    body = b"\x03\x03" + b"r" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(extensions)) + extensions
    shake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(shake)) + shake


def packet(source, destination, inner, protocol):
    ip = dpkt.ip.IP(src=bytes(map(int, source.split("."))), dst=bytes(map(int, destination.split("."))), p=protocol, data=inner)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=0x0800, data=ip))


def tcp(source, sport, destination, dport, flags, data=b""):
    return packet(source, destination, dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=data), 6)


SYN, ACK, FIN = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_FIN
ME, THEM = ("10.0.0.5", 50000), ("203.0.113.9", 443)


def conversation(start, ask=b"", reply=b"", client=ME, server=THEM):
    return [
        (start, tcp(*client, *server, SYN)),
        (start + 0.1, tcp(*server, *client, SYN | ACK)),
        (start + 0.2, tcp(*client, *server, ACK, ask)),
        (start + 0.3, tcp(*server, *client, ACK, reply)),
        (start + 0.4, tcp(*client, *server, FIN | ACK)),
        (start + 0.5, tcp(*server, *client, FIN | ACK)),
    ]


def save(path, packets, writer=dpkt.pcap.Writer):
    with path.open("wb") as file:
        out = writer(file)
        for time, data in packets:
            out.writepkt(data, ts=time)
    return path


@pytest.mark.parametrize("writer", [dpkt.pcap.Writer, dpkt.pcapng.Writer])
def test_capture(tmp_path, writer):
    ask = hello(b"evil.example")
    found = load([save(tmp_path / "a.pcap", conversation(1000, ask, b"x" * 77), writer)])
    item = found.connections[0]
    assert (item.source, item.destination, item.port, item.service) == ("10.0.0.5", "203.0.113.9", 443, "ssl")
    assert (item.sent, item.received, item.name) == (len(ask), 77, "evil.example")
    assert item.time == pytest.approx(1000) and item.duration == pytest.approx(0.5)


def test_the_same_port_used_again_is_a_new_connection(tmp_path):
    path = save(tmp_path / "a.pcap", conversation(1000) + conversation(1010) + conversation(1020))
    assert [round(item.time) for item in read_capture(path).connections] == [1000, 1010, 1020]


def test_a_capture_that_starts_in_the_middle(tmp_path):
    found = read_capture(save(tmp_path / "a.pcap", [(1, tcp(*THEM, *ME, ACK, b"abc")), (2, tcp(*ME, *THEM, ACK, b"de"))]))
    item = found.connections[0]
    assert (item.source, item.port, item.sent, item.received) == ("10.0.0.5", 443, 2, 3)


def test_plain_web_requests_are_named():
    assert server_name(b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Evil.Example:8080\r\n\r\n") == "evil.example"
    assert server_name(b"\x16\x03") == "" and server_name(b"") == "" and server_name(hello(b"a.b")) == "a.b"


def test_dns_in_a_capture(tmp_path):
    question = dpkt.dns.DNS(id=7, qd=[dpkt.dns.DNS.Q(name="evil.example", type=dpkt.dns.DNS_A)])
    answer = dpkt.dns.DNS(
        id=7, qr=1, qd=question.qd,
        an=[dpkt.dns.DNS.RR(name="evil.example", type=dpkt.dns.DNS_A, rdata=bytes([203, 0, 113, 9]), ip=bytes([203, 0, 113, 9]))],
    )  # fmt: skip
    out = dpkt.udp.UDP(sport=5353, dport=53, data=bytes(question))
    back = dpkt.udp.UDP(sport=53, dport=5353, data=bytes(answer))
    out.ulen, back.ulen = len(out), len(back)
    packets = [(1, packet("10.0.0.5", "10.0.0.1", out, 17)), (2, packet("10.0.0.1", "10.0.0.5", back, 17))]
    found = read_capture(save(tmp_path / "a.pcap", packets))
    assert [(item.source, item.query, item.kind, item.answers) for item in found.lookups] == [
        ("10.0.0.5", "evil.example", "A", ("203.0.113.9",))
    ]


def test_a_cut_off_capture_keeps_what_came_before(tmp_path):
    path = save(tmp_path / "a.pcap", conversation(1000))
    path.write_bytes(path.read_bytes()[:-9])
    found = read_capture(path)
    assert len(found.connections) == 1


def test_an_unknown_link_type(tmp_path):
    path = tmp_path / "a.pcap"
    with path.open("wb") as file:
        dpkt.pcap.Writer(file, linktype=147).writepkt(b"abc", ts=1)
    with pytest.raises(NotCapture, match="not supported"):
        read_capture(path)


def test_a_beacon_in_a_capture_is_found(tmp_path):
    packets = [item for index in range(40) for item in conversation(1000 + 60 * index, hello(b"evil.example"), b"ok")]
    result = hunt(load([save(tmp_path / "a.pcap", packets)]))
    assert [(item.kind, item.destination) for item in result.findings] == [("beacon", "evil.example")]


# --- the simulator --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("seed", range(5))
def test_every_hidden_attack_is_found_and_nothing_else(tmp_path, seed):
    result = hunt(load([simulate.write(tmp_path, seed)]))
    expected = {(attack.kind, attack.computer, attack.destination) for attack in simulate.ATTACKS}
    assert {(item.kind, item.computer, item.destination) for item in result.findings} == expected | {
        ("beacon", *simulate.LOOKALIKE)
    }


def test_a_day_without_attacks_shows_only_the_printer(tmp_path):
    result = hunt(load([simulate.write(tmp_path, attacks=False)]))
    assert [(item.computer, item.destination) for item in result.findings] == [simulate.LOOKALIKE]


def test_the_simulator_uses_only_reserved_addresses(tmp_path):
    found = load([simulate.write(tmp_path)])
    assert all(item.destination.startswith(("10.20.0.", "198.51.100.", "203.0.113.", "192.0.2.")) for item in found.connections)
    assert all(item.query.endswith(".example") for item in found.lookups)
