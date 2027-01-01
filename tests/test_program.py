"""Everything around the engine: memory, live folders, alerts, the local server and the command line."""

import http.server
import io
import json
import os
import re
import threading
import time
from dataclasses import replace

import pytest

from beaconhunter import simulate
from beaconhunter.__main__ import main
from beaconhunter.alerts import BreachGrid, LogFile, event, send_new
from beaconhunter.hunt import hunt
from beaconhunter.load import Unreadable, load
from beaconhunter.report import write
from beaconhunter.server import create_app
from beaconhunter.session import Session
from beaconhunter.store import Store
from beaconhunter.trusted import Trusted
from beaconhunter.watch import Watcher

from .helpers import contacts, crowd, steps, traffic
from .test_reading import CONN, HEAD


@pytest.fixture
def finding():
    return hunt(traffic(crowd(), contacts(steps(300)))).findings[0]


@pytest.fixture(scope="module")
def made_up_day(tmp_path_factory):
    return simulate.write(tmp_path_factory.mktemp("day"))


def wait(check, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if value := check():
            return value
        time.sleep(0.05)
    raise AssertionError("This did not happen in time.")


# --- memory -----------------------------------------------------------------------------------------------------------


def test_decisions_survive_a_restart(tmp_path):
    path = tmp_path / "data" / "decisions.db"
    first = Store(path)
    first.trust(Trusted("example.com", "Backup", "10.0.0.5"))
    first.decide("a" * 16, "confirmed")
    first.close()
    second = Store(path)
    assert second.trusted() == [Trusted("example.com", "Backup", "10.0.0.5")]
    assert second.decisions() == {"a" * 16: "confirmed"}
    second.stop_trusting("example.com", "10.0.0.5")
    assert second.trusted() == []
    with pytest.raises(ValueError):
        second.decide("a" * 16, "maybe")
    second.close()


# --- following a folder ------------------------------------------------------------------------------------------------


def row(at, uid="C1", destination="203.0.113.9"):
    return f"{at}\t{uid}\t10.0.0.5\t5\t{destination}\t443\ttcp\tssl\t0.1\t230\t100\n"


def append(path, text):
    with path.open("a") as file:
        file.write(text)


def test_new_lines_are_picked_up_once(tmp_path):
    log = tmp_path / "conn.log"
    append(log, HEAD + CONN + row(1))
    watcher = Watcher(tmp_path)
    watcher.poll()
    assert len(watcher.poll().connections) == 1
    append(log, row(2) + row(3)[:20])  # Zeek is in the middle of a line
    watcher.poll()
    assert len(watcher.poll().connections) == 2
    append(log, row(3)[20:])
    watcher.poll()
    assert [item.time for item in watcher.poll().connections] == [1, 2, 3]
    watcher.close()


def test_names_join_their_connection_while_following(tmp_path):
    append(tmp_path / "conn.log", HEAD + CONN + row(1, "C7"))
    watcher = Watcher(tmp_path)
    watcher.poll()
    append(tmp_path / "ssl.log", HEAD + "#fields\tts\tuid\tid.orig_h\tcipher\tserver_name\n1\tC7\t10.0.0.5\tx\tevil.example\n")
    watcher.poll()
    assert watcher.poll().connections[0].name in ("", "evil.example")
    append(tmp_path / "ssl.log", "2\tC8\t10.0.0.5\tx\tevil.example\n")
    append(tmp_path / "conn.log", row(2, "C8"))
    watcher.poll()
    assert watcher.poll().connections[1].name == "evil.example"
    watcher.close()


@pytest.mark.skipif(os.name == "nt", reason="Windows does not let Zeek move a file that is being read")
def test_a_log_that_zeek_moves_away_loses_nothing(tmp_path):
    log = tmp_path / "conn.log"
    append(log, HEAD + CONN + row(1))
    watcher = Watcher(tmp_path)
    watcher.poll()
    append(log, row(2))
    log.rename(tmp_path / "conn.old")
    append(log, HEAD + CONN + row(3))
    watcher.poll()
    assert [item.time for item in watcher.poll().connections] == [1, 2, 3]
    watcher.close()


def test_a_log_that_is_emptied_starts_again(tmp_path):
    log = tmp_path / "conn.log"
    log.write_text(HEAD + CONN + row(1) + row(2))
    watcher = Watcher(tmp_path)
    watcher.poll()
    log.write_text(HEAD + CONN + row(3))
    watcher.poll()
    assert [item.time for item in watcher.poll().connections] == [1, 2, 3]
    watcher.close()


def test_only_the_last_day_is_kept(tmp_path):
    append(tmp_path / "conn.log", HEAD + CONN + row(1) + row(100_000))
    watcher = Watcher(tmp_path)
    watcher.poll()
    assert [item.time for item in watcher.poll().connections] == [100_000]
    watcher.close()
    with pytest.raises(Unreadable):
        Watcher(tmp_path / "missing")


def test_following_finds_an_attack_and_sends_it_once(tmp_path, made_up_day, monkeypatch):
    monkeypatch.setattr("beaconhunter.session.POLL", 0.05)
    monkeypatch.setattr("beaconhunter.session.ANALYSE", 0.2)
    out = tmp_path / "alerts.json"
    session = Session(Store(), [LogFile(out)])
    session.follow(made_up_day)
    wait(lambda: out.exists() and len(out.read_text().splitlines()) == 5)
    time.sleep(0.8)  # several more rounds
    found = [json.loads(line)["beaconhunter"] for line in out.read_text().splitlines()]
    assert {item["computer"] for item in found} == {"PC-14", "PC-07", "PC-21", "SRV-FILES", "PRINTER-1"}
    assert len(found) == 5
    assert session.data()["live"] is True
    session.close()
    session.thread.join(5)


# --- alerts -------------------------------------------------------------------------------------------------------------


def test_an_alert_is_sent_again_only_when_it_gets_worse(tmp_path, finding):
    out, store = LogFile(tmp_path / "a" / "alerts.json"), Store()
    milder = replace(finding, score=70)
    assert [send_new([item], [out], store) for item in (milder, milder, finding, finding, milder)] == [1, 0, 1, 0, 0]
    lines = [json.loads(line) for line in out.path.read_text().splitlines()]
    assert [line["beaconhunter"]["level"] for line in lines] == ["medium", "high"]
    assert lines[0] == event(milder)


class Receiver(http.server.BaseHTTPRequestHandler):
    answers: list = []
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.seen.append((self.path, self.headers["Authorization"], body))
        code = self.answers.pop(0) if self.answers else 201
        self.send_response(code)
        if code == 302:
            self.send_header("Location", "http://127.0.0.1:1/stolen")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


@pytest.fixture
def receiver(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda _: None)
    Receiver.answers, Receiver.seen = [], []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_breachgrid_gets_the_evidence(receiver, finding):
    store = Store()
    assert send_new([finding], [BreachGrid(receiver, "key")], store) == 1
    path, key, body = Receiver.seen[0]
    assert (path, key) == ("/api/v1/ingest/alerts", "Bearer key")
    assert body["severity"] == "high" and body["technique"] == "T1071.001" and len(body["evidence"]["reasons"]) == 4


def test_a_busy_server_is_tried_again(receiver, finding):
    Receiver.answers = [503, 429]
    assert send_new([finding], [BreachGrid(receiver, "key")], Store()) == 1
    assert len(Receiver.seen) == 3


@pytest.mark.parametrize("code", [401, 422, 302])
def test_a_refused_alert_is_not_marked_as_sent(receiver, finding, code, caplog):
    Receiver.answers = [code]
    store, target = Store(), BreachGrid(receiver, "key")
    assert send_new([finding], [target], store) == 0
    assert "not delivered" in caplog.text and "key" not in caplog.text.replace("breachgrid", "")
    assert send_new([finding], [target], store) == 1


@pytest.mark.parametrize("address", ["http://breachgrid.example.com", "ftp://localhost", "localhost:8400", ""])
def test_the_key_never_travels_unprotected(address):
    with pytest.raises(ValueError):
        BreachGrid(address, "key")
    with pytest.raises(ValueError, match="BREACHGRID_KEY"):
        BreachGrid("https://breachgrid.example.com", "")


# --- the server ---------------------------------------------------------------------------------------------------------


@pytest.fixture
def page():
    session = Session(Store())
    app = create_app(session)
    client = app.test_client()
    client.environ_base["HTTP_X_TOKEN"] = app.config["PAGE_TOKEN"]
    client.environ_base["HTTP_HOST"] = "127.0.0.1:8070"
    yield client
    session.close()
    if session.thread:
        session.thread.join(20)


def ready(client):
    def check():
        data = client.get("/api/data").json
        assert data["state"] != "failed", data
        return data if data["state"] == "ready" and data["ready"] == data["planned"] else None

    return wait(check, 60)


def test_the_demo(page):
    assert page.get("/api/data").json["state"] == "empty"
    assert page.post("/api/demo", json={}).status_code == 200
    data = ready(page)
    assert {item["computer"] for item in data["steps"][-1]["findings"]} == {"PC-14", "PC-07", "PC-21", "SRV-FILES", "PRINTER-1"}
    assert data["steps"][0]["findings"] == []  # suspects appear as the day goes on
    assert len(data["shared"]) == 2
    flow = page.get("/api/flow").json
    assert len(flow["computers"]) == 27 and len(flow["marks"]) > 5000


def test_waiting_times_are_right_when_there_are_very_many(monkeypatch):
    monkeypatch.setattr("beaconhunter.session.MOST_MARKS", 50)
    found = hunt(traffic(crowd(), contacts(steps(300)))).findings[0]
    track = Session(Store()).track(found)
    assert len(track["times"]) <= 50 and {gap for _, gap in track["gaps"]} == {300.0}


def test_trusting_and_deciding(page, made_up_day):
    page.post("/api/demo", json={})
    data = ready(page)
    printer = next(item for item in data["steps"][-1]["findings"] if item["computer"] == "PRINTER-1")
    rule = {"place": printer["destination"], "why": "Checks its ink", "computer": printer["source"]}
    assert page.post("/api/trust", json=rule).status_code == 200
    data = page.get("/api/data").json
    assert "PRINTER-1" not in {item["computer"] for item in data["steps"][-1]["findings"]}
    assert data["trusted"][0]["why"] == "Checks its ink"
    page.post("/api/distrust", json=rule)
    page.post("/api/decide", json={"finding": printer["id"], "decision": "investigating"})
    found = {item["computer"]: item["decision"] for item in page.get("/api/data").json["steps"][-1]["findings"]}
    assert found["PRINTER-1"] == "investigating"
    report = page.get("/report")
    assert "attachment" in report.headers["Content-Disposition"] and "Being investigated" in report.text


def test_opening_files(page, made_up_day):
    files = [(io.BytesIO((made_up_day / name).read_bytes()), f"../../{name}") for name in ("conn.log", "dns.log")]
    assert page.post("/api/open", data={"files": files}).status_code == 200
    assert ready(page)["title"] == "conn.log and 1 more"
    page.post("/api/open", data={"files": [(io.BytesIO(b"nonsense"), "x.bin")]})
    status = wait(lambda: (answer := page.get("/api/status").json)["state"] == "failed" and answer)
    assert "No connections were found" in status["error"]
    assert page.get("/report").status_code == 404


def test_saying_which_network_is_yours(page):
    lines = "".join(row(at).replace("10.0.0.5", "147.32.84.165") for at in steps(300))
    page.post("/api/open", data={"files": [(io.BytesIO((HEAD + CONN + lines).encode()), "conn.log")]})
    data = ready(page)
    assert data["suggestion"] == "147.32.0.0/16" and not data["steps"][-1]["findings"]
    assert page.post("/api/internal", json={"ranges": data["suggestion"]}).status_code == 200
    data = wait(lambda: (answer := page.get("/api/data").json).get("computers") and answer)
    assert data["steps"][-1]["findings"][0]["source"] == "147.32.84.165"


@pytest.mark.parametrize("path, body", [
    ("/api/trust", {"place": "com", "why": "x"}), ("/api/trust", {"place": "example.com", "why": " "}),
    ("/api/trust", {"place": 5, "why": "x"}), ("/api/watch", {"folder": "/no/such/folder"}), ("/api/watch", {}),
    ("/api/internal", {"ranges": "everything"}), ("/api/internal", {"ranges": ""}), ("/api/open", {}),
    ("/api/decide", {"finding": "x", "decision": "new"}), ("/api/decide", ["no"]),
])  # fmt: skip
def test_mistakes_get_an_explanation(page, path, body):
    answer = page.post(path, json=body)
    assert answer.status_code == 400 and len(answer.json["error"]) > 10


def test_other_websites_cannot_use_it(page):
    for headers in ({"X-Token": "wrong"}, {"Host": "evil.example"}, {"X-Token": "é"}):
        assert page.post("/api/demo", json={}, headers=headers).status_code == 403
    assert page.get("/", headers={"Host": "evil.example:8070"}).status_code == 403
    answer = page.get("/")
    policy = answer.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "unsafe" not in policy and "frame-ancestors 'none'" in policy
    assert not re.search(r"<script(?! src)|\sstyle=|\son\w+=", answer.text)


# --- the report and the command line --------------------------------------------------------------------------------------


def test_names_from_a_recording_cannot_add_code_to_the_report():
    bad = '<img src=x onerror="alert(1)">'
    data = traffic(crowd(), contacts(steps(300), name=bad), computers={"10.0.0.5": bad})
    page = write(bad, data, hunt(data), {})
    assert "<img" not in page and "&lt;img" in page


def test_an_empty_report():
    assert "Nothing suspicious" in write("x", traffic(crowd()), hunt(traffic(crowd())), {})


def test_the_command_line(tmp_path, capsys):
    day, data = str(tmp_path / "day"), ["--data", str(tmp_path / "data")]
    assert main(["simulate", day]) == 0
    capsys.readouterr()
    assert main(["analyse", day, *data, "--report", str(tmp_path / "r.html"), "--alert-file", str(tmp_path / "a.json")]) == 0
    printed = capsys.readouterr().out
    assert "PC-14 contacted cdn-sync.example" in printed and "5 new alerts were sent" in printed
    assert "PC-14" in (tmp_path / "r.html").read_text(encoding="utf-8")
    assert main(["trust", "ink-status.example", "--why", "Printer", *data]) == 0
    capsys.readouterr()
    assert main(["analyse", day, *data, "--json"]) == 0
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(lines) == 4


@pytest.mark.parametrize("arguments", [
    ["analyse", "missing.pcap"], ["trust", "com", "--why", "x"], ["analyse", ".", "--internal", "nonsense"],
])  # fmt: skip
def test_the_command_line_explains_mistakes(tmp_path, capsys, arguments):
    assert main([*arguments, "--data", str(tmp_path)]) == 2
    assert capsys.readouterr().err.startswith("Error: ")


def test_loading_the_same_day_twice_is_stable(made_up_day):
    assert hunt(load([made_up_day])) == hunt(load([made_up_day]))
