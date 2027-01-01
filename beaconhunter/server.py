"""The local web server behind the dashboard.

It can read files on this computer, so it answers this computer only: it listens on 127.0.0.1, checks the Host header
(against DNS rebinding) and wants a token that changes on every start (against requests from other websites).
"""

import contextlib
import logging
import secrets
import shutil
import tempfile
import threading
import webbrowser
from pathlib import Path
from typing import Any

import waitress
from flask import Flask, Response, abort, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from . import __version__, report, simulate
from .load import Unreadable, load
from .records import Traffic
from .session import Session
from .store import DECISIONS
from .trusted import Trusted, clean_place

HERE = Path(__file__).parent
LARGEST = 1024 * 1024 * 1024
POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

DEMO_NOTE = (
    "The four hidden attacks were found. The fifth suspect, PRINTER-1, is harmless: it only checks its ink. "
    "No tool can know that, so a person selects it and chooses Trust it."
)


class Refused(Exception):
    """A request the person can correct. The message is shown on the page."""


def text(body: dict[str, Any], key: str, most: int = 300) -> str:
    value = body.get(key, "")
    if not isinstance(value, str) or len(value) > most:
        raise Refused(f"The value for {key} is not valid.")
    return value.strip()


def create_app(session: Session) -> Flask:
    app = Flask(__name__, template_folder="static", static_folder="static")
    app.config["MAX_CONTENT_LENGTH"] = LARGEST
    app.config["PAGE_TOKEN"] = token = secrets.token_urlsafe(24)

    @app.before_request
    def guard() -> None:
        if (request.host or "").rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
            abort(403)
        if request.method != "GET" and not secrets.compare_digest(request.headers.get("X-Token", "").encode(), token.encode()):
            abort(403)

    @app.after_request
    def headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(Refused)
    def refused(error: Refused) -> tuple[Response, int]:
        return jsonify(error=str(error)), 400

    @app.errorhandler(HTTPException)
    def problem(error: HTTPException) -> tuple[Response, int]:
        words = {403: "This request was refused. Reload the page.", 413: "That file is too large. The limit is 1 GB."}
        code = error.code or 500
        return jsonify(error=words.get(code, error.name)), code

    def body() -> dict[str, Any]:
        value = request.get_json(silent=True)
        if not isinstance(value, dict):
            raise Refused("This request is not valid.")
        return value

    @app.get("/")
    def index() -> str:
        return render_template("index.html", token=token, version=__version__)

    @app.get("/api/status")
    def status() -> Response:
        return jsonify(session.status())

    @app.get("/api/data")
    def data() -> Response:
        return jsonify(session.data())

    @app.get("/api/flow")
    def flow() -> Response:
        return jsonify(session.flow())

    @app.post("/api/demo")
    def demo() -> Response:
        def read() -> Traffic:
            with tempfile.TemporaryDirectory() as folder:
                return load([simulate.write(Path(folder))])

        session.open("Demo: a made-up day in an office", read, DEMO_NOTE)
        return jsonify(ok=True)

    @app.post("/api/open")
    def open_files() -> Response:
        files = [item for item in request.files.getlist("files") if item.filename]
        if not files:
            raise Refused("Choose a capture, or Zeek logs such as conn.log and dns.log.")
        folder = Path(tempfile.mkdtemp(prefix="beaconhunter-"))
        for number, item in enumerate(files):
            item.save(folder / f"{number}.log")  # never the name from the request

        def read() -> Traffic:
            try:
                return load([folder])
            finally:
                shutil.rmtree(folder, ignore_errors=True)

        name = Path(str(files[0].filename).replace("\\", "/")).name[:80]
        session.open(name if len(files) == 1 else f"{name} and {len(files) - 1} more", read)
        return jsonify(ok=True)

    @app.post("/api/watch")
    def watch() -> Response:
        folder = text(body(), "folder", 1000)
        if not folder:
            raise Refused("Enter the folder where Zeek writes its logs.")
        try:
            session.follow(Path(folder).expanduser())
        except (Unreadable, OSError, ValueError) as error:
            raise Refused(str(error)) from error
        return jsonify(ok=True)

    @app.post("/api/close")
    def close() -> Response:
        session.close()
        return jsonify(ok=True)

    @app.post("/api/internal")
    def internal() -> Response:
        ranges = tuple(part for part in text(body(), "ranges", 2000).replace(",", " ").split() if part)
        try:
            if not ranges:
                raise ValueError
            session.use_internal(ranges)
        except ValueError as error:
            raise Refused("Enter address ranges such as 192.168.0.0/16, with spaces between them.") from error
        return jsonify(ok=True)

    @app.post("/api/trust")
    def trust() -> Response:
        value = body()
        try:
            place = clean_place(text(value, "place"))
        except ValueError as error:
            raise Refused(str(error)) from error
        why = text(value, "why", 120)
        if not why:
            raise Refused("Write down why this is trusted. Someone else may have to check it later.")
        session.store.trust(Trusted(place, why, text(value, "computer", 60)))
        session.version += 1
        return jsonify(ok=True)

    @app.post("/api/distrust")
    def distrust() -> Response:
        value = body()
        session.store.stop_trusting(text(value, "place"), text(value, "computer", 60))
        session.version += 1
        return jsonify(ok=True)

    @app.post("/api/decide")
    def decide() -> Response:
        value = body()
        finding, decision = text(value, "finding", 16), text(value, "decision", 20)
        if decision not in DECISIONS or len(finding) != 16:
            raise Refused("This decision is not valid.")
        session.store.decide(finding, decision)
        session.version += 1
        return jsonify(ok=True)

    @app.get("/report")
    def download() -> Response:
        view = session.view
        if view is None or view.state != "ready" or not view.steps or view.steps[-1].hunt is None:
            abort(404)
        result = view.steps[-1].hunt.result(session.store.trusted())
        page = report.write(view.title, view.traffic, result, session.store.decisions())
        response = Response(page, mimetype="text/html")
        response.headers["Content-Disposition"] = 'attachment; filename="beacon-hunt-report.html"'
        return response

    return app


def serve(app: Flask, port: int, open_browser: bool = True) -> None:
    logging.getLogger("waitress").setLevel(logging.ERROR)
    options: dict[str, Any] = {"host": "127.0.0.1", "threads": 8, "ident": None, "max_request_body_size": LARGEST}
    try:
        server = waitress.create_server(app, port=port, **options)
    except OSError:  # the port is taken or not allowed, so the system picks a free one
        server = waitress.create_server(app, port=0, **options)
    url = f"http://127.0.0.1:{server.effective_port}"
    print(f"\n  C2 Beacon Hunter is running at {url}\n  Keep this window open. Close it to stop.\n", flush=True)
    if open_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    with contextlib.suppress(KeyboardInterrupt):
        server.run()
