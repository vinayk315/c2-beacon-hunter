"""Proves that findings light the right room in a real BreachGrid.

    python tools/breachgrid_test.py path/to/BreachGrid

It needs uv. BreachGrid runs with a temporary database, which is removed afterwards.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PORT = 8496
URL = f"http://localhost:{PORT}"
PASSWORD = "a quiet evening walk"  # noqa: S105 (for the temporary database only)


def main() -> int:
    backend = Path(sys.argv[1]).resolve() / "backend"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        settings = {"BREACHGRID_DATA_DIR": folder, "BREACHGRID_PORT": str(PORT), "BREACHGRID_NEW_PASSWORD": PASSWORD}
        environment = os.environ | settings

        def breachgrid(*arguments: str) -> str:
            command = ["uv", "run", "--locked", "python", "-m", "breachgrid", *arguments]
            return subprocess.run(command, cwd=backend, env=environment, check=True, capture_output=True, text=True).stdout

        breachgrid("setup", "--email", "ci@example.com", "--name", "CI")
        key = re.search(r"bg_\S+", breachgrid("add-source", "--name", "Beacon Hunter"))
        assert key  # noqa: S101
        service = subprocess.Popen(["uv", "run", "--locked", "python", "-m", "breachgrid", "serve"], cwd=backend, env=environment)
        try:
            cookie = ""
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"{URL}/health/ready", timeout=2).close()  # noqa: S310
                    break
                except OSError:
                    time.sleep(0.5)

            def ask(path: str, body: object = None, csrf: str = "") -> dict:  # type: ignore[type-arg]
                nonlocal cookie
                headers = {"Content-Type": "application/json", "Origin": URL, "Cookie": cookie, "X-CSRF-Token": csrf}
                data = None if body is None else json.dumps(body).encode()
                request = urllib.request.Request(URL + "/api/v1" + path, data, headers)  # noqa: S310
                with urllib.request.urlopen(request, timeout=10) as answer:  # noqa: S310
                    cookie = (answer.headers["Set-Cookie"] or cookie).split(";")[0]
                    return json.loads(answer.read() or b"{}")  # type: ignore[no-any-return]

            token = ask("/session", {"email": "ci@example.com", "password": PASSWORD})["csrf_token"]
            ask("/assets", {"hostname": "PC-14", "kind": "workstation"}, token)
            hunter = [sys.executable, "-m", "beaconhunter"]
            subprocess.run([*hunter, "simulate", f"{folder}/day"], check=True, cwd=ROOT)
            command = [*hunter, "analyse", f"{folder}/day", "--data", f"{folder}/hunter", "--breachgrid", URL]
            subprocess.run(command, check=True, cwd=ROOT, env=os.environ | {"BREACHGRID_KEY": key[0]})
            state = ask("/state")
            asset = next(item for item in state["assets"] if item["hostname"] == "PC-14")
            raised = [item for item in state["alerts"] if item["rule"].startswith("beaconhunter-")]
            placed = [item for item in raised if item["asset_id"] == asset["id"]]
            for item in raised:
                print(f"{item['severity']:8} {item['title']}")
            good = len(raised) == 5 and len(placed) == 1 and "cdn-sync.example" in placed[0]["title"]
            print("PASS  BreachGrid has all 5 findings, and PC-14 is the computer behind its own." if good else "FAIL")
            return 0 if good else 1
        finally:
            service.terminate()
            service.wait(20)


if __name__ == "__main__":
    sys.exit(main())
