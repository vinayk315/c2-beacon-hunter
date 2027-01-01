"""Proves that findings reach a real Wazuh. Needs Docker, and downloads about 1 GB the first time.

python tools/wazuh_test.py
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE, NAME = "wazuh/wazuh-manager:4.14.12", "beaconhunter-wazuh-test"
EXPECTED = {("PC-14", "100302"), ("PC-07", "100303"), ("PC-21", "100302"), ("SRV-FILES", "100302"), ("PRINTER-1", "100302")}
LOCALFILE = """
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/beaconhunter/alerts.json</location>
  </localfile>
</ossec_config>
"""


def docker(*arguments: str, text: str | None = None, check: bool = True) -> str:
    result = subprocess.run(["docker", *arguments], input=text, capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(f"docker {arguments[0]} failed: {result.stderr.strip()}")
    return result.stdout


def inside(script: str, text: str | None = None, check: bool = True) -> str:
    return docker("exec", "-i", NAME, "sh", "-c", script, text=text, check=check)


def wait_until_running() -> None:
    for _ in range(240):
        if "wazuh-analysisd is running" in inside("/var/ossec/bin/wazuh-control status", check=False):
            return
        time.sleep(1)
    raise RuntimeError("Wazuh did not start.")


def main() -> int:
    docker("run", "-d", "--name", NAME, IMAGE)
    try:
        wait_until_running()
        rules = "/var/ossec/etc/rules/beaconhunter_rules.xml"
        docker("cp", str(ROOT / "integrations" / "wazuh" / "beaconhunter_rules.xml"), f"{NAME}:{rules}")
        inside("cat >> /var/ossec/etc/ossec.conf", text=LOCALFILE)
        inside(
            f"chown wazuh:wazuh {rules} && chmod 660 {rules} && mkdir -p /var/log/beaconhunter && "
            "touch /var/log/beaconhunter/alerts.json && /var/ossec/bin/wazuh-control restart"
        )
        wait_until_running()
        time.sleep(10)  # the log reader starts last
        with tempfile.TemporaryDirectory() as folder:
            hunter = [sys.executable, "-m", "beaconhunter"]
            subprocess.run([*hunter, "simulate", f"{folder}/day"], check=True, cwd=ROOT)
            alerts = Path(folder) / "alerts.json"
            command = [*hunter, "analyse", f"{folder}/day", "--data", f"{folder}/data", "--alert-file", str(alerts)]
            subprocess.run(command, check=True, cwd=ROOT, stdout=subprocess.DEVNULL)
            inside("cat >> /var/log/beaconhunter/alerts.json", text=alerts.read_text(encoding="utf-8"))
        found: set[tuple[str, str]] = set()
        for _ in range(60):
            lines = inside("cat /var/ossec/logs/alerts/alerts.json", check=False).splitlines()
            raised = [json.loads(line) for line in lines if '"beaconhunter"' in line]
            found = {(item["data"]["beaconhunter"]["computer"], item["rule"]["id"]) for item in raised}
            if found >= EXPECTED:
                for item in raised:
                    rule = item["rule"]
                    print(rule["id"], "level", rule["level"], rule["mitre"]["id"], rule["description"])
                print("PASS  Wazuh raised the right alert for every finding.")
                return 0
            time.sleep(1)
        print(f"FAIL  missing: {EXPECTED - found}")
        print(inside("tail -20 /var/ossec/logs/ossec.log", check=False))
        return 1
    finally:
        docker("rm", "-f", NAME, check=False)


if __name__ == "__main__":
    sys.exit(main())
