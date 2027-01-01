# C2 Beacon Hunter

[![checks](https://github.com/vinayk315/c2-beacon-hunter/actions/workflows/checks.yml/badge.svg)](https://github.com/vinayk315/c2-beacon-hunter/actions/workflows/checks.yml)
[![wazuh](https://github.com/vinayk315/c2-beacon-hunter/actions/workflows/wazuh.yml/badge.svg)](https://github.com/vinayk315/c2-beacon-hunter/actions/workflows/wazuh.yml)

**Finds infected computers by the steady rhythm of malware calling home.**

![A day in an office is replayed: dots are connections, and suspects turn red with their heartbeat below](docs/images/replay.gif)

Malware inside a company has to ask its owner for orders, so it contacts a command and control (C2) server again and again. The
traffic is encrypted and cannot be read, but its **timing, size and rarity** give it away. This tool measures them, scores every
suspect from 0 to 100, and says why in plain words:

> PC-14 contacted cdn-sync.example 193 times in 14 hours, every 4.5 minutes, give or take 16 seconds.

## Install and start

You need [Python](https://www.python.org/downloads/) 3.10 or newer.

**Windows:** choose **Code**, then **Download ZIP**. Extract it, then double-click **`Start Beacon Hunter.bat`**. The first start
takes about a minute. The page then opens in your browser.

**Linux and macOS:**

```
git clone https://github.com/vinayk315/c2-beacon-hunter.git
cd c2-beacon-hunter
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m beaconhunter
```

## Try it safely

Choose **Play the demo day**. It makes up a working day for 27 computers, with four hidden attacks and one harmless printer that looks
just like an attack. The attacks are only lines in a text file. Nothing is sent to your network, and there is no malware in this project.

![A suspect with its score, the evidence, the waiting times and the next steps](docs/images/suspect.png)

## Use it on real traffic

> [!WARNING]
> **Record traffic only on networks you own or have permission to monitor.** Doing this without permission is illegal in many countries.

| You have | Do this |
|---|---|
| A capture from Wireshark (`.pcap`, `.pcapng`) | **Choose files** on the start page, or drop the file on it |
| Logs from [Zeek](https://zeek.org): `conn.log`, and if possible `dns.log`, `ssl.log`, `http.log` and `dhcp.log` | Choose them all together |
| A Zeek sensor that is running | **Follow Zeek live**, and give the folder with the current logs |

A rhythm needs at least 12 contacts, so an hour is enough for fast beacons. A full day is much better.

## What it finds

| Finding | Evidence | MITRE ATT&CK |
|---|---|---|
| Steady check-ins | Timing 35 points, rarity 25, size 20, persistence 20 | [T1071](https://attack.mitre.org/techniques/T1071/), [T1571](https://attack.mitre.org/techniques/T1571/) |
| Data hidden in name lookups | Many different, long, random-looking names under one domain | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| Connection open for hours | Duration and rarity | [T1071](https://attack.mitre.org/techniques/T1071/) |

Services that many computers use, such as Windows Update, are listed separately and do not raise alerts.
[How it works](docs/HOW-IT-WORKS.md) explains every measure.

## Does it work?

Tested on public recordings that other people made and labelled. GitHub repeats this test for every change.

| Recording | Connections | Known attacks found | Alerts in total |
|---|---|---|---|
| Lab network for 24 hours, with a DNS tunnel and a beacon | 455,536 | 2 of 2 | 10 |
| Windows 7 infected with Remcos RAT | 768 | 1 of 1 | 1 |
| Two test beacons | 560 | 2 of 2 | 2 |
| A cloud server for 3 days, nothing known to be wrong | 106,050 | none to find | 1 |

The first version **missed two of these**. [Results](docs/RESULTS.md) says which, why, and what is still missed.

## Send alerts to other tools

| Tool | How |
|---|---|
| [Wazuh](integrations/wazuh/README.md) | `--alert-file alerts.json`, with ready-made rules |
| [BreachGrid](https://github.com/vinayk315/BreachGrid) | `--breachgrid https://your-server`, with the key in the variable `BREACHGRID_KEY` |

Each finding is sent once, and once more if it becomes more serious. Alerts are sent while following Zeek and by `analyse`, never by the
demo.

## Command line

```
python -m beaconhunter analyse capture.pcap --report report.html
python -m beaconhunter watch /opt/zeek/logs/current --alert-file alerts.json
python -m beaconhunter trust ink-status.example --why "Printer checks its ink"
python -m beaconhunter simulate made-up-day
```

`--internal 203.0.113.0/24` names your own range, if your network uses public addresses. `--help` lists everything.

## Limits

- A score is a reason to look, not proof. Harmless software can score 100.
- Missed: fewer than 12 contacts, and beacons that call once an hour with very random delays.
- Malware that hides behind a service everyone uses is listed as shared, not as an alert. So is malware on a quarter or more of all computers.
- A Zeek connection that is still open is not in the logs yet, so it is found when it closes.
- It detects and does not block. The largest day it was tested with has 455,536 connections, which took under 20 seconds.

## Tests

```
python -m pip install -r requirements-dev.txt
python -m pytest
```

GitHub runs the tests on Windows and Linux, checks the page in a real browser, and sends findings to a real Wazuh and a real BreachGrid.

## Licence

No licence has been chosen yet, so all rights are reserved by the owner. The Archivo font is under the
[SIL Open Font License](beaconhunter/static/archivo-licence.txt).
