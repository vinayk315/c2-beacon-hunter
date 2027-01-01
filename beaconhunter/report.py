"""A report to hand over: one HTML file without scripts or outside links, which prints well."""

from datetime import datetime, timezone
from html import escape

from . import __version__
from .alerts import NAMES
from .findings import Finding
from .hunt import Result
from .records import Traffic

STYLE = """
@page{size:A4;margin:16mm}*{box-sizing:border-box}
body{font:11pt/1.5 "Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color:#1c2b4a;max-width:190mm;margin:10mm auto;padding:0 6mm}
h1{font-size:24pt;line-height:1.15;margin:0 0 2mm}h2{font-size:15pt;margin:10mm 0 2mm}h3{font-size:12.5pt;margin:0}
h2,h3{break-after:avoid}p{margin:0 0 3mm}table{border-collapse:collapse;width:100%;margin:2mm 0 4mm;font-size:10pt}
th,td{text-align:left;vertical-align:top;padding:1.6mm 4mm 1.6mm 0;border-bottom:.3mm solid #d8dde8}th{font-weight:600}
.item{break-inside:avoid;border-top:.6mm solid #1c2b4a;padding-top:3mm;margin-top:7mm}
.top{display:flex;justify-content:space-between;gap:6mm;align-items:baseline}.score{font-weight:700;white-space:nowrap}
.high{color:#b0102c}.medium{color:#8a4b00}svg{width:100%;height:15mm;background:#fff6f5;margin:2mm 0}.n{white-space:nowrap}
.facts{font-size:9.5pt;color:#5a6783}.warn{color:#8a4b00;font-weight:600}footer{margin-top:10mm;font-size:9pt;color:#5a6783}
@media print{body{margin:0;padding:0;max-width:none}}
"""

ADVICE = {
    "beacon": (
        "Find the program that makes the connection, for example with netstat -b or your endpoint tool.",
        "Ask the owner of the computer, and look up the destination. New or unknown domains are suspicious.",
        "If it is malware, take the computer off the network, keep it switched on, and start incident response.",
        "Search the logs for other computers that contact the same place.",
    ),
    "tunnel": (
        "Look at a few of the names. Long random text under one domain is how data is smuggled out.",
        "Find the program that asks for them. DNS tunnels are used by attackers, and by some VPN and antivirus products.",
        "If nobody can explain it, block the domain on the DNS server and take the computer off the network.",
        "Work out what could have been copied: estimate it from the number and length of the names.",
    ),
    "long": (
        "Find the program that keeps the connection open. Chat, VPN and remote support tools do this for good reasons.",
        "Check whether remote support is allowed on this computer, and who is on the other side.",
        "If nobody can explain it, close the connection, take the computer off the network and start incident response.",
    ),
}


STATES = {"new": "Not looked at yet", "investigating": "Being investigated", "confirmed": "Confirmed as malicious"}


def clock(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).strftime("%d %b %Y, %H:%M")


def strip(finding: Finding, start: float, end: float) -> str:
    """The contacts on a time line. The same picture as on the dashboard."""
    width, highest = max(1.0, end - start), max(finding.sizes, default=0) or 1
    spots: dict[int, float] = {}
    for time, size in zip(finding.times, finding.sizes, strict=True):
        at = int(1000 * (time - start) / width)
        spots[at] = max(spots.get(at, 0), 12 + 26 * min(1.0, size / highest))
    lines = "".join(f"M{at} 46V{46 - height:.0f}" for at, height in sorted(spots.items()))
    for time, lasted in zip(finding.times, finding.lasted, strict=False):
        left, right = 1000 * (time - start) / width, 1000 * (time + lasted - start) / width
        lines += f"M{left:.0f} 46V14H{right:.0f}V46"
    words = f"{len(finding.times)} contacts between {clock(finding.first)} and {clock(finding.last)}"
    return (
        f'<svg viewBox="0 0 1000 50" preserveAspectRatio="none" role="img" aria-label="{words}">'
        f'<path d="M0 46H1000" stroke="#e3b6b1"/><path d="{lines}" stroke="#1c2b4a" stroke-width="1.6" fill="none"/></svg>'
    )


def item(finding: Finding, start: float, end: float, decision: str) -> str:
    rows = "".join(
        f'<tr><th>{escape(reason.check)}</th><td>{escape(reason.text)}</td><td class="n">'
        f"{f'{reason.points:.0f} of {reason.out_of}' if reason.out_of else 'not counted'}</td></tr>"
        for reason in finding.reasons
    )
    warning = f'<p class="warn">{escape(finding.warning)}</p>' if finding.warning else ""
    addresses = ", ".join(finding.addresses[:8]) or "seen in name lookups only"
    facts = f"{NAMES[finding.kind]}. Computer: {finding.source}. Destination: {addresses}, port {finding.port}. "
    facts += f"MITRE ATT&CK: {', '.join(finding.techniques)}. {STATES[decision]}."
    return f"""<section class="item"><div class="top"><h3>{escape(finding.computer)} to {escape(finding.destination)}</h3>
<span class="score {finding.level}">{finding.score} of 100, {finding.level}</span></div>
<p>{escape(finding.summary)}</p>{warning}{strip(finding, start, end)}
<table>{rows}</table><p class="facts">{escape(facts)}</p></section>"""


def write(title: str, traffic: Traffic, result: Result, decisions: dict[str, str]) -> str:
    start, end = traffic.window()
    high = sum(finding.level == "high" for finding in result.findings)
    if result.findings:
        number = len(result.findings)
        needs = "1 thing needs" if number == 1 else f"{number} things need"
        urgent = f"{'All' if high == number else high or 'None'} with high priority."
        lead = f"{needs} a closer look. {urgent if number > 1 else f'Its priority is {result.findings[0].level}.'}"
    else:
        lead = "Nothing suspicious was found. That is a good sign, but not a guarantee: see the limits at the end."
    overview = "".join(
        f'<tr><td class="score {finding.level}">{finding.score}</td><th>{escape(finding.computer)}</th>'
        f"<td>{escape(finding.destination)}</td><td>{NAMES[finding.kind]}</td><td>{STATES[decisions.get(finding.id, 'new')]}</td></tr>"
        for finding in result.findings
    )
    kinds = list(dict.fromkeys(finding.kind for finding in result.findings))
    advice = "".join(
        f"<h3>{NAMES[kind]}</h3><ol>{''.join(f'<li>{escape(text)}</li>' for text in ADVICE[kind])}</ol>" for kind in kinds
    )
    items = "".join(item(finding, start, end, decisions.get(finding.id, "new")) for finding in result.findings)
    shared = "".join(f"<tr><th>{escape(entry.destination)}</th><td>{escape(entry.summary)}</td></tr>" for entry in result.shared)
    trusted = "".join(
        f"<tr><th>{escape(entry.computer)} to {escape(entry.destination)}</th><td>{escape(entry.trusted)}</td></tr>"
        for entry in result.trusted
    )
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Beacon hunt: {escape(title)}</title><style>{STYLE}</style><body>
<h1>Beacon hunt</h1><p>{escape(title)}</p><p><b>{lead}</b></p>
<table><tr><th>Period</th><td>{clock(start)} to {clock(end)} (UTC)</td></tr>
<tr><th>Looked at</th><td>{len(traffic.connections):,} connections and {len(traffic.lookups):,} name lookups from {result.computers}
computers</td></tr><tr><th>Lines that could not be read</th><td>{traffic.unreadable:,}</td></tr></table>
{"<h2>Overview</h2><table>" + overview + "</table><h2>What to do next</h2>" + advice + "<h2>Evidence</h2>" + items if items else ""}
{"<h2>Steady services that many computers use</h2><p>These are normally harmless and are not alerts.</p><table>" + shared + "</table>" if shared else ""}
{"<h2>Trusted</h2><table>" + trusted + "</table>" if trusted else ""}
<h2>Limits</h2><p>A score is a reason to look, not proof. Beacons that call less than about once an hour with very random delays, that hide
behind a service everyone uses, or that were active for only a few contacts can be missed.</p>
<footer>Made by C2 Beacon Hunter {__version__} on {clock(datetime.now(timezone.utc).timestamp())} UTC</footer></body></html>"""
