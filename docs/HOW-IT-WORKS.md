# How it works

```mermaid
flowchart TD
  A[Capture file] --> R[Reader]
  B[Zeek logs] --> R
  C[Simulator] --> R
  R --> N[Name the destinations from TLS, HTTP and DNS]
  N --> D1[Steady check-ins]
  N --> D2[Connections open for hours]
  N --> D3[Data hidden in name lookups]
  D1 --> S[Score with reasons]
  D2 --> S
  D3 --> S
  S --> T{Trusted or shared?}
  T -- no --> F[Suspect]
  T -- yes --> L[Listed separately]
  F --> O[Dashboard, report, Wazuh, BreachGrid]
```

Only TCP and UDP connections from inside your network to the outside are measured. Contacts are grouped by computer, destination, port
and protocol. The destination is the name the computer used, so a server that changes its address stays one suspect.

## Steady check-ins

| Check | Points | Full points | No points |
|---|---|---|---|
| Timing | 35 | The waiting times differ by 5% or less | They differ by 40% or more |
| Rarity | 25 | Only one computer contacts this organisation | A quarter of the computers do |
| Size | 20 | The sizes differ by 2% or less | They differ by 30% or more |
| Persistence | 20 | It goes on for the whole recording, or 12 hours | It is over quickly, or has long breaks |

"Differ" means the median distance from the median. A few missed check-ins or one large download do not change a median, which is why
they cannot hide the rhythm.

**Quick retries count as one check-in.** Malware often tries two or three times within seconds. The tool tries several ways to join
contacts, and keeps the steadiest one that explains at least a fifth of the time.

**Random waiting times have a second check.** Malware can make every wait random. It still makes about the same number of contacts in
every part of the day, and people do not. An even pace over six hours or more earns up to 80% of the timing points.

**Rarity looks at the organisation**, not at the exact name. `bn4.wns.windows.com` counts as `windows.com`. On hosts where anyone can
rent a name, such as `cloudfront.net`, every customer counts separately. The [Public Suffix List](https://publicsuffix.org) knows the
difference. An address without a name counts with its block of 256.

Without half of the timing points nothing is reported, whatever the other checks say. With fewer than five computers, rarity cannot be
judged, so it is left out and the rest is scaled to 100.

## The other two findings

**Data hidden in name lookups:** the number of different names under one domain (35), their length (25), how little they look like words
(25), and record types that carry extra data, such as TXT (15). It needs at least 30 names.

**Connection open for hours:** duration from 1 to 12 hours (60) and rarity (40).

## From score to alert

Suspects start at 60 points, and 85 is high priority. Before that, two lists are applied:

- **Shared:** a quarter or more of the computers use the same organisation. One line for each, no alert.
- **Trusted:** a short built-in list, plus yours. Trusted connections stay visible. A computer can claim any name, so a name that its own
  DNS answers contradict is never trusted, and gets a warning.

## Safety of the tool itself

- The dashboard answers only this computer. It checks the host name, and wants a token that changes at every start, so other websites
  cannot use it.
- Names in a recording can come from an attacker. The page shows them only as text, and a strict content policy blocks added code.
- Captures are untrusted. Damaged packets and lines are counted and skipped.
- The key for BreachGrid is read from a variable, is never written to a file, and is sent only over HTTPS or to this computer.
- Uploaded files go to a temporary folder and are deleted after reading.
