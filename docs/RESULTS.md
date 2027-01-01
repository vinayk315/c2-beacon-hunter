# Results

Run it yourself with `python tools/evaluate.py` and `python tools/limits.py`. The first one downloads about 60 MB.

## Public recordings

| Recording | Source | Hours | Connections | Known attacks found | Alerts |
|---|---|---|---|---|---|
| Lab network with dnscat2 and a beacon | [RITA test data](https://github.com/activecm/rita) | 24.0 | 455,536 | 2 of 2 | 10 |
| Windows 7 infected with Remcos RAT | [CTU-SME-11](https://zenodo.org/records/7958259), a part of it | 0.1 | 768 | 1 of 1 | 1 |
| Test beacon, every 2.2 seconds | [Slips test data](https://github.com/stratosphereips/StratosphereLinuxIPS) | 0.2 | 299 | 1 of 1 | 1 |
| Test beacon with random delay, 22 contacts | Slips test data | 0.02 | 261 | 1 of 1 | 1 |
| A cloud server, nothing known to be wrong | RITA test data | 75.9 | 106,050 | none to find | 1 |
| One device, called malicious without a reason | Slips test data | 23.9 | 6,751 | unclear | 0 |

**What the alerts were.** In the lab network, 8 of the 10 alerts were not the known attacks. Three look like a firewall that checks in with its maker
every 3 minutes. Five are connections to addresses without a name that stayed open or were contacted steadily. They look like
Microsoft services, but the recording does not prove it. On the cloud server, the alert is its own update check.

**The unclear one.** Its authors call it malicious and do not say why. Nothing in it keeps a rhythm that this tool measures, so it is
counted neither as a success nor as a miss.

### What the first version got wrong

These recordings were used to improve the tool, so they no longer prove how it does on something new.

| Missed | Why | What changed |
|---|---|---|
| The beacon in the lab network | It tried three times, then waited a random time of up to 25 seconds | Retries are joined, and an even pace through the day counts |
| Remcos RAT | It retried every half second, and anything faster than once a second was ignored | The limit is now a quarter of a second |

The first version also raised 28 alerts for the lab network, mostly for Windows push messages. Judging rarity by organisation brought that
down to 10. The cloud server was tested after these changes. The only change it led to was to leave out ICMP error messages.

## Where detection starts to fail

Artificial beacons, 200 for each cell, in 24 hours of traffic. The number is how many were reported.

| Random part of the waiting time | 0% | 20% | 40% | 50% | 60% | 80% | 95% |
|---|---|---|---|---|---|---|---|
| Calls about every minute | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| Calls about every 5 minutes | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| Calls about every hour | 100% | 100% | 100% | 98% | 73% | 6% | 0% |

- With half of all calls missing, 94% were reported.
- A simulated person who uses a website that nobody else uses was never reported in 1,000 tries.

Artificial traffic is tidier than real traffic. These numbers show where the limits are, not how well it does in your network.

## Not tested

- The large [CTU-13](https://www.stratosphereips.org/datasets-ctu13) botnet recordings.
- A company network with hundreds of computers.
- Side by side with RITA or a commercial product.
