# Alerts in Wazuh

Findings appear in Wazuh as alerts, with their MITRE ATT&CK technique. Tested in CI with Wazuh 4.14.12.

| Rule | Level | When |
|---|---|---|
| 100301 | 8 | A suspect with medium priority |
| 100302 | 12 | A suspect with high priority |
| 100303 | 12 | Data hidden in name lookups, with high priority |

## Set it up

1. Write findings to a file on a computer that has a Wazuh agent, or on the Wazuh manager itself:

   ```
   python -m beaconhunter watch /opt/zeek/logs/current --alert-file /var/log/beaconhunter/alerts.json
   ```

2. Tell that agent to read the file. Add this to its `ossec.conf` and restart the agent:

   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/beaconhunter/alerts.json</location>
   </localfile>
   ```

3. Copy `beaconhunter_rules.xml` to `/var/ossec/etc/rules/` on the **manager**, then restart it:

   ```
   chown wazuh:wazuh /var/ossec/etc/rules/beaconhunter_rules.xml
   chmod 660 /var/ossec/etc/rules/beaconhunter_rules.xml
   /var/ossec/bin/wazuh-control restart
   ```

If the numbers 100300 to 100303 are already used by your own rules, change them in the file.

## Check it

Make up a day with attacks and send its findings:

```
python -m beaconhunter simulate made-up-day
python -m beaconhunter analyse made-up-day --alert-file /var/log/beaconhunter/alerts.json
```

Five alerts appear within a minute. Each finding is sent only once, so delete `data/decisions.db` to send them again.
