# KQL Detection Queries – Microsoft Sentinel Lab

This repo documents KQL queries I wrote and ran inside a personal Microsoft Sentinel workspace, connected to a Windows 10 VM running Sysmon and a Wazuh agent. The practice covers two areas: authentication threat detection using `SecurityEvent` logs, and endpoint visibility using `Sysmon` event data parsed from the `Event` table.

**Environment:** Azure free trial – Log Analytics workspace `soc-lab-logs`  
**Tables used:** `SecurityEvent`, `Event` (Sysmon via `Microsoft-Windows-Sysmon/Operational`)  
**VM hostname visible in results:** `CORP-NET-Centra`

> Free Azure accounts don't include tables like `DeviceLogonEvents`, `SignInLogs`, or `DeviceFileEvents` – those need Defender for Endpoint or Entra ID licensing. `SecurityEvent` is what most MSSPs and enterprise SOC teams work with for Windows authentication monitoring. The detection logic here transfers directly; only the table name changes.

---

## Part 1 – Authentication Threat Detection (SecurityEvent)

### Query 1 – Targeted account filter

When you suspect a specific account or IP is under attack, you filter directly instead of scanning everything. This query isolates all failed logon attempts for a single account and IP combination, giving you a focused timeline of the attack.

```kql
SecurityEvent
| where EventID == 4625
| where IpAddress != ""
| where Account == "-\\ALMACEN"
| project TimeGenerated, Account, AccountType, Activity, IpAddress
```

The results showed repeated EventID 4625 failures for account `\ALMACEN` originating from IP `190.6.32.112` – dozens of attempts within the same minute, which is characteristic of automated credential spraying.

![Targeted account filter – ALMACEN account under attack from 190.6.32.112](https://github.com/user-attachments/assets/ca991127-1745-48b7-bd7b-c6d74a3bc5fe)

---

### Query 2 – Aggregation by account

Filtering one account at a time doesn't scale. This query counts total failed logon attempts across all accounts and ranks them highest to lowest. In a real SOC, this is one of the first queries you run to identify which accounts are being targeted most heavily.

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts = count() by Account
| order by FailedAttempts desc
```

`Billing\Administrator` had 1019 failed attempts at the top of the list, followed by `\Administrator` at 911. The fact that Administrator accounts dominate the top of this list is consistent with automated brute-force tools that target common account names first.

![Aggregation by account – Billing\Administrator leads with 1019 failures](https://github.com/user-attachments/assets/cfa11912-2168-4adf-b238-71e68dbdee75)

---

### IOC Investigation – IP reputation check

After spotting a suspicious IP in the filtered results, the next SOC step is external verification. I took the attacker IP and ran it through two threat intelligence platforms.

**VirusTotal:** `186.24.16.53` was flagged malicious by 9 out of 94 security vendors including Fortinet, CRDF, Cyble, and GreyNoise.

<img width="1920" height="1080" alt="Screenshot 2026-04-17 135103" src="https://github.com/user-attachments/assets/d7bfcb22-1d8a-4b60-8af6-bf52907b1932" />

**AbuseIPDB:** Same IP had been reported 105 times with 88% abuse confidence. Registered to TELEFONICA VENEZOLANA, C.A., Caracas, Venezuela.

![AbuseIPDB result – 88% confidence, 105 reports, Venezuela origin](https://github.com/user-attachments/assets/5706357d-c903-40c7-8dc2-51608339eda1)

This is the full L1 workflow: detect in SIEM → extract IOC → enrich externally → confirm malicious → escalate or block.

---

## Part 2 – Endpoint Visibility with Sysmon

Sysmon logs don't get their own table in a free Azure workspace. They flow into the `Event` table and are accessible by filtering on `EventLog == "Microsoft-Windows-Sysmon/Operational"`. This is how you'd query them in many real environments too.

Each Sysmon EventID covers a different type of activity. I queried four of them.

---

### Query 3 – Process creation (EventID 1) with parent-child relationship

Sysmon EventID 1 fires every time a process starts. What makes this event valuable isn't just knowing *what* ran – it's knowing *what launched it*. The `ParentImage` column tells you the parent process, which is how analysts detect things like `powershell.exe` spawning `cmd.exe` or `calc.exe`, which is a classic sign of script-based execution or someone testing command injection.

```kql
Event
| where EventLog == "Microsoft-Windows-Sysmon/Operational"
| where EventID == 1
| extend Parsed = parse_xml(EventData)
| mv-expand DataItem = Parsed.DataItem
| mv-expand EventDataInner = DataItem.EventData.Data
| extend Name = tostring(EventDataInner["@Name"]),
         Value = tostring(EventDataInner["#text"])
| evaluate pivot(Name, any(Value))
| summarize
    Image = any(tostring(column_ifexists("Image",""))),
    CommandLine = any(tostring(column_ifexists("CommandLine",""))),
    ParentImage = any(tostring(column_ifexists("ParentImage",""))),
    Hashes = any(tostring(column_ifexists("Hashes","")))
  by TimeGenerated, Computer
| sort by TimeGenerated desc
```

The results showed `powershell.exe` as a parent spawning `cmd.exe`, `calc.exe`, and `notepad.exe` – with full CommandLine arguments and MD5/SHA256/IMPHASH hashes visible for each process. Having both CommandLine and ParentImage in one view is how you build a process execution chain during an investigation.

<img width="1920" height="1080" alt="Screenshot 2026-04-18 115736" src="https://github.com/user-attachments/assets/be61f447-5013-41cd-8cf6-258ea2d40c08" />

---
### Process distribution – top 10 by count (pie chart)**

After pulling the raw process list, I rendered the top 10 most active processes as a pie chart. One process accounted for 96.93% of all EventID 1 activity, with `MoUsoCoreWorker.exe`, `MicrosoftEdgeUpdate.exe`, and `BfeToolWin8.exe` making up the remaining 3%. In a real environment, knowing which process dominates normal baseline activity helps you spot anomalies faster – anything not in that expected set becomes immediately suspicious.

```kql
Event
| where EventLog == "Microsoft-Windows-Sysmon/Operational"
| where EventID == 1
| extend Parsed = parse_xml(EventData)
| mv-expand DataItem = Parsed.DataItem
| mv-expand EventDataInner = DataItem.EventData.Data
| extend Name = tostring(EventDataInner["@Name"]),
         Value = tostring(EventDataInner["#text"])
| evaluate pivot(Name, any(Value))
| extend Image = tostring(column_ifexists("Image",""))
| summarize Count = count() by Image
| top 10 by Count desc
| render piechart 
```

<img width="1920" height="1080" alt="Screenshot 2026-04-18 115937" src="https://github.com/user-attachments/assets/6bffdb56-feb3-4a17-8aec-62a2d4e3e211" />

---

### Query 4 – Network connections (EventID 3) with time chart

Sysmon EventID 3 logs every outbound network connection an endpoint makes. This query counts process creation events (EventID 3) per hour and renders a time chart, making spikes in network activity immediately visible.

```kql
Event
| where EventLog == "Microsoft-Windows-Sysmon/Operational"
| where EventID == 3
| summarize Count = count() by bin(TimeGenerated, 1h)
```

The chart showed a sharp spike reaching over 1,500 connections in a single hour. In a real incident, that spike is the first thing you investigate.

<img width="1920" height="1080" alt="Screenshot 2026-04-18 120311" src="https://github.com/user-attachments/assets/356fea09-90bc-46fb-9035-a119d151a009" />

---

### Query 4b – RDP connection detail

Drilling into those EventID 3 network connections revealed `svchost.exe` repeatedly connecting to `10.0.0.4` on port `3389` – which is RDP. Seeing a system process making RDP connections internally is worth flagging, since it can indicate lateral movement or an RDP relay.

```kql
Event
| where EventLog == "Microsoft-Windows-Sysmon/Operational"
| where EventID == 3
| extend Parsed = parse_xml(EventData)
| mv-expand DataItem = Parsed.DataItem
| mv-expand EventDataInner = DataItem.EventData.Data
| extend Name = tostring(EventDataInner["@Name"]),
         Value = tostring(EventDataInner["#text"])
| evaluate pivot(Name, any(Value))
| summarize
    Image = any(tostring(column_ifexists("Image",""))),
    DestinationIp = any(tostring(column_ifexists("DestinationIp",""))),
    DestinationPort = any(tostring(column_ifexists("DestinationPort",""))),
    Protocol = any(tostring(column_ifexists("Protocol","")))
by TimeGenerated, Computer
| where isnotempty(DestinationIp)
| project TimeGenerated, Computer, Image, DestinationIp, DestinationPort, Protocol
| sort by TimeGenerated desc
```

<img width="1920" height="1080" alt="Screenshot 2026-04-18 120758" src="https://github.com/user-attachments/assets/ed50be0d-dc16-4a97-bf14-5f19bc8b5f64" />

---

### Query 5 – DNS queries (EventID 22)

Sysmon EventID 22 captures DNS lookups made by processes on the endpoint. Malware often uses DNS for C2 communication, making this event type useful for detecting unusual domains being queried. This query extracts the querying process and the DNS name being resolved.

```kql
Event
| where EventLog == "Microsoft-Windows-Sysmon/Operational"
| where EventID == 22
| extend Parsed = parse_xml(EventData)
| mv-expand DataItem = Parsed.DataItem
| mv-expand EventDataInner = DataItem.EventData.Data
| extend Name = tostring(EventDataInner["@Name"]),
         Value = tostring(EventDataInner["#text"])
| evaluate pivot(Name, any(Value))
| summarize
    Image = any(tostring(column_ifexists("Image",""))),
    QueryName = any(tostring(column_ifexists("QueryName","")))
by TimeGenerated, Computer
| where isnotempty(QueryName)
| project TimeGenerated, Image, QueryName
| sort by TimeGenerated desc
```

Results showed `wbem`-related processes making DNS queries – Windows Management Instrumentation activity that is normal in isolation but worth tracking in context.

<img width="1920" height="1080" alt="Screenshot 2026-04-18 121219" src="https://github.com/user-attachments/assets/73158910-7e48-4fd1-8646-1dd21b87a9f3" />

---

### Query 6 – File creation (EventID 11)

Sysmon EventID 11 logs every file creation event. This is useful for catching malware dropping payloads, scripts being written to disk, or suspicious files appearing in temp directories. This query extracts the process that created the file and the file path.

```kql
Event
| where EventLog == "Microsoft-Windows-Sysmon/Operational"
| where EventID == 11
| extend Parsed = parse_xml(EventData)
| mv-expand DataItem = Parsed.DataItem
| mv-expand EventDataInner = DataItem.EventData.Data
| extend Name = tostring(EventDataInner["@Name"]),
         Value = tostring(EventDataInner["#text"])
| evaluate pivot(Name, any(Value))
| summarize
    Image = any(tostring(column_ifexists("Image",""))),
    TargetFilename = any(tostring(column_ifexists("TargetFilename","")))
by TimeGenerated, Computer
| where isnotempty(TargetFilename)
| project TimeGenerated, Image, TargetFilename
| sort by TimeGenerated desc
```

Results showed `PSScriptPolicyTest` files being written to `C:\Windows\Temp` – PowerShell policy test files are normal, but temp directory writes are always worth a second look in a real environment.

<img width="1920" height="1080" alt="Screenshot 2026-04-18 121401" src="https://github.com/user-attachments/assets/4b8e6526-4158-4c63-b9c3-f2d32cc74e84" />

---

## Table availability note

This workspace contains: `SecurityEvent`, `SecurityAlert`, `SecurityIncident`, `ThreatIntelIndicators`, `Event`, `Heartbeat`, `InsightsMetrics`, `Watchlist`.

`DeviceLogonEvents`, `DeviceFileEvents`, and `SignInLogs` require Defender for Endpoint or Entra ID licensing and are not available in a free Azure trial. The detection patterns and KQL operators used here are identical to what you would write against those tables in a licensed environment.

---
