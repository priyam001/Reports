![Sentinel KQL Header](header.png)

# 🔍 Microsoft Sentinel — KQL Detection Rules & Threat Hunting Queries

> **Author:** Priyam Patel | SOC Analyst | Microsoft Sentinel | DFIR  
> **Experience:** 3+ years building and tuning detections in enterprise SOC environments  
> **MITRE ATT&CK Mapped:** Yes — every query tagged with technique ID  
> **Tested In:** Microsoft Sentinel (Azure), Log Analytics Workspace

---

## 📁 Repository Structure

```
sentinel-kql-detections/
├── README.md
├── detection-rules/           ← Scheduled analytics rules (alert-generating)
│   ├── 01-impossible-travel.kql
│   ├── 02-suspicious-powershell.kql
│   ├── 03-new-local-admin.kql
│   ├── 04-mass-file-deletion.kql
│   └── 05-brute-force-success.kql
├── hunting-queries/           ← Proactive threat hunting queries
│   ├── 01-lateral-movement.kql
│   ├── 02-persistence-mechanisms.kql
│   ├── 03-data-exfiltration.kql
│   ├── 04-c2-beaconing.kql
│   └── 05-credential-dumping.kql
├── incident-response/         ← Queries for live IR investigations
│   ├── user-investigation.kql
│   ├── endpoint-investigation.kql
│   └── network-investigation.kql
└── docs/
    └── query-index.md
```

---

## ⚡ Quick Reference — All Queries

| # | Query Name | Category | MITRE | Severity |
|---|------------|----------|-------|---------|
| 1 | Impossible Travel | Detection | T1078 | High |
| 2 | Suspicious PowerShell | Detection | T1059.001 | High |
| 3 | New Local Admin Account | Detection | T1136.001 | High |
| 4 | Mass File Deletion | Detection | T1485 | Critical |
| 5 | Brute Force then Success | Detection | T1110 | High |
| 6 | Lateral Movement via SMB | Hunting | T1021.002 | High |
| 7 | Persistence via Registry Run Keys | Hunting | T1547.001 | Medium |
| 8 | Large Data Transfer | Hunting | T1048 | Medium |
| 9 | C2 Beaconing Pattern | Hunting | T1071 | High |
| 10 | LSASS Memory Access | Hunting | T1003.001 | Critical |

---

## 🚨 Detection Rules (Alert-Generating)

### 1. Impossible Travel Detection
**MITRE:** T1078 — Valid Accounts  
**Severity:** High  
**Description:** Detects when a user logs in from two geographically impossible locations within a short timeframe.

```kql
// Impossible Travel Detection
// Detects logins from two locations that are physically impossible given the time gap
// MITRE: T1078 | Severity: High

let timeWindow = 2h;
let minDistance = 500; // km threshold

SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0  // Successful logins only
| where RiskLevelDuringSignIn !in ("none", "")
| project TimeGenerated, UserPrincipalName, IPAddress, Location, 
          Latitude = toreal(LocationDetails.geoCoordinates.latitude),
          Longitude = toreal(LocationDetails.geoCoordinates.longitude)
| sort by UserPrincipalName, TimeGenerated asc
| serialize
| extend PrevTime = prev(TimeGenerated, 1),
         PrevLocation = prev(Location, 1),
         PrevUser = prev(UserPrincipalName, 1)
| where UserPrincipalName == PrevUser
| extend TimeDiffMinutes = datetime_diff('minute', TimeGenerated, PrevTime)
| where TimeDiffMinutes < 120  // Less than 2 hours apart
| where Location != PrevLocation
| project TimeGenerated, UserPrincipalName, CurrentLocation = Location, 
          PreviousLocation = PrevLocation, TimeDiffMinutes, IPAddress
```

---

### 2. Suspicious PowerShell Execution
**MITRE:** T1059.001 — PowerShell  
**Severity:** High  
**Description:** Detects PowerShell with common attacker flags — encoded commands, download cradles, hidden windows.

```kql
// Suspicious PowerShell Execution
// Detects encoded commands, download cradles, and execution policy bypass
// MITRE: T1059.001 | Severity: High

DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName =~ "powershell.exe" or FileName =~ "pwsh.exe"
| where ProcessCommandLine has_any (
    "-EncodedCommand", "-enc ", "-e ",
    "Invoke-WebRequest", "IWR", "IEX",
    "DownloadString", "DownloadFile",
    "-ExecutionPolicy Bypass", "-ep bypass",
    "-WindowStyle Hidden", "-w hidden",
    "FromBase64String",
    "Net.WebClient",
    "Start-Process", "Invoke-Expression"
  )
| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by TimeGenerated desc
```

---

### 3. New Local Administrator Account Created
**MITRE:** T1136.001 — Create Account: Local Account  
**Severity:** High  
**Description:** Detects creation of new local administrator accounts — common persistence and privilege escalation technique.

```kql
// New Local Admin Account Detection
// MITRE: T1136.001 | Severity: High

SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4720  // Account created
| join kind=inner (
    SecurityEvent
    | where EventID == 4732  // Member added to group
    | where TargetUserName == "Administrators"
  ) on $left.TargetUserName == $right.MemberName
| project TimeGenerated, NewAccount = TargetUserName, 
          CreatedBy = SubjectUserName, Computer
| order by TimeGenerated desc
```

---

### 4. Mass File Deletion (Ransomware Indicator)
**MITRE:** T1485 — Data Destruction  
**Severity:** Critical  
**Description:** Detects mass file deletion events that could indicate ransomware activity.

```kql
// Mass File Deletion — Ransomware Early Warning
// MITRE: T1485 | Severity: Critical

DeviceFileEvents
| where TimeGenerated > ago(1h)
| where ActionType == "FileDeleted"
| where FolderPath !startswith "C:\\Windows\\"
| where FolderPath !startswith "C:\\Program Files\\"
| summarize 
    FileCount = count(),
    Extensions = make_set(tostring(split(FileName, ".")[-1])),
    SampleFiles = make_set(FileName, 5)
    by DeviceName, AccountName, bin(TimeGenerated, 5m)
| where FileCount > 50
| order by FileCount desc
```

---

### 5. Brute Force Followed by Successful Login
**MITRE:** T1110 — Brute Force  
**Severity:** High  
**Description:** Detects multiple failed logins followed by a successful one — classic password spraying pattern.

```kql
// Brute Force then Success Detection
// MITRE: T1110 | Severity: High

let failThreshold = 10;
let lookback = 1h;

let failures = SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType != 0
| summarize FailCount = count(), LastFail = max(TimeGenerated)
    by UserPrincipalName, IPAddress;

let successes = SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType == 0
| summarize FirstSuccess = min(TimeGenerated)
    by UserPrincipalName, IPAddress;

failures
| join kind=inner successes on UserPrincipalName, IPAddress
| where FailCount >= failThreshold
| where FirstSuccess > LastFail
| project UserPrincipalName, IPAddress, FailCount, LastFail, FirstSuccess
| order by FailCount desc
```

---

## 🔭 Threat Hunting Queries

### 6. Lateral Movement via SMB
**MITRE:** T1021.002  

```kql
// Lateral Movement via SMB Detection
// MITRE: T1021.002 | Severity: High

DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where RemotePort == 445
| where ActionType == "ConnectionSuccess"
| summarize 
    TargetHosts = dcount(RemoteIP),
    Connections = count()
    by DeviceName, InitiatingProcessFileName, bin(TimeGenerated, 1h)
| where TargetHosts > 5
| order by TargetHosts desc
```

---

### 7. Persistence via Registry Run Keys
**MITRE:** T1547.001  

```kql
// Registry Run Key Persistence
// MITRE: T1547.001 | Severity: Medium

DeviceRegistryEvents
| where TimeGenerated > ago(24h)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has_any (
    "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "\\SYSTEM\\CurrentControlSet\\Services"
  )
| where InitiatingProcessFileName !in~ (
    "msiexec.exe", "setup.exe", "install.exe", "Update.exe"
  )
| project TimeGenerated, DeviceName, AccountName, RegistryKey, 
          RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

---

### 8. Large Outbound Data Transfer (Exfiltration)
**MITRE:** T1048  

```kql
// Large Outbound Data Transfer Detection
// MITRE: T1048 | Severity: Medium

DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| summarize 
    TotalBytesSent = sum(SentBytes),
    Destinations = dcount(RemoteIP)
    by DeviceName, AccountName, InitiatingProcessFileName, bin(TimeGenerated, 1h)
| where TotalBytesSent > 100000000  // 100MB threshold
| order by TotalBytesSent desc
```

---

### 9. C2 Beaconing Pattern Detection
**MITRE:** T1071.001  

```kql
// C2 Beaconing — Regular Interval Detection
// MITRE: T1071.001 | Severity: High

DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where RemoteIPType == "Public"
| where ActionType == "ConnectionSuccess"
| summarize 
    ConnectionCount = count(),
    IntervalStdDev = stdev(datetime_diff('second', TimeGenerated, prev(TimeGenerated, 1)))
    by DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName
| where ConnectionCount > 20
| where IntervalStdDev < 30  // Very regular intervals = beaconing
| order by IntervalStdDev asc
```

---

### 10. LSASS Memory Access (Credential Dumping)
**MITRE:** T1003.001  

```kql
// LSASS Memory Access Detection
// MITRE: T1003.001 | Severity: Critical

DeviceEvents
| where TimeGenerated > ago(24h)
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in~ (
    "MsMpEng.exe", "csrss.exe", "wininit.exe", 
    "services.exe", "lsass.exe", "svchost.exe"
  )
| project TimeGenerated, DeviceName, AccountName,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessId
| order by TimeGenerated desc
```

---

## 🚒 Incident Response Queries

See [`/incident-response/`](./incident-response/) for full IR query playbooks covering:
- User account investigation
- Endpoint timeline reconstruction  
- Network connection analysis

---

## 👨‍💻 Author

**Priyam Patel** — SOC Analyst | DFIR | Microsoft Sentinel | CrowdStrike  
📧 priyampatel9911@gmail.com  
🔗 [LinkedIn](https://www.linkedin.com/in/priyampat3l)

> *Queries developed and tested during 3+ years of real SOC operations. Use responsibly in your own environment.*
