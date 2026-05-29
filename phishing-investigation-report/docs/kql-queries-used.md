# KQL Queries Used in Phishing Investigation

## 1. Identify Suspicious Sign-in Activity

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where UserPrincipalName == "victim@[REDACTED].com"
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          AppDisplayName, ResultType, ResultDescription, RiskLevelDuringSignIn
| order by TimeGenerated desc
```

## 2. Impossible Travel Detection

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| summarize 
    Locations = make_set(Location),
    IPs = make_set(IPAddress),
    LoginCount = count()
    by UserPrincipalName, bin(TimeGenerated, 1h)
| where array_length(Locations) > 1
```

## 3. Find All Users Who Received Phishing Email

```kql
EmailEvents
| where TimeGenerated > ago(24h)
| where SenderFromAddress contains "company-helpdesk"
| project TimeGenerated, RecipientEmailAddress, Subject, SenderFromAddress, 
          SenderIPv4, DeliveryAction, DetectionMethods
```

## 4. Detect Malicious URL Clicks

```kql
UrlClickEvents
| where TimeGenerated > ago(24h)
| where Url contains "company-helpdesk"
| project TimeGenerated, AccountUpn, Url, ActionType, IPAddress
```

## 5. Correlate Endpoint Activity Post-Click

```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2024-01-15T09:00:00Z) .. datetime(2024-01-15T11:00:00Z))
| where DeviceName == "VICTIM-PC-[REDACTED]"
| where InitiatingProcessFileName == "chrome.exe"
| where FileName in ("powershell.exe", "cmd.exe", "rundll32.exe", "wscript.exe")
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## 6. Detect PowerShell Download Cradles

```kql
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName == "powershell.exe"
| where ProcessCommandLine has_any ("Invoke-WebRequest", "IWR", "DownloadString", 
        "DownloadFile", "WebClient", "curl", "wget")
| project TimeGenerated, DeviceName, ProcessCommandLine, InitiatingProcessFileName, AccountName
```
