# Rapid7 Detection Rule – Suspicious PowerShell Parent Child Execution

## Project Overview

This project demonstrates creation of a custom Rapid7 InsightIDR detection rule to identify suspicious PowerShell parent-child process execution.

The rule specifically detects PowerShell spawning `nslookup.exe`, which may indicate command execution, DNS-based activity, LOLBAS abuse, or attacker reconnaissance.

---

## Detection Goal

Detect:

```txt
powershell.exe → nslookup.exe
```

Potential malicious intent:

- Living-off-the-land activity
- DNS reconnaissance
- PowerShell abuse
- Malware staging

---

## Technologies Used

- Rapid7 InsightIDR
- Windows PowerShell
- Windows VM
- Process Monitoring

---

## 🎥 Demo Video

[![Rapid7 Agent Installation](./thumbnail.png)](https://youtube.com/watch?v=cGuqcDBorU0)

Click image to watch demo.
---

## Detection Rule Configuration

### Rule Name

```txt
Suspicious PowerShell Parent-Child Process
```

### Description

Detects PowerShell spawning suspicious child processes.

### Rule Action

```txt
Alert
Priority: High
```

### Event Type

```txt
Endpoint Process Start Event
```

### Detection Query

```txt
where(process.parent.name = "powershell.exe")
AND(process.name = "nslookup.exe")
```

---

## SOP / Walkthrough

### Step 1 — Create Custom Detection Rule

Navigate:

```txt
Detection Rules → Create New Rule
```

Configure:

- Name
- Description
- Alert action
- High priority

---

### Step 2 — Configure Event Type

Selected:

```txt
Endpoint Process Start Event
```

Reason:

The detection monitors parent-child process execution.

---

### Step 3 — Add Detection Query

Rule logic detects:

```txt
powershell.exe → nslookup.exe
```

---

### Step 4 — Test Detection

Opened Windows PowerShell.

Executed:

```powershell
nslookup google.com
```

This intentionally triggered the detection logic.

---

### Step 5 — Validate Logs

Reviewed:

```txt
Log Search
```

Confirmed:

- PowerShell execution logged
- nslookup activity present

---

### Step 6 — Validate Alert

Navigated to:

```txt
Alerts
```

Confirmed:

- Custom alert triggered
- Detection functioning correctly

---

## Outcome

Successfully created and validated a custom SIEM detection rule capable of identifying suspicious PowerShell process relationships.

---

## MITRE ATT&CK Mapping

Suggested:

```txt
T1059.001 — PowerShell
T1046 — Network Service Discovery
```

---

## Skills Demonstrated

- Detection engineering
- SIEM alerting
- PowerShell telemetry analysis
- Endpoint monitoring
- Detection validation
