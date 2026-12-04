# AttackTrace — Detection Rules Catalog & Specification

This document provides complete technical specifications for the 8 deterministic detection rules built into AttackTrace.

---

### RULE-AUTH-001: Brute Force Authentication Succeeded
- **Severity:** HIGH
- **Confidence:** HIGH
- **MITRE ATT&CK:** T1110.001 (Password Guessing) | Initial Access
- **Telemetry Sources:** Windows Security Event 4625 (Logon Failure) and 4624 (Logon Success), Linux `/var/log/auth.log` (sshd).
- **Detection Logic:** Evaluates sliding window of 15 minutes. Triggers when $\ge 5$ failed authentications occur for an account followed by a successful logon originating from the identical Source IP.
- **Expected False Positives:** User forgot their password and entered it incorrectly multiple times before recalling it; mobile device caching old Active Directory credentials.
- **Recommended Tuning:** Exclude authenticated vulnerability scanners (Nessus/Qualys) and dedicated enterprise jumpbox subnets.

---

### RULE-AUTH-002: Suspicious External Interactive Logon
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **MITRE ATT&CK:** T1078 (Valid Accounts) | Initial Access
- **Telemetry Sources:** Windows Security Event 4624 (LogonType 10 RemoteInteractive or LogonType 3 Network).
- **Detection Logic:** Triggers when a successful interactive logon originates from a non-RFC1918 public IP address directly to an internal workstation.
- **Expected False Positives:** Remote workers connecting without enterprise VPN encapsulation; third-party vendor support accessing RDS environments.
- **Recommended Tuning:** Baseline user standard geographic regions; enforce Conditional Access requiring compliant VPN gateways.

---

### RULE-PROC-001: Suspicious PowerShell In-Memory Web Cradle Execution
- **Severity:** HIGH
- **Confidence:** HIGH
- **MITRE ATT&CK:** T1059.001 (PowerShell) | Execution
- **Telemetry Sources:** Sysmon Event ID 1 (Process Creation), Windows Security Event 4688.
- **Detection Logic:** ProcessCommandLine contains PowerShell execution flags combined with download cradle primitives: `downloadstring`, `invoke-webrequest`, `webclient`, `-enc`, `-w hidden`, or `iex`.
- **Expected False Positives:** IT deployment tools (Chocolatey, Ansible) bootstrapping installation scripts; SCCM software packages.
- **Recommended Tuning:** Whitelist enterprise code-signed administration scripts; enforce PowerShell Constrained Language Mode via AppLocker.

---

### RULE-PROC-002: Office Application Spawning Interactive Command Shell
- **Severity:** HIGH
- **Confidence:** HIGH
- **MITRE ATT&CK:** T1566.001 (Spearphishing Attachment) | Initial Access
- **Telemetry Sources:** Sysmon Event ID 1 (Process Creation).
- **Detection Logic:** Parent process image is a Microsoft Office productivity application (`WINWORD.EXE`, `EXCEL.EXE`, `POWERPNT.EXE`, `OUTLOOK.EXE`) spawning a system command shell (`cmd.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`).
- **Expected False Positives:** Extremely rare legacy ERP Excel add-ins using Shell() calls.
- **Recommended Tuning:** Block Office child processes completely via Microsoft Defender Attack Surface Reduction (ASR) rules.

---

### RULE-CRED-001: LSASS Memory Access & Credential Dumping
- **Severity:** CRITICAL
- **Confidence:** HIGH
- **MITRE ATT&CK:** T1003.001 (LSASS Memory) | Credential Access
- **Telemetry Sources:** Sysmon Event ID 10 (ProcessAccess).
- **Detection Logic:** `TargetImage` ends with `lsass.exe` and `GrantedAccess` mask contains memory read rights (`0x1010`, `0x1410`, `0x1fffff`), originating from non-system binaries.
- **Expected False Positives:** Legitimate antivirus and EDR agents (Defender, CrowdStrike) performing in-memory inspection.
- **Recommended Tuning:** Whitelist security agent binaries by verified certificate thumbprint. Enable Windows Defender Credential Guard (LSA Protection).

---

### RULE-PRIV-001: Account Added to Privileged Active Directory Group
- **Severity:** CRITICAL
- **Confidence:** HIGH
- **MITRE ATT&CK:** T1098 (Account Manipulation) | Privilege Escalation
- **Telemetry Sources:** Windows Security Event 4728 (Member Added to Global Security Group) or 4732 (Member Added to Local Group).
- **Detection Logic:** `TargetGroupName` matches privileged administrative groups: `Domain Admins`, `Enterprise Admins`, `Administrators`, `Schema Admins`.
- **Expected False Positives:** Authorized IT infrastructure change requests.
- **Recommended Tuning:** Cross-reference `SubjectUserName` against approved ServiceNow change management tickets.

---

### RULE-NET-001: Command and Control Traffic to Suspicious High-Risk Ports
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **MITRE ATT&CK:** T1071.001 (Web Protocols) | Command and Control
- **Telemetry Sources:** Sysmon Event ID 3 (Network Connection Creation), Firewall connection logs.
- **Detection Logic:** Outbound TCP connection to external non-RFC1918 IP address on known C2 ports: `4444`, `1337`, `8888`, `9001`, `6667`.
- **Expected False Positives:** Developer workstations running local microservices or Docker containers.
- **Recommended Tuning:** Filter developer subnet ranges; enforce web proxy egress requirements for standard workstations.

---

### RULE-EXFIL-001: Anomalous High-Volume Outbound Data Exfiltration
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **MITRE ATT&CK:** T1048 (Exfiltration Over Alternative Protocol) | Exfiltration
- **Telemetry Sources:** NetFlow records, Firewall egress logs.
- **Detection Logic:** Outbound byte volume exceeding 50MB within a 10-minute sliding window to an external destination IP.
- **Expected False Positives:** Cloud backup synchronization (OneDrive, Google Drive); OS software updates; video conference streaming.
- **Recommended Tuning:** Exclude verified enterprise cloud storage FQDNs; benchmark baseline per-host daily egress volume.
