# AttackTrace — MITRE ATT&CK Matrix Alignment (Enterprise v14)

AttackTrace maps all detection rules, simulated telemetry, and incident attack chains to the official MITRE ATT&CK Enterprise Framework.

---

## 1. Enterprise Tactics Matrix Overview

| Tactic ID | Tactic Name | Platform Coverage | Active Detections |
| :--- | :--- | :---: | :--- |
| **TA0001** | Initial Access | **COVERED** | `RULE-AUTH-001`, `RULE-AUTH-002`, `RULE-PROC-002` |
| **TA0002** | Execution | **COVERED** | `RULE-PROC-001` (PowerShell) |
| **TA0003** | Persistence | *Candidate* | T1053.005 (Scheduled Task), T1547.001 (Run Keys) |
| **TA0004** | Privilege Escalation | **COVERED** | `RULE-PRIV-001` (Account Manipulation) |
| **TA0005** | Defense Evasion | *Candidate* | T1027 (Obfuscation), T1562.001 (Disable Tools) |
| **TA0006** | Credential Access | **COVERED** | `RULE-CRED-001` (LSASS Memory) |
| **TA0007** | Discovery | *Candidate* | T1087.002 (Domain Discovery), T1018 (Remote Systems) |
| **TA0008** | Lateral Movement | *Candidate* | T1021.002 (SMB/Admin Shares), T1021.001 (RDP) |
| **TA0009** | Collection | *Candidate* | T1005 (Data from Local System) |
| **TA0011** | Command & Control | **COVERED** | `RULE-NET-001` (Non-Standard C2 Ports) |
| **TA0010** | Exfiltration | **COVERED** | `RULE-EXFIL-001` (Alternative Protocol) |
| **TA0040** | Impact | *Candidate* | T1486 (Data Encrypted for Impact) |

---

## 2. Technique Specifications

### T1110.001 — Password Guessing
- **Tactic:** Initial Access (TA0001)
- **AttackTrace Rule:** `RULE-AUTH-001`
- **Telemetry Required:** Windows Security Event 4625 & 4624
- **SOC Significance:** Hallmark of password spraying against remote-facing portals (RDP, Citrix, VPN).

### T1078 — Valid Accounts
- **Tactic:** Initial Access (TA0001), Persistence (TA0003), Privilege Escalation (TA0004)
- **AttackTrace Rule:** `RULE-AUTH-002`
- **Telemetry Required:** Logon Session Creation (Event 4624 Type 10)
- **SOC Significance:** Adversaries operate inside legitimate user credentials to blend into standard noise.

### T1566.001 — Spearphishing Attachment
- **Tactic:** Initial Access (TA0001)
- **AttackTrace Rule:** `RULE-PROC-002`
- **Telemetry Required:** Process Creation (Sysmon EID 1)
- **SOC Significance:** Malicious macro attachments spawning script interpreters (`winword.exe` $\to$ `cmd.exe`).

### T1059.001 — PowerShell
- **Tactic:** Execution (TA0002)
- **AttackTrace Rule:** `RULE-PROC-001`
- **Telemetry Required:** Process Creation (Sysmon EID 1), Script Block Logging (Event 4104)
- **SOC Significance:** In-memory web cradles avoiding disk writes to evade traditional AV inspection.

### T1003.001 — LSASS Memory
- **Tactic:** Credential Access (TA0006)
- **AttackTrace Rule:** `RULE-CRED-001`
- **Telemetry Required:** Process Access (Sysmon EID 10)
- **SOC Significance:** Dumping LSASS yields plaintext passwords, NTLM hashes, and Kerberos TGTs for enterprise-wide compromise.

### T1098 — Account Manipulation
- **Tactic:** Privilege Escalation (TA0004), Persistence (TA0003)
- **AttackTrace Rule:** `RULE-PRIV-001`
- **Telemetry Required:** Active Directory Security Events 4728 & 4732
- **SOC Significance:** Adding accounts to `Domain Admins` is the definitive milestone prior to enterprise ransomware execution.

### T1071.001 — Web Protocols
- **Tactic:** Command and Control (TA0011)
- **AttackTrace Rule:** `RULE-NET-001`
- **Telemetry Required:** Network Connection Creation (Sysmon EID 3)
- **SOC Significance:** C2 beaconing on high-risk non-standard ports (4444, 1337) communicating with external adversary nodes.

### T1048 — Exfiltration Over Alternative Protocol
- **Tactic:** Exfiltration (TA0010)
- **AttackTrace Rule:** `RULE-EXFIL-001`
- **Telemetry Required:** NetFlow egress volume, Firewall connection logs
- **SOC Significance:** High-volume data staging and outbound transfer to external repositories.
