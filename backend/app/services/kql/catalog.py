"""
AttackTrace Microsoft Sentinel KQL Detection Repository.
Production-accurate Kusto Query Language queries matching AttackTrace detection rules.
Provides schemas, tuning advice, false positive profiles, and analyst investigation guides.
"""

from typing import List, Dict, Any, Optional

KQL_DETECTIONS: List[Dict[str, Any]] = [
    {
        "kql_id": "KQL-AUTH-001",
        "rule_code": "RULE-AUTH-001",
        "rule_name": "Brute Force Followed by Successful Interactive Logon",
        "mitre_technique_id": "T1110.001",
        "mitre_technique_name": "Password Guessing",
        "mitre_tactic": "Initial Access",
        "target_tables": ["SecurityEvent", "SigninLogs"],
        "severity": "HIGH",
        "query": """// Microsoft Sentinel KQL Detection: Brute Force Authentication Succeeded
let timeWindow = 15m;
let failureThreshold = 5;
let failedLogons = SecurityEvent
| where TimeGenerated >= ago(timeWindow)
| where EventID == 4625
| summarize FailedCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated) 
    by TargetUserName, IpAddress, WorkstationName
| where FailedCount >= failureThreshold;
let successfulLogons = SecurityEvent
| where TimeGenerated >= ago(timeWindow)
| where EventID == 4624
| where LogonType in (2, 3, 10);
failedLogons
| join kind=inner (successfulLogons) on $left.TargetUserName == $right.TargetUserName and $left.IpAddress == $right.IpAddress
| project TargetUserName, IpAddress, WorkstationName, FailedCount, FirstFail, LastFail, SuccessTime = TimeGenerated, LogonType
| extend RiskSeverity = "High", MITRE_Technique = "T1110.001"
""",
        "explanation": (
            "Detects an adversary attempting password guessing or brute-force attacks against domain or local accounts. "
            "Correlates a surge of failed authentication attempts (Event ID 4625 >= 5) with a subsequent successful logon (Event ID 4624) "
            "from the identical Source IP within a sliding 15-minute window."
        ),
        "expected_false_positives": (
            "1. Legitimate user who recently changed their Active Directory password and forgotten mobile/laptop devices are caching old credentials.\n"
            "2. Automated vulnerability scanners (e.g. Qualys, Nessus, Tenable) performing authenticated compliance scans.\n"
            "3. Internal service accounts running batch scripts with stale credentials."
        ),
        "tuning_advice": (
            "Filter out known vulnerability scanner IPs or dedicated jumpbox subnets. "
            "Exempt service accounts managed via Azure Key Vault or CyberArk PAM."
        ),
        "investigation_guidance": [
            "1. Check if the Source IP is internal (RFC1918) or public. If public, query geolocation and threat reputation.",
            "2. Determine whether Multi-Factor Authentication (MFA) was satisfied for the successful login in Azure AD SigninLogs.",
            "3. Inspect subsequent process execution on the target host within 30 minutes of the successful logon.",
            "4. Contact the user via out-of-band communication (phone/Slack) to verify whether they initiated the login.",
            "5. If unconfirmed, immediately revoke active Azure AD refresh tokens and initiate host isolation."
        ]
    },
    {
        "kql_id": "KQL-AUTH-002",
        "rule_code": "RULE-AUTH-002",
        "rule_name": "Suspicious External Interactive Logon",
        "mitre_technique_id": "T1078",
        "mitre_technique_name": "Valid Accounts",
        "mitre_tactic": "Initial Access",
        "target_tables": ["SecurityEvent", "SigninLogs"],
        "severity": "MEDIUM",
        "query": """// Microsoft Sentinel KQL Detection: External Interactive Logon
let privateRanges = dynamic(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1"]);
SecurityEvent
| where TimeGenerated >= ago(1h)
| where EventID == 4624
| where LogonType in (3, 10) // Network or RemoteInteractive
| where not(ipv4_is_in_any_range(IpAddress, privateRanges)) and IpAddress != "-"
| project TimeGenerated, TargetUserName, WorkstationName, IpAddress, LogonType, AuthenticationPackageName
| extend MITRE_Technique = "T1078", AlertType = "ExternalLogon"
""",
        "explanation": (
            "Flags successful interactive or network logons originating from non-RFC1918 public IP addresses directly into internal endpoints. "
            "Adversaries abuse valid compromised credentials to establish initial access without triggering brute-force thresholds."
        ),
        "expected_false_positives": (
            "1. Legitimate remote workers connecting without enterprise VPN encapsulation.\n"
            "2. Third-party vendor support accessing hosted SaaS/RDS environments.\n"
            "3. Azure Bastion or public cloud load balancers terminating external sessions."
        ),
        "tuning_advice": (
            "Baseline user logon geolocations. Implement Conditional Access policies requiring compliant, hybrid Azure AD joined devices and compliant VPN gateways."
        ),
        "investigation_guidance": [
            "1. Pivot on the Source IP in VirusTotal, AbuseIPDB, and AlienVault OTX to inspect threat classification.",
            "2. Compare the login timestamp against the user's standard working hours and approved time-off calendar.",
            "3. Review the endpoint's command-line history (Sysmon Event 1) following the external logon.",
            "4. Check for impossible travel indicators in Microsoft Entra ID Identity Protection."
        ]
    },
    {
        "kql_id": "KQL-PROC-001",
        "rule_code": "RULE-PROC-001",
        "rule_name": "Suspicious PowerShell In-Memory Web Cradle Execution",
        "mitre_technique_id": "T1059.001",
        "mitre_technique_name": "PowerShell",
        "mitre_tactic": "Execution",
        "target_tables": ["DeviceProcessEvents", "Event"],
        "severity": "HIGH",
        "query": """// Microsoft Sentinel KQL Detection: PowerShell Web Cradle
DeviceProcessEvents
| where TimeGenerated >= ago(24h)
| where ProcessCommandLine has_any ("powershell", "pwsh")
| where ProcessCommandLine has_any (
    "downloadstring", "downloadfile", "invoke-webrequest", "iwr", "curl", 
    "webclient", "net.webclient", "system.net.webclient", "iex", "invoke-expression"
) or (ProcessCommandLine has_any ("-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden", "-nop", "-noprofile"))
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| extend MITRE_Technique = "T1059.001", Severity = "High"
""",
        "explanation": (
            "Identifies PowerShell command lines invoking HTTP/HTTPS download cradles or hidden execution parameters. "
            "Web cradles allow adversaries to pull staging scripts directly into RAM, bypassing disk-based antivirus scans."
        ),
        "expected_false_positives": (
            "1. IT DevOps deployment scripts (e.g. Chocolatey, Homebrew, Ansible) bootstrapping installation utilities.\n"
            "2. System center configuration manager (SCCM) software packages.\n"
            "3. Legitimate administrator diagnostic scripts downloading vendor patches."
        ),
        "tuning_advice": (
            "Whitelist trusted enterprise orchestration certificates and code-signed administrative execution paths. "
            "Enforce PowerShell Constrained Language Mode via AppLocker / WDAC."
        ),
        "investigation_guidance": [
            "1. Extract the remote URL or IP being contacted from the ProcessCommandLine string.",
            "2. Inspect Microsoft-Windows-PowerShell/Operational Event ID 4104 (Script Block Logging) to view de-obfuscated script content.",
            "3. Determine the parent process (InitiatingProcessFileName). If spawned by winword.exe, excel.exe, or wscript.exe, treat as malicious macro payload.",
            "4. Search for child processes spawned by PowerShell (e.g. whoami.exe, net.exe, rundll32.exe)."
        ]
    },
    {
        "kql_id": "KQL-PROC-002",
        "rule_code": "RULE-PROC-002",
        "rule_name": "Office Application Spawning Interactive Command Shell",
        "mitre_technique_id": "T1566.001",
        "mitre_technique_name": "Spearphishing Attachment",
        "mitre_tactic": "Initial Access",
        "target_tables": ["DeviceProcessEvents"],
        "severity": "HIGH",
        "query": """// Microsoft Sentinel KQL Detection: Office Spawning Shell Process
DeviceProcessEvents
| where TimeGenerated >= ago(24h)
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| extend MITRE_Technique = "T1566.001", Severity = "High"
""",
        "explanation": (
            "Identifies Microsoft Office productivity applications launching system command shells or script interpreters. "
            "This parent-child relationship almost exclusively indicates malicious VBA macros, DDE execution, or CVE exploit payloads."
        ),
        "expected_false_positives": (
            "Extremely low in standard enterprise environments. Very rare custom legacy ERP Excel add-ins using Shell() calls."
        ),
        "tuning_advice": (
            "Block VBA macros completely via Attack Surface Reduction (ASR) rule 'Block Office applications from creating child processes' (D4F940AB-401B-4EFC-AADC-AD5F3C50688A)."
        ),
        "investigation_guidance": [
            "1. Identify the specific Office file opened prior to execution by inspecting FileCreated and FileOpened events in DeviceFileEvents.",
            "2. Check email gateway telemetry for recent inbound attachments received by the affected user.",
            "3. Quarantine the suspicious document and submit to automated sandbox analysis.",
            "4. Immediately isolate the endpoint while scoping email inbox for identical attachments sent to other employees."
        ]
    },
    {
        "kql_id": "KQL-CRED-001",
        "rule_code": "RULE-CRED-001",
        "rule_name": "LSASS Memory Access and Credential Dumping Attempt",
        "mitre_technique_id": "T1003.001",
        "mitre_technique_name": "LSASS Memory",
        "mitre_tactic": "Credential Access",
        "target_tables": ["DeviceProcessEvents", "Event"],
        "severity": "CRITICAL",
        "query": """// Microsoft Sentinel KQL Detection: LSASS Memory Dumping
// Sysmon Event ID 10 (ProcessAccess) or Defender DeviceProcessEvents
Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 10
| extend EventData = parse_xml(EventData)
| extend SourceImage = tostring(EventData.DataItem.EventData.Data[4]["#text"]),
         TargetImage = tostring(EventData.DataItem.EventData.Data[5]["#text"]),
         GrantedAccess = tostring(EventData.DataItem.EventData.Data[6]["#text"])
| where TargetImage endswith "lsass.exe"
| where GrantedAccess in ("0x1010", "0x1410", "0x1fffff", "0x1438", "0x143a")
| where not(SourceImage endswith "csrss.exe" or SourceImage endswith "msmpeng.exe")
| project TimeGenerated, Computer, SourceImage, TargetImage, GrantedAccess
| extend MITRE_Technique = "T1003.001", Severity = "Critical"
""",
        "explanation": (
            "Detects unauthorized processes requesting memory read handles to Local Security Authority Subsystem Service (LSASS). "
            "Tools such as Mimikatz, Dumpert, procdump, and nanodump utilize these specific access masks to harvest plaintext passwords and NTLM hashes."
        ),
        "expected_false_positives": (
            "1. Legitimate antivirus and endpoint protection agents performing memory scanning (e.g. Defender, CrowdStrike, SentinelOne).\n"
            "2. Virtualization tools (VMware Tools, Hyper-V guest agents) and management instrumentation."
        ),
        "tuning_advice": (
            "Whitelist verified code-signed security agents by certificate thumbprint. "
            "Enable Windows Defender Credential Guard (LSA Protection) via GPO to block un-sandboxed LSASS reads."
        ),
        "investigation_guidance": [
            "1. Identify the SourceImage executable and its parent process. If spawned from temp or user directories, assume compromise.",
            "2. Check if a mini-dump file (.dmp, .tmp) was created on disk immediately following the access request.",
            "3. Isolate the workstation from the network immediately.",
            "4. Identify all user sessions that were actively logged onto that machine; treat all associated accounts as compromised and force password resets."
        ]
    },
    {
        "kql_id": "KQL-PRIV-001",
        "rule_code": "RULE-PRIV-001",
        "rule_name": "Account Added to Privileged Active Directory Group",
        "mitre_technique_id": "T1098",
        "mitre_technique_name": "Account Manipulation",
        "mitre_tactic": "Privilege Escalation",
        "target_tables": ["SecurityEvent"],
        "severity": "CRITICAL",
        "query": """// Microsoft Sentinel KQL Detection: Sensitive Group Member Added
let sensitiveGroups = dynamic(["Domain Admins", "Enterprise Admins", "Administrators", "Schema Admins", "Account Operators"]);
SecurityEvent
| where TimeGenerated >= ago(24h)
| where EventID in (4728, 4732, 4756) // Global, Local, or Universal group member added
| where TargetGroupName in~ (sensitiveGroups)
| project TimeGenerated, Computer, TargetUserName, TargetGroupName, SubjectUserName, SubjectDomainName
| extend MITRE_Technique = "T1098", Severity = "Critical"
""",
        "explanation": (
            "Monitors Active Directory domain controller security events for the addition of user accounts into sensitive administrative groups. "
            "Adversaries perform this action to establish persistent enterprise-wide administrative control."
        ),
        "expected_false_positives": (
            "Approved IT infrastructure change requests. All additions should be accompanied by a documented ServiceDesk or ServiceNow ticket."
        ),
        "tuning_advice": (
            "Cross-reference SubjectUserName against authorized IT administrator accounts. Integrate with IT change management database."
        ),
        "investigation_guidance": [
            "1. Verify whether an approved change request or emergency elevation ticket exists for the added account.",
            "2. Audit the account performing the change (SubjectUserName) to determine if its credentials were stolen.",
            "3. Review the newly elevated account's subsequent logon and authentication activity across Domain Controllers.",
            "4. If unauthorized, immediately remove the account from the privileged group and disable both accounts."
        ]
    },
    {
        "kql_id": "KQL-NET-001",
        "rule_code": "RULE-NET-001",
        "rule_name": "Command and Control Outbound Traffic to High-Risk Ports",
        "mitre_technique_id": "T1071.001",
        "mitre_technique_name": "Web Protocols",
        "mitre_tactic": "Command and Control",
        "target_tables": ["DeviceNetworkEvents", "CommonSecurityLog"],
        "severity": "HIGH",
        "query": """// Microsoft Sentinel KQL Detection: High-Risk Outbound C2 Port Connections
let suspiciousPorts = dynamic([4444, 1337, 8888, 9001, 6667, 7777]);
DeviceNetworkEvents
| where TimeGenerated >= ago(24h)
| where RemotePort in (suspiciousPorts)
| where not(ipv4_is_private(RemoteIP))
| project TimeGenerated, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
| extend MITRE_Technique = "T1071.001", Severity = "High"
""",
        "explanation": (
            "Identifies endpoints establishing direct outbound TCP connections to external IP addresses on non-standard, high-risk ports "
            "frequently associated with Metasploit, Cobalt Strike, Covenant, or Mythic C2 listeners."
        ),
        "expected_false_positives": (
            "1. Developer environments running local Docker containers or microservices bound to port 8888.\n"
            "2. Custom IoT devices or specialized industrial equipment communicating with vendor telemetry gateways."
        ),
        "tuning_advice": (
            "Filter approved developer CIDR blocks. Enforce strict outbound firewall egress rules restricting corporate workstations to port 80/443 via web proxy."
        ),
        "investigation_guidance": [
            "1. Identify the initiating process (InitiatingProcessFileName) and inspect its parent process hierarchy.",
            "2. Query threat intelligence feeds for the destination RemoteIP to check known adversary infrastructure.",
            "3. Inspect connection frequency and byte transfer patterns to confirm beaconing intervals.",
            "4. Block destination IP at perimeter firewall and capture volatile memory on the originating endpoint."
        ]
    },
    {
        "kql_id": "KQL-EXFIL-001",
        "rule_code": "RULE-EXFIL-001",
        "rule_name": "Anomalous High-Volume Outbound Data Exfiltration",
        "mitre_technique_id": "T1048",
        "mitre_technique_name": "Exfiltration Over Alternative Protocol",
        "mitre_tactic": "Exfiltration",
        "target_tables": ["DeviceNetworkEvents", "CommonSecurityLog"],
        "severity": "HIGH",
        "query": """// Microsoft Sentinel KQL Detection: High-Volume Data Exfiltration Spike
let thresholdBytes = 50 * 1024 * 1024; // 50MB
DeviceNetworkEvents
| where TimeGenerated >= ago(1h)
| where not(ipv4_is_private(RemoteIP))
| summarize TotalSentBytes = sum(SentBytes), ConnectionCount = count() by DeviceName, InitiatingProcessFileName, RemoteIP
| where TotalSentBytes >= thresholdBytes
| project DeviceName, InitiatingProcessFileName, RemoteIP, TotalSentMB = round(TotalSentBytes / (1024 * 1024), 2), ConnectionCount
| extend MITRE_Technique = "T1048", Severity = "High"
""",
        "explanation": (
            "Detects high-volume outbound network transfer (>50MB within 1 hour) to external IP destinations. "
            "Identifies bulk exfiltration of compressed archives, source code repositories, customer databases, or proprietary documents."
        ),
        "expected_false_positives": (
            "1. Legitimate cloud sync clients (OneDrive, Google Drive, Box) uploading large project assets.\n"
            "2. Operating system and application software update downloads.\n"
            "3. Corporate video streaming or web conferencing sessions (Zoom, Teams)."
        ),
        "tuning_advice": (
            "Exclude corporate approved cloud file-sharing destinations by FQDN. Benchmark per-device baseline egress bandwidth."
        ),
        "investigation_guidance": [
            "1. Determine what process transferred the data (e.g. 7z.exe, powershell.exe, rclone.exe, or curl.exe).",
            "2. Audit recent file creation and compression events on the host (e.g. .zip, .rar, .7z files created in %TEMP%).",
            "3. Look up WHOIS ownership for the destination IP to determine cloud hosting provider (AWS, DigitalOcean, MEGA).",
            "4. Terminate network connection, isolate host, and determine exact classification of exfiltrated data."
        ]
    }
]


class KqlCatalogService:
    @staticmethod
    def get_all_detections(
        search: Optional[str] = None,
        table: Optional[str] = None,
        tactic: Optional[str] = None,
        severity: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        results = KQL_DETECTIONS
        if search:
            s = search.lower()
            results = [
                d for d in results
                if s in d["rule_name"].lower()
                or s in d["rule_code"].lower()
                or s in d["mitre_technique_id"].lower()
                or s in d["query"].lower()
            ]
        if table:
            t = table.lower()
            results = [
                d for d in results
                if any(t == tbl.lower() for tbl in d["target_tables"])
            ]
        if tactic:
            tac = tactic.lower()
            results = [
                d for d in results
                if tac == d["mitre_tactic"].lower()
            ]
        if severity:
            sev = severity.upper()
            results = [
                d for d in results
                if sev == d["severity"].upper()
            ]
        return results

    @staticmethod
    def get_detection_by_id(kql_id: str) -> Optional[Dict[str, Any]]:
        clean_id = kql_id.upper()
        for d in KQL_DETECTIONS:
            if d["kql_id"].upper() == clean_id or d["rule_code"].upper() == clean_id:
                return d
        return None

    @staticmethod
    def get_available_tables() -> List[str]:
        tables = set()
        for d in KQL_DETECTIONS:
            tables.update(d["target_tables"])
        return sorted(list(tables))

    @staticmethod
    def get_available_tactics() -> List[str]:
        tactics = set()
        for d in KQL_DETECTIONS:
            tactics.add(d["mitre_tactic"])
        return sorted(list(tactics))
