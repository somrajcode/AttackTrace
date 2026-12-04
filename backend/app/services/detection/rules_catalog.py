from typing import List, Dict, Any

INITIAL_DETECTION_RULES: List[Dict[str, Any]] = [
    {
        "rule_code": "RULE-AUTH-001",
        "name": "Brute Force Authentication Attempt",
        "description": "Identifies repeated failed logon attempts (Windows 4625 or Linux sshd) within a sliding time window targeting an account or from a single source IP.",
        "category": "authentication",
        "severity": "HIGH",
        "confidence_level": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1110.001",
        "mitre_technique_name": "Brute Force: Password Guessing",
        "threshold_count": 5,
        "time_window_seconds": 300,
        "is_enabled": True,
        "investigation_playbook": [
            "Verify whether the authentication attempts originated from an internal or external IP.",
            "Determine if any successful logon (Event 4624) occurred immediately following the failures.",
            "Check if multiple target usernames were attempted (password spraying pattern).",
            "Review MFA failure telemetry if available."
        ],
        "response_playbook": [
            "Recommend temporary account lockout or password reset if compromise suspected.",
            "Recommend blocking the attacking IP at perimeter firewall.",
            "Revoke active sessions if successful authentication followed."
        ]
    },
    {
        "rule_code": "RULE-AUTH-002",
        "name": "Suspicious Successful External Logon",
        "description": "Detects successful network logon (Event 4624 LogonType 3 or 10) originating from an external non-RFC1918 IP address or on an elevated account.",
        "category": "authentication",
        "severity": "HIGH",
        "confidence_level": "MEDIUM",
        "mitre_tactic": "Initial Access",
        "mitre_technique_id": "T1078.002",
        "mitre_technique_name": "Valid Accounts: Domain Accounts",
        "threshold_count": 1,
        "time_window_seconds": 60,
        "is_enabled": True,
        "investigation_playbook": [
            "Confirm if the source IP belongs to an authorized VPN gateway or customer office.",
            "Check if the targeted user was traveling or approved for remote access.",
            "Inspect subsequent process execution telemetry on the destination host."
        ],
        "response_playbook": [
            "Contact user via out-of-band channel to verify login authenticity.",
            "Recommend session revocation and mandatory MFA challenge."
        ]
    },
    {
        "rule_code": "RULE-PROC-001",
        "name": "Suspicious PowerShell Command Execution",
        "description": "Detects PowerShell execution with suspicious arguments such as -EncodedCommand, DownloadString, IEX, Bypass, or hidden window styles.",
        "category": "process",
        "severity": "HIGH",
        "confidence_level": "HIGH",
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1059.001",
        "mitre_technique_name": "Command and Scripting Interpreter: PowerShell",
        "threshold_count": 1,
        "time_window_seconds": 60,
        "is_enabled": True,
        "investigation_playbook": [
            "Decode any base64-encoded command line string to inspect payload contents.",
            "Inspect parent process lineage to identify the initial execution vector.",
            "Check for network connections established by powershell.exe during or immediately after execution."
        ],
        "response_playbook": [
            "Recommend host isolation if malicious download cradle is confirmed.",
            "Kill the active powershell process tree."
        ]
    },
    {
        "rule_code": "RULE-PROC-002",
        "name": "Suspicious Parent-Child Process (Office Spawning Shell)",
        "description": "Detects Microsoft Office processes (WINWORD, EXCEL, OUTLOOK) spawning command-line interpreters (cmd.exe, powershell.exe, cscript.exe).",
        "category": "process",
        "severity": "HIGH",
        "confidence_level": "HIGH",
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1204.002",
        "mitre_technique_name": "User Execution: Malicious File",
        "threshold_count": 1,
        "time_window_seconds": 60,
        "is_enabled": True,
        "investigation_playbook": [
            "Identify the specific document opened prior to process spawn.",
            "Check for email attachments received around the same timeframe.",
            "Inspect child process command-line arguments and child network activity."
        ],
        "response_playbook": [
            "Quarantine the malicious document file.",
            "Recommend host isolation and credential reset for the affected user."
        ]
    },
    {
        "rule_code": "RULE-CRED-001",
        "name": "Possible Credential Dumping (LSASS Memory Access)",
        "description": "Identifies suspicious processes opening a handle to lsass.exe with PROCESS_VM_READ (0x10) or PROCESS_QUERY_LIMITED_INFORMATION access rights (Sysmon Event ID 10).",
        "category": "credential_access",
        "severity": "CRITICAL",
        "confidence_level": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1003.001",
        "mitre_technique_name": "OS Credential Dumping: LSASS Memory",
        "threshold_count": 1,
        "time_window_seconds": 60,
        "is_enabled": True,
        "investigation_playbook": [
            "Verify the source image name and call trace for dbghelp.dll or MiniDumpWriteDump calls.",
            "Check if procdump, mimikatz, comsvcs.dll, or custom scripts were executed.",
            "Review whether any new privileged logons occurred shortly afterward."
        ],
        "response_playbook": [
            "Isolate the endpoint immediately to prevent lateral credential movement.",
            "Reset credentials for all accounts logged into the affected workstation."
        ]
    },
    {
        "rule_code": "RULE-PRIV-001",
        "name": "Privilege Escalation: Sensitive Group Modification",
        "description": "Detects addition of user accounts to privileged security groups (e.g. Domain Admins, Administrators - Event 4728/4732) or unauthorized sudoers alterations.",
        "category": "privilege_escalation",
        "severity": "HIGH",
        "confidence_level": "HIGH",
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1098",
        "mitre_technique_name": "Account Manipulation",
        "threshold_count": 1,
        "time_window_seconds": 60,
        "is_enabled": True,
        "investigation_playbook": [
            "Verify change ticket authorization for the privileged group addition.",
            "Identify the actor account (SubjectUserName) that performed the modification.",
            "Check authentication logs for the actor account preceding the change."
        ],
        "response_playbook": [
            "Remove the unauthorized account from the privileged group.",
            "Disable or reset credentials for the actor account pending investigation."
        ]
    },
    {
        "rule_code": "RULE-NET-001",
        "name": "Suspicious Outbound Network Connection",
        "description": "Detects processes establishing outbound connections to known suspicious C2 ports (e.g. 4444, 1337, 8888) or external command-and-control IP infrastructure.",
        "category": "network",
        "severity": "HIGH",
        "confidence_level": "MEDIUM",
        "mitre_tactic": "Command and Control",
        "mitre_technique_id": "T1071.001",
        "mitre_technique_name": "Application Layer Protocol: Web Protocols",
        "threshold_count": 1,
        "time_window_seconds": 60,
        "is_enabled": True,
        "investigation_playbook": [
            "Check destination IP reputation against threat intelligence feeds.",
            "Examine the initiating process and command line on the host.",
            "Inspect DNS resolution history for the destination IP."
        ],
        "response_playbook": [
            "Block destination IP and port at perimeter egress firewall.",
            "Recommend host isolation and C2 persistence review."
        ]
    },
    {
        "rule_code": "RULE-EXFIL-001",
        "name": "Potential Data Exfiltration (High-Volume Egress)",
        "description": "Identifies unusually high outbound byte transfers (>50 MB) from internal endpoints to non-corporate external IP addresses within a short timeframe.",
        "category": "network",
        "severity": "HIGH",
        "confidence_level": "MEDIUM",
        "mitre_tactic": "Exfiltration",
        "mitre_technique_id": "T1048",
        "mitre_technique_name": "Exfiltration Over Alternative Protocol",
        "threshold_count": 1,
        "time_window_seconds": 300,
        "is_enabled": True,
        "investigation_playbook": [
            "Identify what data was transferred and whether cloud storage services were used.",
            "Determine the initiating user account and process on the internal workstation.",
            "Check if large archives (.zip, .7z, .rar) were created on the endpoint prior to transfer."
        ],
        "response_playbook": [
            "Terminate active network connection to destination IP.",
            "Recommend host isolation and initiate data loss prevention (DLP) protocol."
        ]
    }
]
