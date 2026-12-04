"""
AttackTrace MITRE ATT&CK Enterprise Framework Catalog.
Maps official tactics and techniques to built-in detection rules and highlights coverage.
"""

from typing import List, Dict, Any, Optional

MITRE_TACTICS = [
    {
        "id": "TA0001",
        "name": "Initial Access",
        "description": "Techniques that adversaries use to gain an initial foothold within an enterprise network.",
    },
    {
        "id": "TA0002",
        "name": "Execution",
        "description": "Techniques that result in adversary-controlled code running on a local or remote system.",
    },
    {
        "id": "TA0003",
        "name": "Persistence",
        "description": "Techniques adversaries use to keep access to systems across restarts and changed credentials.",
    },
    {
        "id": "TA0004",
        "name": "Privilege Escalation",
        "description": "Techniques that adversaries use to gain higher-level permissions on a system or network.",
    },
    {
        "id": "TA0005",
        "name": "Defense Evasion",
        "description": "Techniques adversaries use to avoid detection throughout their compromise lifecycle.",
    },
    {
        "id": "TA0006",
        "name": "Credential Access",
        "description": "Techniques for stealing credentials such as account names and passwords.",
    },
    {
        "id": "TA0007",
        "name": "Discovery",
        "description": "Techniques adversaries use to gain knowledge about the system and internal network.",
    },
    {
        "id": "TA0008",
        "name": "Lateral Movement",
        "description": "Techniques that adversaries use to enter and control remote systems on a network.",
    },
    {
        "id": "TA0009",
        "name": "Collection",
        "description": "Techniques adversaries use to gather information and sources of interest from the target.",
    },
    {
        "id": "TA0011",
        "name": "Command and Control",
        "description": "Techniques adversaries use to communicate with systems under their control within a victim network.",
    },
    {
        "id": "TA0010",
        "name": "Exfiltration",
        "description": "Techniques that adversaries use to steal data from your network.",
    },
    {
        "id": "TA0040",
        "name": "Impact",
        "description": "Techniques that adversaries use to disrupt availability or compromise integrity.",
    },
]

MITRE_TECHNIQUES = [
    # Initial Access
    {
        "technique_id": "T1110.001",
        "name": "Password Guessing / Brute Force",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "description": "Adversaries may attempt to authenticate by trying many passwords against one or more accounts without knowing the password in advance.",
        "is_covered": True,
        "rule_code": "RULE-AUTH-001",
        "severity": "HIGH",
        "data_sources_needed": [
            "Logon Session: Logon Session Creation (Event 4624)",
            "User Account: User Account Authentication (Event 4625)",
            "Active Directory: Directory Service Access"
        ],
        "soc_analyst_significance": (
            "Detecting multiple failed logon attempts followed immediately by a successful logon is a hallmark of brute force or password spraying. "
            "A fast triage step is checking whether the succeeding authentication originated from the same IP and whether MFA was enforced."
        ),
        "detection_logic_summary": "Sliding window tracking >= 5 Event 4625 within 15 mins followed by Event 4624 from identical Source IP.",
    },
    {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, or Privilege Escalation.",
        "is_covered": True,
        "rule_code": "RULE-AUTH-002",
        "severity": "MEDIUM",
        "data_sources_needed": [
            "Logon Session: Logon Session Creation",
            "Network Traffic: Network Connection Creation",
            "Azure AD Sign-in Logs"
        ],
        "soc_analyst_significance": (
            "Valid accounts blend in with legitimate user activity. An alert on external interactive logon requires analyzing geographical baseline, "
            "VPN logs, and user travel authorizations."
        ),
        "detection_logic_summary": "LogonType 10 or 3 from non-RFC1918 public IP addresses.",
    },
    {
        "technique_id": "T1566.001",
        "name": "Spearphishing Attachment",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "description": "Adversaries may send spearphishing emails with a malicious attachment in an attempt to gain access to victim systems.",
        "is_covered": True,
        "rule_code": "RULE-PROC-002",
        "severity": "HIGH",
        "data_sources_needed": [
            "Process: Process Creation (Sysmon EID 1 / Event 4688)",
            "File: File Creation (Sysmon EID 11)",
            "Application Log: Email Gateway Telemetry"
        ],
        "soc_analyst_significance": (
            "Malicious attachments frequently rely on macro code or CVE exploits in Office applications spawning cmd.exe, powershell.exe, or wscript.exe. "
            "Word or Excel should never spawn an interactive shell under standard business operations."
        ),
        "detection_logic_summary": "Parent process in [WINWORD.EXE, EXCEL.EXE, POWERPNT.EXE] spawning shell binaries.",
    },

    # Execution
    {
        "technique_id": "T1059.001",
        "name": "PowerShell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution, staging payloads, and defense evasion.",
        "is_covered": True,
        "rule_code": "RULE-PROC-001",
        "severity": "HIGH",
        "data_sources_needed": [
            "Command: Command Execution (Sysmon EID 1 / Event 4688)",
            "Script: Script Block Execution (PowerShell EID 4104)",
            "Module: Module Load (Sysmon EID 7)"
        ],
        "soc_analyst_significance": (
            "PowerShell download cradles (DownloadString, WebClient) allow adversaries to execute in-memory malware without writing files to disk. "
            "Checking PowerShell Script Block Logging (EID 4104) is essential to de-obfuscate base64 payloads."
        ),
        "detection_logic_summary": "Process CommandLine containing download cradle primitives or encoded command flags.",
    },
    {
        "technique_id": "T1059.003",
        "name": "Windows Command Shell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "description": "Adversaries may abuse cmd.exe to execute commands, batch scripts, and discovery utilities.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Process: Process Creation", "Command: Command Execution"],
        "soc_analyst_significance": "Frequently used as initial interactive shell spawned by web shells or exploit stagers.",
        "detection_logic_summary": None,
    },
    {
        "technique_id": "T1204.002",
        "name": "User Execution: Malicious File",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "description": "An adversary may rely upon a user opening a malicious file received via email, web download, or removable storage.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Process: Process Creation", "File: File Modification"],
        "soc_analyst_significance": "Crucial context for confirming whether malware was executed deliberately or accidentally by an end-user.",
        "detection_logic_summary": None,
    },

    # Persistence
    {
        "technique_id": "T1053.005",
        "name": "Scheduled Task/Job",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "description": "Adversaries may abuse task scheduling functionality in Windows (schtasks) to facilitate initial or recurring execution of malicious code.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Command: Command Execution", "Scheduled Job: Scheduled Job Creation (Event 4698)"],
        "soc_analyst_significance": "Scheduled tasks are one of the most common persistence methods used by ransomware operators and APTs.",
        "detection_logic_summary": None,
    },
    {
        "technique_id": "T1547.001",
        "name": "Registry Run Keys / Startup Folder",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "description": "Adversaries may achieve persistence by adding a program to run upon user logon via registry Run keys.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Windows Registry: Registry Key Modification (Sysmon EID 13)"],
        "soc_analyst_significance": "Reviewing Run keys in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run is a standard forensic triage step.",
        "detection_logic_summary": None,
    },

    # Privilege Escalation
    {
        "technique_id": "T1098",
        "name": "Account Manipulation",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
        "description": "Adversaries may manipulate accounts to maintain access, add credentials, or elevate privileges into privileged groups like Domain Admins.",
        "is_covered": True,
        "rule_code": "RULE-PRIV-001",
        "severity": "CRITICAL",
        "data_sources_needed": [
            "Active Directory: Directory Service Changes (Event 4728, 4732, 4756)",
            "User Account: User Account Modification"
        ],
        "soc_analyst_significance": (
            "Adding an unprivileged account to high-value groups like Domain Admins or Enterprise Admins is often the penultimate step before "
            "enterprise-wide domain dominance or ransomware deployment."
        ),
        "detection_logic_summary": "Windows Security Event 4728 or 4732 with TargetGroupName matching privileged groups.",
    },
    {
        "technique_id": "T1548.002",
        "name": "Bypass User Account Control",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
        "description": "Adversaries may bypass UAC mechanisms to elevate process privileges without prompting the user.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Process: Process Creation", "Windows Registry: Registry Key Modification"],
        "soc_analyst_significance": "Allows malware running under standard integrity to escalate to high integrity silently.",
        "detection_logic_summary": None,
    },

    # Defense Evasion
    {
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "description": "Adversaries may attempt to make an executable or script difficult to discover or analyze by encrypting, encoding, or packing.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Script: Script Block Execution", "Command: Command Execution"],
        "soc_analyst_significance": "Base64, XOR, or environment variable concatenation designed to evade signature-based AV/EDR detection.",
        "detection_logic_summary": None,
    },
    {
        "technique_id": "T1562.001",
        "name": "Disable or Modify Tools",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "description": "Adversaries may disable security software or audit logging (e.g. stopping WinDefend or clearing security logs).",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Service: Service Stop (Event 7036)", "Windows Event Log: Event Log Cleared (Event 1102)"],
        "soc_analyst_significance": "Clearing the Windows Security log (Event 1102) is an immediate P1 indicator of an active adversary covering tracks.",
        "detection_logic_summary": None,
    },

    # Credential Access
    {
        "technique_id": "T1003.001",
        "name": "LSASS Memory Dump",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS).",
        "is_covered": True,
        "rule_code": "RULE-CRED-001",
        "severity": "CRITICAL",
        "data_sources_needed": [
            "Process: Process Access (Sysmon EID 10)",
            "File: File Creation (Sysmon EID 11)",
            "Process: Process Creation"
        ],
        "soc_analyst_significance": (
            "LSASS holds plaintext passwords, NTLM hashes, and Kerberos tickets for logged-in sessions. Tools like Mimikatz or procdump access "
            "LSASS with PROCESS_VM_READ / PROCESS_QUERY_INFORMATION rights. This is a critical true-positive indicator requiring immediate host isolation."
        ),
        "detection_logic_summary": "Sysmon Event ID 10 with TargetImage ending with lsass.exe and GrantedAccess mask containing VM read rights.",
    },
    {
        "technique_id": "T1558.003",
        "name": "Kerberoasting",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries may request Kerberos service tickets (TGS) with weak encryption to crack service account passwords offline.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Active Directory: Kerberos Service Ticket Request (Event 4769)"],
        "soc_analyst_significance": "Look for Ticket Encryption Type 0x17 (RC4) requested for Service Principal Names (SPNs).",
        "detection_logic_summary": None,
    },

    # Discovery
    {
        "technique_id": "T1087.002",
        "name": "Domain Account Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "description": "Adversaries may attempt to get a listing of domain accounts using utilities like 'net user /domain' or LDAP queries.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Process: Process Creation", "Network Traffic: Network Connection Creation"],
        "soc_analyst_significance": "Common discovery command run immediately after achieving an initial foothold.",
        "detection_logic_summary": None,
    },
    {
        "technique_id": "T1018",
        "name": "Remote System Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "description": "Adversaries may attempt to get a listing of other systems by IP address, hostname, or other logical identifier on a network.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Command: Command Execution", "Network Traffic: Network Traffic Flow"],
        "soc_analyst_significance": "Scanning internal subnets (port 445, 3389) to identify high-value targets like Domain Controllers.",
        "detection_logic_summary": None,
    },

    # Lateral Movement
    {
        "technique_id": "T1021.002",
        "name": "SMB / Windows Admin Shares",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "description": "Adversaries may use valid accounts to interact with remote network shares (C$, ADMIN$) to move laterally and stage payloads.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Network Share: Network Share Access (Event 5140, 5145)", "Logon Session: Logon Session Creation (Event 4624 Type 3)"],
        "soc_analyst_significance": "Pivoting via PsExec or Impacket using administrative shares over port 445.",
        "detection_logic_summary": None,
    },
    {
        "technique_id": "T1021.001",
        "name": "Remote Desktop Protocol",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "description": "Adversaries may log into an interactive remote desktop session using RDP (port 3389) to navigate internal systems.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["Logon Session: Logon Session Creation (Event 4624 Type 10)"],
        "soc_analyst_significance": "Look for unexpected interactive RDP sessions between workstations rather than via jump hosts.",
        "detection_logic_summary": None,
    },

    # Collection
    {
        "technique_id": "T1005",
        "name": "Data from Local System",
        "tactic_id": "TA0009",
        "tactic_name": "Collection",
        "description": "Adversaries may search local system sources, such as the file system or database, to find files of interest.",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["File: File Access", "Command: Command Execution"],
        "soc_analyst_significance": "Searching for terms like 'password', 'budget', 'confidential', or sensitive documents.",
        "detection_logic_summary": None,
    },

    # Command and Control
    {
        "technique_id": "T1071.001",
        "name": "Web Protocols (HTTP/HTTPS)",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols associated with web traffic to evade network detection.",
        "is_covered": True,
        "rule_code": "RULE-NET-001",
        "severity": "HIGH",
        "data_sources_needed": [
            "Network Traffic: Network Connection Creation (Sysmon EID 3)",
            "Network Traffic: Network Traffic Flow (Firewall logs)",
            "Proxy: Web Proxy Telemetry"
        ],
        "soc_analyst_significance": (
            "C2 beacons frequently use standard or non-standard ports to connect to external attacker IP addresses. "
            "Correlating beacon frequency and payload sizes helps distinguish legitimate web browsing from C2 channels."
        ),
        "detection_logic_summary": "Sysmon Event 3 connection to suspicious non-standard ports (4444, 1337, 8888, 9001) or known C2 IPs.",
    },

    # Exfiltration
    {
        "technique_id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
        "description": "Adversaries may steal data by exfiltrating it over a different protocol than that used for command and control.",
        "is_covered": True,
        "rule_code": "RULE-EXFIL-001",
        "severity": "HIGH",
        "data_sources_needed": [
            "Network Traffic: Network Traffic Content",
            "Network Traffic: Network Traffic Flow (NetFlow / Egress Gateway)"
        ],
        "soc_analyst_significance": (
            "Mass outbound byte transfer (>50MB) within a short window indicates staging and extraction of sensitive IP or databases. "
            "Verifying destination IP ownership, hosting provider, and whether cloud storage (MEGA, Dropbox) was targeted is paramount."
        ),
        "detection_logic_summary": "Total outbound byte volume exceeding 50MB to external IP within a 10-minute window.",
    },

    # Impact
    {
        "technique_id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "description": "Adversaries may encrypt data on target systems to interrupt availability to system and network resources (Ransomware).",
        "is_covered": False,
        "rule_code": None,
        "severity": None,
        "data_sources_needed": ["File: File Modification (mass rapid file renames with novel extensions)"],
        "soc_analyst_significance": "Final stage of double-extortion ransomware attacks. Requires immediate automated network killswitch.",
        "detection_logic_summary": None,
    },
]


class MitreCatalogService:
    @staticmethod
    def get_tactics() -> List[Dict[str, Any]]:
        return MITRE_TACTICS

    @staticmethod
    def get_techniques() -> List[Dict[str, Any]]:
        return MITRE_TECHNIQUES

    @staticmethod
    def get_matrix() -> Dict[str, Any]:
        tactics_list = []
        total_covered = sum(1 for t in MITRE_TECHNIQUES if t["is_covered"])
        total_techniques = len(MITRE_TECHNIQUES)

        for tactic in MITRE_TACTICS:
            t_techs = [
                {
                    "technique_id": t["technique_id"],
                    "name": t["name"],
                    "tactic_id": t["tactic_id"],
                    "tactic_name": t["tactic_name"],
                    "is_covered": t["is_covered"],
                    "rule_code": t["rule_code"],
                    "severity": t["severity"],
                }
                for t in MITRE_TECHNIQUES
                if t["tactic_id"] == tactic["id"]
            ]
            covered_count = sum(1 for t in t_techs if t["is_covered"])
            tactics_list.append({
                "tactic_id": tactic["id"],
                "tactic_name": tactic["name"],
                "description": tactic["description"],
                "total_techniques": len(t_techs),
                "covered_techniques": covered_count,
                "techniques": t_techs,
            })

        return {
            "total_tactics": len(MITRE_TACTICS),
            "total_techniques": total_techniques,
            "covered_techniques": total_covered,
            "coverage_percentage": round((total_covered / total_techniques) * 100, 1) if total_techniques else 0,
            "tactics": tactics_list,
        }

    @staticmethod
    def get_technique_by_id(technique_id: str) -> Optional[Dict[str, Any]]:
        clean_id = technique_id.upper()
        for t in MITRE_TECHNIQUES:
            if t["technique_id"].upper() == clean_id:
                res = dict(t)
                res["mitre_url"] = f"https://attack.mitre.org/techniques/{clean_id.replace('.', '/')}"
                return res
        return None
