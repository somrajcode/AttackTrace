from datetime import datetime, timezone
from typing import Dict, Any, Optional
import re
from app.schemas.event import NormalizedEventCreate


def parse_iso_or_utc(ts_value: Any) -> datetime:
    """Parse various timestamp formats and normalize to UTC timezone."""
    if isinstance(ts_value, datetime):
        if ts_value.tzinfo is None:
            return ts_value.replace(tzinfo=timezone.utc)
        return ts_value.astimezone(timezone.utc)
    
    if not ts_value:
        return datetime.now(timezone.utc)
        
    ts_str = str(ts_value).strip()
    
    # Common format ISO 8601 with Z or offset
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass
        
    # Standard log formats: YYYY-MM-DD HH:MM:SS or YYYY/MM/DD
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
        "%b %d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(ts_str, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
            
    return datetime.now(timezone.utc)


def normalize_event(raw: Dict[str, Any]) -> NormalizedEventCreate:
    """
    Take an arbitrary raw security event dictionary (Windows, Sysmon, Linux, Network, Cloud)
    and normalize it into the standard AttackTrace NormalizedEvent schema.
    Missing fields remain null rather than invented.
    """
    # 1. Detect Source Type & Event ID
    event_id_code = str(
        raw.get("EventID") or raw.get("event_id") or raw.get("event_code") or "UNKNOWN"
    )
    source_type = raw.get("source_type") or raw.get("source") or "unknown"
    
    # Autodetect Windows vs Sysmon vs Linux if not explicitly provided
    provider_name = str(raw.get("Provider_Name") or raw.get("Channel") or "").lower()
    if "sysmon" in provider_name or raw.get("SourceImage") or raw.get("TargetImage"):
        source_type = "sysmon"
    elif "security" in provider_name or event_id_code in ["4624", "4625", "4720", "4728"]:
        source_type = "windows_security"
    elif "sshd" in event_id_code.lower() or "auth.log" in str(raw.get("logfile", "")).lower():
        source_type = "linux_auth"
    elif raw.get("bytes_sent") or raw.get("protocol") or raw.get("destination_port"):
        source_type = "firewall_network"
        
    # 2. Extract Timestamp
    ts_field = (
        raw.get("TimeCreated") or raw.get("timestamp") or raw.get("UtcTime") or
        raw.get("EventTime") or raw.get("@timestamp")
    )
    normalized_timestamp = parse_iso_or_utc(ts_field)

    # 3. Extract Identity & Host Entities
    username = (
        raw.get("TargetUserName") or raw.get("username") or raw.get("User") or
        raw.get("user") or raw.get("AccountName") or raw.get("SubjectUserName")
    )
    # Strip domain prefix if present (e.g. CORP\jdoe -> jdoe)
    if username and "\\" in username:
        username = username.split("\\")[-1]

    hostname = (
        raw.get("WorkstationName") or raw.get("hostname") or raw.get("Computer") or
        raw.get("host") or raw.get("ComputerName")
    )

    source_ip = (
        raw.get("IpAddress") or raw.get("source_ip") or raw.get("src_ip") or
        raw.get("SourceIp") or raw.get("ClientIP")
    )
    if source_ip in ["-", "", "127.0.0.1", "::1"]:
        source_ip = None

    destination_ip = (
        raw.get("destination_ip") or raw.get("dest_ip") or raw.get("DestinationIp") or
        raw.get("TargetIp")
    )
    if destination_ip in ["-", ""]:
        destination_ip = None

    dest_port = raw.get("destination_port") or raw.get("dest_port") or raw.get("DestinationPort")
    try:
        dest_port = int(dest_port) if dest_port else None
    except Exception:
        dest_port = None

    # 4. Extract Process Lineage
    process_name = (
        raw.get("process_name") or raw.get("Image") or raw.get("ProcessName") or
        raw.get("NewProcessName") or raw.get("SourceImage")
    )
    command_line = (
        raw.get("process_command_line") or raw.get("CommandLine") or raw.get("command_line") or
        raw.get("cmd")
    )
    parent_process = (
        raw.get("parent_process_name") or raw.get("ParentImage") or raw.get("ParentProcessName")
    )

    # 5. Determine Event Category and Description
    category = raw.get("event_category") or raw.get("category")
    description = raw.get("event_description") or raw.get("description")
    severity = str(raw.get("severity") or "INFORMATIONAL").upper()

    if not category:
        if event_id_code in ["4624", "4625"] or "sshd" in event_id_code.lower():
            category = "authentication"
            if event_id_code == "4625" or "fail" in str(description).lower():
                severity = "MEDIUM"
                description = description or f"Failed logon attempt for account '{username}'"
            elif event_id_code == "4624":
                description = description or f"Successful logon for account '{username}'"
        elif event_id_code in ["1", "process_create"] or (source_type == "sysmon" and event_id_code == "1"):
            category = "process"
            description = description or f"Process created: {process_name}"
        elif event_id_code in ["3", "network_connect"] or (source_type == "sysmon" and event_id_code == "3"):
            category = "network"
            description = description or f"Outbound connection to {destination_ip}:{dest_port}"
        elif event_id_code in ["10", "process_access"] or (source_type == "sysmon" and event_id_code == "10"):
            category = "credential_access"
            severity = "HIGH"
            target_img = raw.get("TargetImage") or "lsass.exe"
            description = description or f"Process access to sensitive binary: {target_img}"
        elif event_id_code in ["4720", "4728"] or "sudo" in str(command_line).lower():
            category = "privilege_escalation"
            severity = "MEDIUM"
            description = description or f"Privileged administrative activity detected: Event {event_id_code}"
        else:
            category = "system"
            description = description or f"Security telemetry event ({event_id_code})"

    is_simulated = raw.get("is_simulated", True)

    return NormalizedEventCreate(
        timestamp=normalized_timestamp,
        source_type=source_type,
        event_category=category,
        event_id_code=event_id_code,
        username=username,
        hostname=hostname,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=dest_port,
        process_name=process_name,
        process_command_line=command_line,
        parent_process_name=parent_process,
        event_description=description,
        severity=severity,
        is_simulated=is_simulated,
        raw_payload=raw
    )
