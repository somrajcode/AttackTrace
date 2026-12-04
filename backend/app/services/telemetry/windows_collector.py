from datetime import datetime, timezone
import getpass
import json
import logging
import os
import platform
import re
import socket
import subprocess
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.event import SecurityEvent
from app.models.integration import ProviderSyncState, IntegrationAuditLog
from app.models.user import User
from app.services.correlation.engine import CorrelationEngine
from app.services.detection.engine import DetectionEngine
from app.services.threat_intel.base import is_private_or_reserved_ip
from app.services.threat_intel.enricher import EventEnrichmentService

logger = logging.getLogger("attacktrace.live_telemetry")

WIN_EPOCH_RE = re.compile(r"/Date\((\d+)\)/")
IP_IN_TEXT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _parse_win_date(val: Any) -> datetime:
    """Convert PowerShell JSON /Date(ms)/ or ISO timestamp into UTC datetime."""
    if not val:
        return datetime.now(timezone.utc)
    if isinstance(val, str):
        m = WIN_EPOCH_RE.search(val)
        if m:
            ms = int(m.group(1))
            return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return datetime.now(timezone.utc)


def _run_powershell_json(ps_script: str, timeout: int = 12) -> List[Dict[str, Any]]:
    """Execute a read-only PowerShell command and return parsed JSON records."""
    if platform.system() != "Windows":
        return []
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    out = (proc.stdout or "").strip()
    if not out:
        return []
    parsed = json.loads(out)
    if isinstance(parsed, dict):
        return [parsed]
    return parsed if isinstance(parsed, list) else []


class WindowsLiveTelemetryCollector:
    """
    Collects genuine real-time host telemetry from the local Windows machine:
    1. Active external TCP connections mapped to local processes (Get-NetTCPConnection + Get-Process)
    2. Windows Event Logs (System, Application, Microsoft-Windows-PowerShell/Operational)

    All collected records are strictly tagged is_simulated=False, source_system='windows_host',
    deduplicated by external_event_id, enriched with AlienVault OTX, and evaluated by
    DetectionEngine & CorrelationEngine so live incidents appear automatically.
    """

    PROVIDER_NAME = "windows_live"

    def __init__(self, db: Session):
        self.db = db

    def _get_or_create_state(self) -> ProviderSyncState:
        row = (
            self.db.query(ProviderSyncState)
            .filter(ProviderSyncState.provider_name == self.PROVIDER_NAME)
            .first()
        )
        if not row:
            row = ProviderSyncState(
                provider_name=self.PROVIDER_NAME,
                enabled=bool(settings.LIVE_TELEMETRY_ENABLED),
                status="CONNECTED" if platform.system() == "Windows" else "UNSUPPORTED",
                metadata_json={},
            )
            self.db.add(row)
            self.db.flush()
        return row

    def is_enabled(self) -> bool:
        row = self._get_or_create_state()
        meta = row.metadata_json or {}
        if isinstance(meta, dict) and "enabled_override" in meta:
            return bool(meta["enabled_override"])
        return bool(settings.LIVE_TELEMETRY_ENABLED)

    def set_enabled(self, enabled: bool, actor: Optional[User] = None) -> Dict[str, Any]:
        row = self._get_or_create_state()
        meta = dict(row.metadata_json or {})
        meta["enabled_override"] = bool(enabled)
        row.metadata_json = meta
        row.enabled = bool(enabled)
        row.status = "CONNECTED" if enabled else "DISABLED"
        self.db.add(
            IntegrationAuditLog(
                provider_name=self.PROVIDER_NAME,
                action="UPDATE_CONFIG",
                status="SUCCESS",
                actor_username=actor.username if actor else "system",
                records_processed=0,
                details={"enabled": bool(enabled)},
            )
        )
        self.db.commit()
        return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        row = self._get_or_create_state()
        enabled = self.is_enabled()
        live_events_count = (
            self.db.query(SecurityEvent)
            .filter(SecurityEvent.source_system == "windows_host")
            .count()
        )
        live_matched_count = (
            self.db.query(SecurityEvent)
            .filter(
                SecurityEvent.source_system == "windows_host",
                SecurityEvent.threat_intel_matches_count > 0,
            )
            .count()
        )
        self.db.commit()
        return {
            "provider_name": self.PROVIDER_NAME,
            "os": platform.system(),
            "hostname": socket.gethostname(),
            "enabled": enabled,
            "interval_seconds": int(settings.LIVE_TELEMETRY_INTERVAL_SECONDS or 30),
            "status": row.status if enabled else "DISABLED",
            "last_sync_at": row.last_sync_at,
            "last_success_at": row.last_success_at,
            "live_events_count": live_events_count,
            "live_otx_matched_count": live_matched_count,
            "records_synced_total": row.records_synced_total,
            "last_error": row.last_error,
        }

    def _collect_windows_events(self, max_per_log: int = 8) -> List[Dict[str, Any]]:
        ps = f"""
$logs = @('System', 'Application', 'Microsoft-Windows-PowerShell/Operational')
$items = @()
foreach ($log in $logs) {{
  try {{
    $evts = Get-WinEvent -LogName $log -MaxEvents {int(max_per_log)} -ErrorAction SilentlyContinue
    foreach ($e in $evts) {{
      $items += [PSCustomObject]@{{
        LogName = $log
        RecordId = $e.RecordId
        EventId = $e.Id
        Provider = $e.ProviderName
        Level = $e.LevelDisplayName
        LevelCode = $e.Level
        Machine = $e.MachineName
        TimeCreated = $e.TimeCreated
        Message = if ($e.Message) {{ $e.Message.Substring(0, [Math]::Min(600, $e.Message.Length)) }} else {{ '' }}
      }}
    }}
  }} catch {{}}
}}
$items | ConvertTo-Json -Compress -Depth 3
"""
        return _run_powershell_json(ps, timeout=14)

    def _collect_network_connections(self, max_conns: int = 12) -> List[Dict[str, Any]]:
        ps = f"""
$procs = @{{}}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {{ $procs[$_.Id] = $_.ProcessName }}
$conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
  Where-Object {{ $_.RemoteAddress -notin @('127.0.0.1', '::1', '0.0.0.0', '::') }} |
  Select-Object -First {int(max_conns)} LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess
$out = @()
foreach ($c in $conns) {{
  $pname = if ($procs.ContainsKey([int]$c.OwningProcess)) {{ $procs[[int]$c.OwningProcess] }} else {{ 'unknown' }}
  $out += [PSCustomObject]@{{
    LocalAddress = $c.LocalAddress
    LocalPort = $c.LocalPort
    RemoteAddress = $c.RemoteAddress
    RemotePort = $c.RemotePort
    ProcessId = $c.OwningProcess
    ProcessName = $pname
  }}
}}
$out | ConvertTo-Json -Compress -Depth 3
"""
        return _run_powershell_json(ps, timeout=12)

    def collect_and_process(self, actor: Optional[User] = None, force: bool = False) -> Dict[str, Any]:
        """Collect real Windows host events + network sockets, enrich with OTX, run detections & correlation."""
        state = self._get_or_create_state()
        if not force and not self.is_enabled():
            return {"collected": 0, "skipped": True, "reason": "Live telemetry disabled"}

        now_utc = datetime.now(timezone.utc)
        hostname = socket.gethostname()
        username = os.environ.get("USERNAME") or getpass.getuser()
        ingested_events: List[SecurityEvent] = []
        errors: List[str] = []

        # 1. Windows Event Logs
        try:
            win_events = self._collect_windows_events(max_per_log=8)
            for item in win_events:
                log_name = str(item.get("LogName") or "System")
                rec_id = item.get("RecordId")
                if rec_id is None:
                    continue
                ext_id = f"winlog:{log_name}:{rec_id}"
                if self.db.query(SecurityEvent.id).filter(SecurityEvent.external_event_id == ext_id).first():
                    continue

                lvl_code = item.get("LevelCode")
                lvl_name = str(item.get("Level") or "").lower()
                if lvl_code in (1, 2) or "error" in lvl_name or "critical" in lvl_name:
                    sev = "HIGH"
                elif lvl_code == 3 or "warning" in lvl_name:
                    sev = "MEDIUM"
                else:
                    sev = "INFORMATIONAL"

                msg = str(item.get("Message") or "").strip()
                is_ps = "powershell" in log_name.lower()
                found_ips = [ip for ip in IP_IN_TEXT_RE.findall(msg) if not is_private_or_reserved_ip(ip)]

                ev = SecurityEvent(
                    external_event_id=ext_id,
                    source_system="windows_host",
                    external_rule_id=str(item.get("EventId") or ""),
                    timestamp=_parse_win_date(item.get("TimeCreated")),
                    source_type="powershell" if is_ps else "windows_eventlog",
                    event_category="process" if is_ps else "system",
                    event_id_code=str(item.get("EventId") or "0"),
                    username=username,
                    hostname=str(item.get("Machine") or hostname),
                    source_ip=found_ips[0] if found_ips else None,
                    process_name="powershell.exe" if is_ps else str(item.get("Provider") or ""),
                    process_command_line=msg[:500] if is_ps and msg else None,
                    event_description=f"[{log_name}] {item.get('Provider')}: {msg[:400]}" if msg else f"[{log_name}] Event {item.get('EventId')}",
                    severity=sev,
                    is_simulated=False,
                    enrichment_status="NOT_CHECKED",
                    raw_payload=item,
                )
                self.db.add(ev)
                self.db.flush()
                ingested_events.append(ev)
        except Exception as exc:
            errors.append(f"EventLog error: {type(exc).__name__}")

        # 2. Active Network Connections
        try:
            conns = self._collect_network_connections(max_conns=12)
            # 15-minute bucket avoids redundant rows for persistent HTTPS sockets
            bucket = int(now_utc.timestamp() // 900)
            for c in conns:
                remote_ip = str(c.get("RemoteAddress") or "").strip()
                remote_port = c.get("RemotePort")
                proc_name = str(c.get("ProcessName") or "unknown")
                if not remote_ip:
                    continue
                ext_id = f"winnet:{remote_ip}:{remote_port}:{proc_name}:{bucket}"
                if self.db.query(SecurityEvent.id).filter(SecurityEvent.external_event_id == ext_id).first():
                    continue

                is_pub = not is_private_or_reserved_ip(remote_ip)
                sev = "MEDIUM" if (is_pub and int(remote_port or 0) in (4444, 1337, 8888, 3389, 22)) else "INFORMATIONAL"
                ev = SecurityEvent(
                    external_event_id=ext_id,
                    source_system="windows_host",
                    timestamp=now_utc,
                    source_type="firewall_network",
                    event_category="network",
                    event_id_code="3",
                    username=username,
                    hostname=hostname,
                    destination_ip=remote_ip,
                    destination_port=int(remote_port) if remote_port else None,
                    process_name=f"{proc_name}.exe" if not proc_name.endswith(".exe") else proc_name,
                    event_description=f"Live Windows TCP connection from {proc_name} (PID {c.get('ProcessId')}) to {remote_ip}:{remote_port}",
                    severity=sev,
                    is_simulated=False,
                    enrichment_status="NOT_CHECKED",
                    raw_payload=c,
                )
                self.db.add(ev)
                self.db.flush()
                ingested_events.append(ev)
        except Exception as exc:
            errors.append(f"NetTCP error: {type(exc).__name__}")

        self.db.commit()

        # 3. Auto-enrich new live events against AlienVault OTX / configured Threat Intel (cache-respecting)
        enriched_matches = 0
        try:
            enricher = EventEnrichmentService(self.db)
            for ev in ingested_events:
                res = enricher.enrich_event(ev)
                enriched_matches += int(res.get("matches_count") or 0)
        except Exception as exc:
            errors.append(f"OTX enrich error: {type(exc).__name__}")

        # 4. Run DetectionEngine & CorrelationEngine so live threats produce Incidents automatically
        alerts_generated = 0
        incidents_created = 0
        try:
            det = DetectionEngine(self.db).evaluate_all()
            alerts_generated = int(det.get("alerts_generated") or 0)
            corr = CorrelationEngine(self.db).run_correlation()
            incidents_created = int(corr.get("incidents_created") or 0)
        except Exception as exc:
            errors.append(f"Pipeline error: {type(exc).__name__}")

        state.last_sync_at = now_utc
        if not errors:
            state.status = "CONNECTED"
            state.last_success_at = now_utc
            state.last_error = None
        else:
            state.status = "DEGRADED"
            state.last_error = "; ".join(errors)
        state.records_synced_total += len(ingested_events)
        self.db.commit()

        return {
            "collected": len(ingested_events),
            "otx_matches": enriched_matches,
            "alerts_generated": alerts_generated,
            "incidents_created": incidents_created,
            "errors": errors,
            "synced_at": now_utc,
        }
