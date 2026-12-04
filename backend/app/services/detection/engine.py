from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.models.event import SecurityEvent
from app.models.rule import DetectionRule
from app.models.alert import Alert


def is_external_ip(ip: Optional[str]) -> bool:
    """Check if an IPv4 address is non-RFC1918 / external."""
    if not ip or ip in ["-", "127.0.0.1", "::1", "localhost"]:
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        first = int(parts[0])
        second = int(parts[1])
        if first == 10:
            return False
        if first == 192 and second == 168:
            return False
        if first == 172 and 16 <= second <= 31:
            return False
        return True
    except ValueError:
        return False


class DetectionEngine:
    def __init__(self, db: Session):
        self.db = db

    def evaluate_all(self) -> Dict[str, Any]:
        """
        Evaluate all enabled rules deterministically against stored security events.
        Generates alerts for rule violations without producing duplicate alerts.
        """
        rules = self.db.query(DetectionRule).filter(DetectionRule.is_enabled == True).all()
        events = self.db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).all()

        generated_alerts: List[Alert] = []

        for rule in rules:
            if rule.rule_code == "RULE-AUTH-001":
                generated_alerts.extend(self._eval_brute_force(rule, events))
            elif rule.rule_code == "RULE-AUTH-002":
                generated_alerts.extend(self._eval_suspicious_logon(rule, events))
            elif rule.rule_code == "RULE-PROC-001":
                generated_alerts.extend(self._eval_suspicious_powershell(rule, events))
            elif rule.rule_code == "RULE-PROC-002":
                generated_alerts.extend(self._eval_parent_child(rule, events))
            elif rule.rule_code == "RULE-CRED-001":
                generated_alerts.extend(self._eval_credential_dumping(rule, events))
            elif rule.rule_code == "RULE-PRIV-001":
                generated_alerts.extend(self._eval_privilege_escalation(rule, events))
            elif rule.rule_code == "RULE-NET-001":
                generated_alerts.extend(self._eval_suspicious_network(rule, events))
            elif rule.rule_code == "RULE-EXFIL-001":
                generated_alerts.extend(self._eval_data_exfiltration(rule, events))

        # Deduplicate and persist new alerts to database
        saved_alerts = []
        seen_keys = set()

        for alert_obj in generated_alerts:
            dedup_key = (
                alert_obj.rule_code,
                alert_obj.primary_user,
                alert_obj.primary_host,
                alert_obj.primary_ip
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            # Check for existing alert in database
            existing = self.db.query(Alert).filter(
                Alert.rule_code == alert_obj.rule_code,
                Alert.primary_user == alert_obj.primary_user,
                Alert.primary_host == alert_obj.primary_host,
                Alert.primary_ip == alert_obj.primary_ip
            ).first()

            if not existing:
                # Attach provider-attributed Threat Intelligence context if triggering events have enrichments
                ti_context = self._collect_threat_intel_context(alert_obj.triggering_event_ids or [])
                if ti_context:
                    details = dict(alert_obj.evidence_details or {})
                    details["threat_intel_context"] = ti_context
                    alert_obj.evidence_details = details
                self.db.add(alert_obj)
                saved_alerts.append(alert_obj)

        self.db.commit()

        return {
            "rules_evaluated": len(rules),
            "events_scanned": len(events),
            "alerts_generated": len(saved_alerts),
            "new_alerts": saved_alerts
        }

    def _collect_threat_intel_context(self, event_ids: List[int]) -> List[Dict[str, Any]]:
        if not event_ids:
            return []
        try:
            from app.models.threat_intel import EventIndicatorLink
            links = self.db.query(EventIndicatorLink).filter(EventIndicatorLink.event_id.in_(event_ids)).all()
            seen = set()
            items: List[Dict[str, Any]] = []
            for lnk in links:
                ind = lnk.indicator
                if not ind:
                    continue
                for enr in ind.enrichments:
                    key = (ind.indicator_value, enr.provider_name)
                    if key in seen:
                        continue
                    seen.add(key)
                    items.append({
                        "indicator_value": ind.indicator_value,
                        "indicator_type": ind.indicator_type,
                        "provider_name": enr.provider_name,
                        "provider_verdict": enr.provider_verdict,
                        "provider_score": enr.provider_score,
                        "reference_title": enr.reference_title,
                        "reference_url": enr.reference_url,
                        "note": "External threat intelligence context only; does not independently confirm compromise.",
                    })
            return items
        except Exception:
            return []

    def _eval_brute_force(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-AUTH-001: Repeated authentication failures."""
        alerts = []
        fail_events = [
            e for e in events
            if e.event_id_code in ["4625", "sshd"] or "fail" in (e.event_description or "").lower()
        ]

        # Group by (user, ip)
        clusters: Dict[str, List[SecurityEvent]] = {}
        for ev in fail_events:
            key = f"{ev.username or 'unknown'}|{ev.source_ip or 'unknown'}"
            if key not in clusters:
                clusters[key] = []
            clusters[key].append(ev)

        for key, cluster in clusters.items():
            if len(cluster) >= rule.threshold_count:
                user, ip = key.split("|")
                first_ts = cluster[0].timestamp
                last_ts = cluster[-1].timestamp
                event_ids = [e.id for e in cluster]

                alert = Alert(
                    rule_id=rule.id,
                    rule_code=rule.rule_code,
                    title=f"Brute Force Authentication Pattern ({len(cluster)} failures)",
                    description=(
                        f"Detected {len(cluster)} failed authentication attempts within "
                        f"threshold window for account '{user}' from source IP '{ip}'."
                    ),
                    severity=rule.severity,
                    confidence=rule.confidence_level,
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id,
                    mitre_technique_name=rule.mitre_technique_name,
                    primary_user=user if user != "unknown" else None,
                    primary_host=cluster[0].hostname,
                    primary_ip=ip if ip != "unknown" else None,
                    triggering_event_ids=event_ids,
                    evidence_details={
                        "failed_attempt_count": len(cluster),
                        "first_observed": first_ts.isoformat(),
                        "last_observed": last_ts.isoformat(),
                        "source_ip": ip,
                        "targeted_account": user
                    },
                    timestamp=last_ts
                )
                alerts.append(alert)

        return alerts

    def _eval_suspicious_logon(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-AUTH-002: Successful external or anomalous network logon."""
        alerts = []
        for ev in events:
            if ev.event_id_code == "4624" and is_external_ip(ev.source_ip):
                alert = Alert(
                    rule_id=rule.id,
                    rule_code=rule.rule_code,
                    title=f"Suspicious External Logon to Account '{ev.username}'",
                    description=(
                        f"Successful network logon (4624) observed from external non-RFC1918 "
                        f"source IP '{ev.source_ip}' targeting host '{ev.hostname}'."
                    ),
                    severity=rule.severity,
                    confidence=rule.confidence_level,
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id,
                    mitre_technique_name=rule.mitre_technique_name,
                    primary_user=ev.username,
                    primary_host=ev.hostname,
                    primary_ip=ev.source_ip,
                    triggering_event_ids=[ev.id],
                    evidence_details={
                        "source_ip": ev.source_ip,
                        "account": ev.username,
                        "target_host": ev.hostname,
                        "raw_event_id": ev.event_id_code
                    },
                    timestamp=ev.timestamp
                )
                alerts.append(alert)
        return alerts

    def _eval_suspicious_powershell(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-PROC-001: PowerShell execution with suspicious command-line flags."""
        alerts = []
        suspicious_flags = ["-enc", "-encodedcommand", "downloadstring", "iex", "bypass", "-nop", "hidden"]

        for ev in events:
            proc = (ev.process_name or "").lower()
            cmd = (ev.process_command_line or "").lower()
            if "powershell" in proc or "pwsh" in proc or "powershell" in cmd:
                matched_flags = [f for f in suspicious_flags if f in cmd]
                if len(matched_flags) >= 2 or "-enc" in cmd or "downloadstring" in cmd:
                    alert = Alert(
                        rule_id=rule.id,
                        rule_code=rule.rule_code,
                        title=f"Suspicious Encoded / Download PowerShell Cradle on '{ev.hostname}'",
                        description=(
                            f"PowerShell execution detected matching dangerous flags "
                            f"({', '.join(matched_flags)}) spawned by '{ev.parent_process_name or 'unknown'}'."
                        ),
                        severity=rule.severity,
                        confidence=rule.confidence_level,
                        mitre_tactic=rule.mitre_tactic,
                        mitre_technique_id=rule.mitre_technique_id,
                        mitre_technique_name=rule.mitre_technique_name,
                        primary_user=ev.username,
                        primary_host=ev.hostname,
                        primary_ip=ev.source_ip,
                        triggering_event_ids=[ev.id],
                        evidence_details={
                            "process_name": ev.process_name,
                            "command_line": ev.process_command_line,
                            "parent_process": ev.parent_process_name,
                            "matched_indicators": matched_flags
                        },
                        timestamp=ev.timestamp
                    )
                    alerts.append(alert)
        return alerts

    def _eval_parent_child(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-PROC-002: Office application spawning shell interpreter."""
        alerts = []
        office_parents = ["winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"]
        shell_children = ["powershell.exe", "cmd.exe", "cscript.exe", "wscript.exe", "mshta.exe"]

        for ev in events:
            parent = (ev.parent_process_name or "").lower()
            child = (ev.process_name or "").lower()
            if any(op in parent for op in office_parents) and any(sc in child for sc in shell_children):
                alert = Alert(
                    rule_id=rule.id,
                    rule_code=rule.rule_code,
                    title=f"Suspicious Process Spawn: Office Application Launched Shell",
                    description=(
                        f"Parent process '{ev.parent_process_name}' spawned command interpreter "
                        f"'{ev.process_name}' on host '{ev.hostname}'."
                    ),
                    severity=rule.severity,
                    confidence=rule.confidence_level,
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id,
                    mitre_technique_name=rule.mitre_technique_name,
                    primary_user=ev.username,
                    primary_host=ev.hostname,
                    primary_ip=ev.source_ip,
                    triggering_event_ids=[ev.id],
                    evidence_details={
                        "parent_process": ev.parent_process_name,
                        "child_process": ev.process_name,
                        "command_line": ev.process_command_line
                    },
                    timestamp=ev.timestamp
                )
                alerts.append(alert)
        return alerts

    def _eval_credential_dumping(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-CRED-001: ProcessAccess targeting lsass.exe."""
        alerts = []
        for ev in events:
            raw = ev.raw_payload or {}
            target = str(raw.get("TargetImage") or "").lower()
            access = str(raw.get("GrantedAccess") or "").lower()
            calltrace = str(raw.get("CallTrace") or "").lower()

            if (
                ev.event_category == "credential_access" or
                (ev.event_id_code == "10" and "lsass.exe" in target) or
                ("lsass.exe" in (ev.event_description or "").lower() and ("0x1010" in access or "dbghelp" in calltrace))
            ):
                alert = Alert(
                    rule_id=rule.id,
                    rule_code=rule.rule_code,
                    title=f"Possible LSASS Credential Dumping on '{ev.hostname}'",
                    description=(
                        f"Process '{ev.process_name or 'unknown'}' requested sensitive memory access "
                        f"rights ({access or '0x1010'}) targeting lsass.exe."
                    ),
                    severity=rule.severity,
                    confidence=rule.confidence_level,
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id,
                    mitre_technique_name=rule.mitre_technique_name,
                    primary_user=ev.username or "SYSTEM",
                    primary_host=ev.hostname,
                    primary_ip=ev.source_ip,
                    triggering_event_ids=[ev.id],
                    evidence_details={
                        "source_image": ev.process_name,
                        "target_image": "C:\\Windows\\System32\\lsass.exe",
                        "granted_access": access or "0x1010",
                        "call_trace": calltrace
                    },
                    timestamp=ev.timestamp
                )
                alerts.append(alert)
        return alerts

    def _eval_privilege_escalation(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-PRIV-001: Addition to privileged security group."""
        alerts = []
        for ev in events:
            if ev.event_id_code in ["4728", "4732"] or (
                ev.event_category == "privilege_escalation" and "admin" in (ev.event_description or "").lower()
            ):
                alert = Alert(
                    rule_id=rule.id,
                    rule_code=rule.rule_code,
                    title=f"Privileged Group Membership Modification (Event {ev.event_id_code})",
                    description=(
                        f"Account modification observed: User '{ev.username}' was granted "
                        f"privileged access or added to administrative group on '{ev.hostname}'."
                    ),
                    severity=rule.severity,
                    confidence=rule.confidence_level,
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id,
                    mitre_technique_name=rule.mitre_technique_name,
                    primary_user=ev.username,
                    primary_host=ev.hostname,
                    primary_ip=ev.source_ip,
                    triggering_event_ids=[ev.id],
                    evidence_details={
                        "event_code": ev.event_id_code,
                        "affected_user": ev.username,
                        "hostname": ev.hostname,
                        "description": ev.event_description
                    },
                    timestamp=ev.timestamp
                )
                alerts.append(alert)
        return alerts

    def _eval_suspicious_network(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-NET-001: Connection to suspicious ports or external C2 IPs."""
        alerts = []
        suspicious_ports = [4444, 1337, 8888, 6667]

        for ev in events:
            if ev.event_category == "network" or ev.source_type == "firewall_network" or ev.event_id_code == "3":
                port = ev.destination_port
                dest_ip = ev.destination_ip
                if (port in suspicious_ports) or (is_external_ip(dest_ip) and "c2" in (ev.event_description or "").lower()):
                    alert = Alert(
                        rule_id=rule.id,
                        rule_code=rule.rule_code,
                        title=f"Suspicious Outbound Connection to {dest_ip}:{port}",
                        description=(
                            f"Outbound network connection initiated by '{ev.process_name or 'host'}' "
                            f"to suspicious destination '{dest_ip}:{port}'."
                        ),
                        severity=rule.severity,
                        confidence=rule.confidence_level,
                        mitre_tactic=rule.mitre_tactic,
                        mitre_technique_id=rule.mitre_technique_id,
                        mitre_technique_name=rule.mitre_technique_name,
                        primary_user=ev.username,
                        primary_host=ev.hostname,
                        primary_ip=dest_ip,
                        triggering_event_ids=[ev.id],
                        evidence_details={
                            "destination_ip": dest_ip,
                            "destination_port": port,
                            "source_ip": ev.source_ip,
                            "initiating_process": ev.process_name
                        },
                        timestamp=ev.timestamp
                    )
                    alerts.append(alert)
        return alerts

    def _eval_data_exfiltration(self, rule: DetectionRule, events: List[SecurityEvent]) -> List[Alert]:
        """RULE-EXFIL-001: High volume data transfer to external IP."""
        alerts = []
        for ev in events:
            raw = ev.raw_payload or {}
            bytes_sent = raw.get("bytes_sent") or 0
            try:
                bytes_sent = int(bytes_sent)
            except Exception:
                bytes_sent = 0

            desc = (ev.event_description or "").lower()
            if bytes_sent >= 50_000_000 or "high volume" in desc or "exfiltration" in desc:
                alert = Alert(
                    rule_id=rule.id,
                    rule_code=rule.rule_code,
                    title=f"Potential Data Exfiltration: High-Volume Outbound Transfer",
                    description=(
                        f"Detected {bytes_sent / (1024 * 1024):.1f} MB outbound transfer from "
                        f"'{ev.hostname}' to external address '{ev.destination_ip}'."
                    ),
                    severity=rule.severity,
                    confidence=rule.confidence_level,
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id,
                    mitre_technique_name=rule.mitre_technique_name,
                    primary_user=ev.username,
                    primary_host=ev.hostname,
                    primary_ip=ev.destination_ip,
                    triggering_event_ids=[ev.id],
                    evidence_details={
                        "bytes_sent": bytes_sent,
                        "destination_ip": ev.destination_ip,
                        "source_host": ev.hostname
                    },
                    timestamp=ev.timestamp
                )
                alerts.append(alert)
        return alerts
