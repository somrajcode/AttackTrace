from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.core.config import settings
from app.core.audit import log_audit_event
from app.models.incident import Incident, InvestigationNote, IncidentEvent
from app.models.alert import Alert
from app.models.response import ResponseAction
from app.models.user import User
from app.models.jira_ticket import JiraTicket, JiraComment, JiraIntegrationSetting
from app.services.jira.client import (
    JiraCloudClient,
    JiraApiError,
    JiraConfigError,
    validate_jira_base_url,
    extract_text_from_adf,
)
from app.services.investigation.decision_engine import IncidentDecisionEngine
from app.services.threat_intel.enricher import EventEnrichmentService


SLA_HOURS_BY_PRIORITY = {
    "highest": 1,
    "critical": 1,
    "high": 4,
    "medium": 24,
    "low": 72,
    "lowest": 72,
}

SEVERITY_TO_JIRA_PRIORITY = {
    "CRITICAL": "Highest",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
}


def parse_jira_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def compute_board_column(status_name: str, status_category: str) -> str:
    """Map real Jira workflow status & category to one of 5 dashboard Kanban columns."""
    s = (status_name or "").strip().lower()
    cat = (status_category or "").strip().lower()

    if cat == "done" or any(k in s for k in ("done", "resolved", "closed", "complete")):
        return "DONE"
    if any(k in s for k in ("escalat", "tier 2", "tier-2", "l2")):
        return "ESCALATED"
    if any(k in s for k in ("contain", "remediat", "mitigat", "block")):
        return "CONTAINMENT"
    if cat == "indeterminate" or any(k in s for k in ("progress", "review", "triage", "investigat")):
        return "IN_PROGRESS"
    return "TO_DO"


def compute_sla_metrics(ticket: JiraTicket, now: Optional[datetime] = None) -> Tuple[bool, str]:
    now_utc = now or datetime.now(timezone.utc)
    if not ticket.sla_due_at:
        return False, "ON_TRACK"

    due = ticket.sla_due_at
    if due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)

    is_done = (ticket.status_category or "").lower() == "done" or ticket.jira_resolved_at is not None
    if is_done:
        resolved_at = ticket.jira_resolved_at or ticket.jira_updated_at or now_utc
        if resolved_at.tzinfo is None:
            resolved_at = resolved_at.replace(tzinfo=timezone.utc)
        breached = resolved_at > due
        return breached, "BREACHED" if breached else "MET"

    if now_utc > due:
        return True, "BREACHED"
    remaining = (due - now_utc).total_seconds()
    if remaining <= 3600:
        return False, "AT_RISK"
    return False, "ON_TRACK"


class JiraSyncEngine:
    """
    Production-oriented synchronization engine between AttackTrace incidents and Atlassian Jira Cloud.
    """

    def __init__(self, db: Session, client: Optional[JiraCloudClient] = None):
        self.db = db
        self._injected_client = client

    def get_status_mapping(self) -> Dict[str, str]:
        mapping = dict(settings.jira_status_map)
        row = self.db.query(JiraIntegrationSetting).first()
        if row and isinstance(row.status_mapping, dict):
            for k, v in row.status_mapping.items():
                mapping[str(k).strip().lower()] = str(v).strip().upper()
        return mapping

    def update_status_mapping(self, new_mapping: Dict[str, str], actor: User) -> Dict[str, str]:
        allowed_incident_statuses = {"NEW", "ACKNOWLEDGED", "INVESTIGATING", "ESCALATED", "RESOLVED", "CLOSED"}
        cleaned: Dict[str, str] = {}
        for jira_status, inc_status in new_mapping.items():
            norm_inc = str(inc_status).strip().upper()
            if norm_inc not in allowed_incident_statuses:
                raise ValueError(f"Unsupported AttackTrace incident status '{inc_status}'.")
            cleaned[str(jira_status).strip().lower()] = norm_inc

        row = self.db.query(JiraIntegrationSetting).first()
        if not row:
            row = JiraIntegrationSetting(
                status_mapping=cleaned,
                updated_by_username=actor.username,
            )
            self.db.add(row)
        else:
            row.status_mapping = cleaned
            row.updated_by_username = actor.username
        self.db.commit()

        log_audit_event(
            analyst_username=actor.username,
            action="JIRA_STATUS_MAPPING_UPDATED",
            target_type="JIRA_SETTINGS",
            details={"mapping_count": len(cleaned)},
        )
        return self.get_status_mapping()

    def get_config_status(self) -> Dict[str, Any]:
        missing = []
        if not (settings.JIRA_BASE_URL or "").strip():
            missing.append("JIRA_BASE_URL")
        if not (settings.JIRA_USER_EMAIL or "").strip():
            missing.append("JIRA_USER_EMAIL")
        if not (settings.JIRA_API_TOKEN or "").strip():
            missing.append("JIRA_API_TOKEN")
        if not (settings.JIRA_PROJECT_KEY or "").strip():
            missing.append("JIRA_PROJECT_KEY")

        config_error = None
        safe_base_url = None
        if settings.JIRA_BASE_URL.strip():
            try:
                safe_base_url = validate_jira_base_url(settings.JIRA_BASE_URL)
            except JiraConfigError as exc:
                config_error = str(exc)

        configured = len(missing) == 0 and config_error is None
        return {
            "configured": configured,
            "base_url": safe_base_url,
            "project_key": (settings.JIRA_PROJECT_KEY or "").strip().upper() or None,
            "user_email": (settings.JIRA_USER_EMAIL or "").strip() or None,
            "webhook_configured": bool((settings.JIRA_WEBHOOK_SECRET or "").strip()),
            "background_sync_enabled": bool(settings.JIRA_ENABLE_BACKGROUND_SYNC),
            "missing_fields": missing,
            "configuration_error": config_error,
            "status_mapping": self.get_status_mapping(),
        }

    def _build_client(self) -> JiraCloudClient:
        if self._injected_client is not None:
            return self._injected_client

        status_info = self.get_config_status()
        if not status_info["configured"]:
            if status_info["configuration_error"]:
                raise JiraConfigError(status_info["configuration_error"])
            missing_str = ", ".join(status_info["missing_fields"])
            raise JiraConfigError(
                f"Jira Cloud integration is not configured. Missing environment variables: {missing_str}"
            )
        return JiraCloudClient(
            base_url=settings.JIRA_BASE_URL,
            user_email=settings.JIRA_USER_EMAIL,
            api_token=settings.JIRA_API_TOKEN,
        )

    def test_connection(self, actor: Optional[User] = None) -> Dict[str, Any]:
        now_utc = datetime.now(timezone.utc)
        cfg = self.get_config_status()
        if not cfg["configured"]:
            return {
                "configured": False,
                "connected": False,
                "project_verified": False,
                "project_key": cfg["project_key"],
                "error": cfg["configuration_error"]
                or f"Missing configuration: {', '.join(cfg['missing_fields'])}",
                "checked_at": now_utc,
            }

        try:
            client = self._build_client()
            myself = client.get_myself()
            project = client.get_project(cfg["project_key"])

            available_statuses: List[str] = []
            try:
                statuses_raw = client.get_project_statuses(cfg["project_key"])
                seen = set()
                for issue_type_entry in statuses_raw:
                    for st in issue_type_entry.get("statuses", []):
                        st_name = st.get("name")
                        if st_name and st_name not in seen:
                            seen.add(st_name)
                            available_statuses.append(st_name)
            except JiraApiError:
                pass

            if actor:
                log_audit_event(
                    analyst_username=actor.username,
                    action="JIRA_CONNECTION_VERIFIED",
                    target_type="JIRA",
                    target_id=cfg["project_key"],
                )

            return {
                "configured": True,
                "connected": True,
                "project_verified": True,
                "project_key": project.get("key", cfg["project_key"]),
                "project_name": project.get("name"),
                "authenticated_user": myself.get("displayName") or myself.get("emailAddress"),
                "available_statuses": available_statuses,
                "error": None,
                "checked_at": now_utc,
            }
        except (JiraConfigError, JiraApiError) as exc:
            return {
                "configured": True,
                "connected": False,
                "project_verified": False,
                "project_key": cfg["project_key"],
                "error": str(exc),
                "checked_at": now_utc,
            }

    def _map_jira_status_to_incident_status(self, status_name: str, status_category: str) -> str:
        mapping = self.get_status_mapping()
        key = (status_name or "").strip().lower()
        if key in mapping:
            return mapping[key]
        cat = (status_category or "").strip().lower()
        if cat == "done":
            return "RESOLVED"
        if cat == "indeterminate":
            return "INVESTIGATING"
        return "NEW"

    def _upsert_issue_from_jira(
        self,
        issue_data: Dict[str, Any],
        incident: Optional[Incident] = None,
        sync_actor: Optional[str] = None,
    ) -> Tuple[JiraTicket, bool, bool]:
        """
        Upsert a real Jira issue payload into the local database and synchronize linked incident status.
        Returns (ticket, created, incident_status_changed).
        """
        now_utc = datetime.now(timezone.utc)
        fields = issue_data.get("fields", {})
        issue_id = str(issue_data.get("id"))
        issue_key = str(issue_data.get("key"))
        project_key = (fields.get("project") or {}).get("key") or (settings.JIRA_PROJECT_KEY or "").strip().upper() or "JIRA"

        base_url = (settings.JIRA_BASE_URL or "").strip().rstrip("/")
        if self._injected_client is not None:
            base_url = self._injected_client.base_url

        status_obj = fields.get("status") or {}
        status_name = status_obj.get("name") or "To Do"
        status_cat = (status_obj.get("statusCategory") or {}).get("name") or "To Do"
        priority_name = (fields.get("priority") or {}).get("name") or "Medium"
        issue_type = (fields.get("issuetype") or {}).get("name") or "Task"

        assignee = fields.get("assignee") or {}
        reporter = fields.get("reporter") or {}
        description_text = extract_text_from_adf(fields.get("description"))

        jira_created = parse_jira_datetime(fields.get("created")) or now_utc
        jira_updated = parse_jira_datetime(fields.get("updated")) or now_utc
        jira_resolved = parse_jira_datetime(fields.get("resolutiondate"))

        sla_hours = SLA_HOURS_BY_PRIORITY.get(priority_name.lower(), 24)
        sla_due = jira_created + timedelta(hours=sla_hours)

        ticket = self.db.query(JiraTicket).filter(
            (JiraTicket.jira_issue_key == issue_key) | (JiraTicket.jira_issue_id == issue_id)
        ).first()

        created = False
        if not ticket:
            created = True
            ticket = JiraTicket(
                incident_id=incident.id if incident else None,
                jira_issue_id=issue_id,
                jira_issue_key=issue_key,
                project_key=project_key,
                jira_url=f"{base_url}/browse/{issue_key}",
                summary=fields.get("summary") or issue_key,
                description=description_text,
                issue_type=issue_type,
                status_name=status_name,
                status_category=status_cat,
                priority_name=priority_name,
                assignee_account_id=assignee.get("accountId"),
                assignee_display_name=assignee.get("displayName"),
                reporter_display_name=reporter.get("displayName"),
                labels=fields.get("labels") or [],
                sla_target_hours=sla_hours,
                sla_due_at=sla_due,
                jira_created_at=jira_created,
                jira_updated_at=jira_updated,
                jira_resolved_at=jira_resolved,
                last_synced_at=now_utc,
                sync_status="SYNCED",
                last_sync_error=None,
            )
            self.db.add(ticket)
        else:
            if incident and ticket.incident_id is None:
                ticket.incident_id = incident.id
            ticket.jira_issue_id = issue_id
            ticket.jira_issue_key = issue_key
            ticket.project_key = project_key
            ticket.jira_url = f"{base_url}/browse/{issue_key}"
            ticket.summary = fields.get("summary") or ticket.summary
            if description_text:
                ticket.description = description_text
            ticket.issue_type = issue_type
            ticket.status_name = status_name
            ticket.status_category = status_cat
            ticket.priority_name = priority_name
            ticket.assignee_account_id = assignee.get("accountId")
            ticket.assignee_display_name = assignee.get("displayName")
            ticket.reporter_display_name = reporter.get("displayName")
            ticket.labels = fields.get("labels") or []
            ticket.sla_target_hours = sla_hours
            ticket.sla_due_at = sla_due
            ticket.jira_created_at = jira_created
            ticket.jira_updated_at = jira_updated
            ticket.jira_resolved_at = jira_resolved
            ticket.last_synced_at = now_utc
            ticket.sync_status = "SYNCED"
            ticket.last_sync_error = None

        self.db.flush()

        # Two-way status synchronization without loops
        incident_changed = False
        linked_incident = incident or (
            self.db.query(Incident).filter(Incident.id == ticket.incident_id).first()
            if ticket.incident_id
            else None
        )
        if linked_incident:
            mapped_status = self._map_jira_status_to_incident_status(status_name, status_cat)
            if linked_incident.status != mapped_status:
                old_status = linked_incident.status
                linked_incident.status = mapped_status
                if mapped_status in ("RESOLVED", "CLOSED") and linked_incident.closed_at is None:
                    linked_incident.closed_at = jira_resolved or now_utc
                elif mapped_status not in ("RESOLVED", "CLOSED"):
                    linked_incident.closed_at = None

                self.db.add(
                    InvestigationNote(
                        incident_id=linked_incident.id,
                        author_name=sync_actor or "Jira Cloud Sync",
                        content=(
                            f"[JIRA STATUS SYNC] Linked Jira ticket {ticket.jira_issue_key} status '{status_name}' "
                            f"updated AttackTrace incident status from {old_status} to {mapped_status}."
                        ),
                        tag="OBSERVATION",
                    )
                )
                incident_changed = True

        return ticket, created, incident_changed

    def _sync_comments_from_jira(self, ticket: JiraTicket, jira_comments: List[Dict[str, Any]]) -> None:
        for jc in jira_comments:
            cid = str(jc.get("id"))
            existing = self.db.query(JiraComment).filter(JiraComment.jira_comment_id == cid).first()
            body_text = extract_text_from_adf(jc.get("body"))
            author_name = (jc.get("author") or {}).get("displayName") or "Jira User"
            created_at = parse_jira_datetime(jc.get("created"))
            if not existing:
                self.db.add(
                    JiraComment(
                        ticket_id=ticket.id,
                        jira_comment_id=cid,
                        author_display_name=author_name,
                        body=body_text,
                        source="JIRA",
                        sync_state="SYNCED",
                        retry_count=0,
                        jira_created_at=created_at,
                    )
                )
            else:
                existing.body = body_text
                existing.author_display_name = author_name
                existing.sync_state = "SYNCED"

    def escalate_incident(
        self,
        incident_id: int,
        actor: User,
        issue_type: str = "Task",
        priority: Optional[str] = None,
        assignee_account_id: Optional[str] = None,
        additional_notes: Optional[str] = None,
        labels: Optional[List[str]] = None,
    ) -> Tuple[JiraTicket, bool]:
        """
        Escalate an AttackTrace incident to a real Jira Cloud issue.
        Prevents duplicate ticket creation: returns (existing_ticket, False) if already linked.
        """
        incident = self.db.query(Incident).filter(Incident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Incident with ID {incident_id} not found.")

        existing = self.db.query(JiraTicket).filter(JiraTicket.incident_id == incident.id).first()
        if existing:
            return existing, False

        client = self._build_client()
        project_key = (settings.JIRA_PROJECT_KEY or "").strip().upper()
        if not project_key:
            raise JiraConfigError("JIRA_PROJECT_KEY is not configured.")

        decision_engine = IncidentDecisionEngine(self.db)
        assessment = decision_engine.assess_incident(incident)

        alert_count = self.db.query(Alert).filter(Alert.incident_id == incident.id).count()
        event_count = self.db.query(IncidentEvent).filter(IncidentEvent.incident_id == incident.id).count()

        desc_lines = [
            f"AttackTrace Incident Escalation: {incident.incident_code}",
            f"Severity: {incident.severity} | Risk Score: {incident.risk_score}/100 | Confidence: {incident.confidence_level}",
            f"Target User: {incident.primary_user or 'N/A'} | Host: {incident.primary_host or 'N/A'} | Source IP: {incident.primary_ip or 'N/A'}",
            f"Observed Window: {incident.first_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC')} - {incident.last_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"Correlated Telemetry: {alert_count} alerts, {event_count} events",
            f"MITRE Tactics: {', '.join(incident.mitre_tactics or ['N/A'])}",
            f"MITRE Techniques: {', '.join(incident.mitre_techniques or ['N/A'])}",
            "",
            "Executive Evidence Summary:",
            assessment.what_happened,
            "",
            f"Analyst Disposition Guidance: {assessment.disposition_title}",
            assessment.disposition_rationale,
        ]

        ti_enrichments = EventEnrichmentService(self.db).get_incident_enrichments(incident.id)
        if ti_enrichments:
            desc_lines.extend(["", "Threat Intelligence Context (AlienVault OTX & Provider-Attributed):"])
            for enr in ti_enrichments[:10]:
                score_str = f" (score={enr['provider_score']})" if enr.get("provider_score") is not None else ""
                meta = enr.get("metadata") or {}
                pulse_id_str = f" [Pulse {meta['pulse_id']}]" if meta.get("pulse_id") else ""
                ref_str = f" — {enr['reference_title']}{pulse_id_str}" if enr.get("reference_title") else pulse_id_str
                url_str = f" [{enr['reference_url']}]" if enr.get("reference_url") else ""
                rel_str = f" | Relevance: {enr.get('analyst_relevance', 'UNREVIEWED')}"
                desc_lines.append(
                    f"- [{enr['indicator_type']}] {enr['indicator_value']} | Provider: {enr['provider_name']} | Verdict: {enr['provider_verdict']}{score_str}{ref_str}{rel_str}{url_str}"
                )

        if additional_notes:
            desc_lines.extend(["", f"Escalation Notes ({actor.username}):", additional_notes])

        merged_labels = ["attacktrace", incident.incident_code, f"severity-{incident.severity.lower()}"]
        for tech in (incident.mitre_techniques or [])[:5]:
            merged_labels.append(tech)
        if labels:
            merged_labels.extend(labels)

        chosen_priority = priority or SEVERITY_TO_JIRA_PRIORITY.get(incident.severity.upper(), "High")
        summary = f"[{incident.incident_code}] [{incident.severity}] {incident.title}"

        created_resp = client.create_issue(
            project_key=project_key,
            summary=summary,
            description_text="\n".join(desc_lines),
            issue_type=issue_type,
            priority_name=chosen_priority,
            assignee_account_id=assignee_account_id,
            labels=list(dict.fromkeys(merged_labels)),
        )

        issue_key = created_resp.get("key")
        issue_details = client.get_issue(issue_key)

        ticket, _, _ = self._upsert_issue_from_jira(
            issue_details,
            incident=incident,
            sync_actor=actor.full_name or actor.username,
        )

        if incident.status not in ("RESOLVED", "CLOSED"):
            incident.status = "ESCALATED"

        self.db.add(
            InvestigationNote(
                incident_id=incident.id,
                author_id=actor.id,
                author_name=actor.full_name or actor.username,
                content=f"[JIRA ESCALATION] Created live Jira Cloud issue {ticket.jira_issue_key} ({ticket.jira_url}).",
                tag="EVIDENCE",
            )
        )
        self.db.commit()
        self.db.refresh(ticket)

        log_audit_event(
            analyst_username=actor.username,
            action="JIRA_ISSUE_CREATED",
            target_type="JIRA_TICKET",
            target_id=ticket.jira_issue_key,
            details={"incident_code": incident.incident_code, "priority": chosen_priority},
        )
        return ticket, True

    def sync_project_issues(self, actor: Optional[User] = None, max_results: int = 50) -> Dict[str, Any]:
        """Pull live Jira issues from the configured project, reconcile pending comments, and update local state."""
        client = self._build_client()
        project_key = (settings.JIRA_PROJECT_KEY or "").strip().upper()
        now_utc = datetime.now(timezone.utc)

        search_res = client.search_issues(
            jql=f'project = "{project_key}" ORDER BY updated DESC',
            max_results=max_results,
        )
        issues = search_res.get("issues", [])

        created_count = 0
        updated_count = 0
        incidents_updated = 0
        partial_failures: List[str] = []

        for issue_data in issues:
            _, created, inc_changed = self._upsert_issue_from_jira(
                issue_data,
                sync_actor=actor.username if actor else "Jira Reconciliation",
            )
            if created:
                created_count += 1
            else:
                updated_count += 1
            if inc_changed:
                incidents_updated += 1

        # Retry any pending comments (partial failure reconciliation)
        pending_retried, pending_succeeded, retry_errors = self.retry_pending_comments(client=client)
        partial_failures.extend(retry_errors)

        self.db.commit()

        if actor:
            log_audit_event(
                analyst_username=actor.username,
                action="JIRA_PROJECT_SYNCED",
                target_type="JIRA_PROJECT",
                target_id=project_key,
                details={
                    "synced_count": len(issues),
                    "incidents_updated": incidents_updated,
                    "partial_failures": len(partial_failures),
                },
            )

        return {
            "success": len(partial_failures) == 0,
            "synced_count": len(issues),
            "created_count": created_count,
            "updated_count": updated_count,
            "incidents_updated": incidents_updated,
            "pending_comments_retried": pending_retried,
            "pending_comments_succeeded": pending_succeeded,
            "partial_failures": partial_failures,
            "last_synced_at": now_utc,
            "message": f"Synchronized {len(issues)} issues from Jira project {project_key}.",
        }

    def sync_single_ticket(self, ticket_key: str, actor: Optional[User] = None) -> JiraTicket:
        client = self._build_client()
        issue_data = client.get_issue(ticket_key)
        comments_data = client.get_comments(ticket_key)
        ticket, _, _ = self._upsert_issue_from_jira(
            issue_data,
            sync_actor=actor.username if actor else "Jira Sync",
        )
        self._sync_comments_from_jira(ticket, comments_data)
        self.db.commit()
        self.db.refresh(ticket)
        return ticket

    def get_available_transitions(self, ticket_key: str) -> List[Dict[str, str]]:
        client = self._build_client()
        transitions = client.get_transitions(ticket_key)
        return [
            {
                "id": str(t.get("id")),
                "name": t.get("name") or "Transition",
                "to_status_name": (t.get("to") or {}).get("name") or t.get("name") or "Unknown",
                "to_status_category": ((t.get("to") or {}).get("statusCategory") or {}).get("name") or "To Do",
            }
            for t in transitions
        ]

    def transition_ticket(
        self,
        ticket_key: str,
        transition_id: str,
        actor: User,
        comment: Optional[str] = None,
    ) -> JiraTicket:
        client = self._build_client()
        client.transition_issue(ticket_key, transition_id)

        if comment and comment.strip():
            try:
                self.post_comment(
                    ticket_key=ticket_key,
                    body=f"[Status Transition by {actor.full_name or actor.username}]\n{comment.strip()}",
                    author_name=actor.full_name or actor.username,
                    source="ATTACKTRACE_ANALYST",
                )
            except JiraApiError:
                pass

        updated_ticket = self.sync_single_ticket(ticket_key, actor=actor)
        log_audit_event(
            analyst_username=actor.username,
            action="JIRA_ISSUE_TRANSITIONED",
            target_type="JIRA_TICKET",
            target_id=ticket_key,
            details={"new_status": updated_ticket.status_name, "transition_id": transition_id},
        )
        return updated_ticket

    def assign_ticket(self, ticket_key: str, account_id: Optional[str], actor: User) -> JiraTicket:
        client = self._build_client()
        client.assign_issue(ticket_key, account_id)
        updated_ticket = self.sync_single_ticket(ticket_key, actor=actor)
        log_audit_event(
            analyst_username=actor.username,
            action="JIRA_ISSUE_ASSIGNED",
            target_type="JIRA_TICKET",
            target_id=ticket_key,
            details={"assignee_account_id": account_id},
        )
        return updated_ticket

    def post_comment(
        self,
        ticket_key: str,
        body: str,
        author_name: str,
        source: str = "ATTACKTRACE_ANALYST",
        idempotency_key: Optional[str] = None,
    ) -> JiraComment:
        ticket = self.db.query(JiraTicket).filter(JiraTicket.jira_issue_key == ticket_key).first()
        if not ticket:
            raise ValueError(f"Jira ticket {ticket_key} not found locally.")

        if idempotency_key:
            existing = self.db.query(JiraComment).filter(JiraComment.idempotency_key == idempotency_key).first()
            if existing:
                return existing

        comment_row = JiraComment(
            ticket_id=ticket.id,
            author_display_name=author_name,
            body=body,
            source=source,
            sync_state="PENDING_RETRY",
            retry_count=0,
            idempotency_key=idempotency_key,
        )
        self.db.add(comment_row)
        self.db.flush()

        try:
            client = self._build_client()
            jira_resp = client.add_comment(ticket_key, body)
            comment_row.jira_comment_id = str(jira_resp.get("id")) if jira_resp.get("id") else None
            comment_row.sync_state = "SYNCED"
            comment_row.jira_created_at = parse_jira_datetime(jira_resp.get("created")) or datetime.now(timezone.utc)
            comment_row.last_error = None
            ticket.sync_status = "SYNCED"
            ticket.last_sync_error = None
        except (JiraConfigError, JiraApiError) as exc:
            comment_row.sync_state = "PENDING_RETRY"
            comment_row.last_error = str(exc)
            ticket.sync_status = "PARTIAL_FAILURE"
            ticket.last_sync_error = f"Pending comment sync failed: {exc}"

        self.db.commit()
        self.db.refresh(comment_row)
        return comment_row

    def post_response_action_comment(self, action: ResponseAction, actor: User) -> Optional[JiraComment]:
        """Safely record containment action execution or rollback onto any linked Jira issue."""
        if not action.incident_id:
            return None

        ticket = self.db.query(JiraTicket).filter(JiraTicket.incident_id == action.incident_id).first()
        if not ticket:
            return None

        is_rollback = action.status == "ROLLED_BACK"
        event_verb = "ROLLED BACK" if is_rollback else "EXECUTED"
        idem_key = f"response-action-{action.action_uuid}-{action.status}"
        ts = (action.rolled_back_at if is_rollback else action.executed_at) or datetime.now(timezone.utc)

        lines = [
            f"[AttackTrace Containment Action {event_verb}]",
            f"Action Type: {action.action_type}",
            f"Target: {action.target_identifier} ({action.target_type})",
            f"Analyst: {action.rolled_back_by_name if is_rollback else action.executed_by_name}",
            f"Timestamp (UTC): {ts.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"Result: {action.result_message}",
        ]
        if is_rollback and action.rollback_reason:
            lines.append(f"Rollback Reason: {action.rollback_reason}")
        elif action.execution_notes:
            lines.append(f"Notes: {action.execution_notes}")

        return self.post_comment(
            ticket_key=ticket.jira_issue_key,
            body="\n".join(lines),
            author_name=actor.full_name or actor.username,
            source="RESPONSE_ENGINE",
            idempotency_key=idem_key,
        )

    def retry_pending_comments(self, client: Optional[JiraCloudClient] = None) -> Tuple[int, int, List[str]]:
        pending = (
            self.db.query(JiraComment)
            .filter(JiraComment.sync_state == "PENDING_RETRY")
            .all()
        )
        if not pending:
            return 0, 0, []

        active_client = client or self._build_client()
        succeeded = 0
        errors: List[str] = []

        for comment in pending:
            ticket = self.db.query(JiraTicket).filter(JiraTicket.id == comment.ticket_id).first()
            if not ticket:
                continue
            comment.retry_count += 1
            try:
                resp = active_client.add_comment(ticket.jira_issue_key, comment.body)
                comment.jira_comment_id = str(resp.get("id")) if resp.get("id") else None
                comment.sync_state = "SYNCED"
                comment.last_error = None
                comment.jira_created_at = parse_jira_datetime(resp.get("created")) or datetime.now(timezone.utc)
                ticket.sync_status = "SYNCED"
                ticket.last_sync_error = None
                succeeded += 1
            except JiraApiError as exc:
                comment.last_error = str(exc)
                if comment.retry_count >= 5:
                    comment.sync_state = "FAILED"
                errors.append(f"{ticket.jira_issue_key}: {exc}")

        return len(pending), succeeded, errors

    def process_webhook(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Process inbound Jira Cloud webhook events idempotently and prevent sync loops."""
        webhook_event = payload.get("webhookEvent", "")
        issue_data = payload.get("issue")
        if not issue_data or not issue_data.get("key"):
            return {"processed": False, "reason": "No issue payload present"}

        project_key = ((issue_data.get("fields") or {}).get("project") or {}).get("key")
        configured_project = (settings.JIRA_PROJECT_KEY or "").strip().upper()
        if configured_project and project_key and project_key.upper() != configured_project:
            return {"processed": False, "reason": f"Ignored project {project_key}"}

        ticket, created, incident_changed = self._upsert_issue_from_jira(
            issue_data,
            sync_actor="Jira Webhook",
        )

        comment_payload = payload.get("comment")
        if comment_payload and comment_payload.get("id"):
            self._sync_comments_from_jira(ticket, [comment_payload])

        self.db.commit()
        log_audit_event(
            analyst_username="jira_webhook",
            action="JIRA_WEBHOOK_PROCESSED",
            target_type="JIRA_TICKET",
            target_id=ticket.jira_issue_key,
            details={"webhook_event": webhook_event, "incident_changed": incident_changed},
        )
        return {
            "processed": True,
            "ticket_key": ticket.jira_issue_key,
            "created": created,
            "incident_updated": incident_changed,
        }

    def serialize_ticket(self, ticket: JiraTicket) -> Dict[str, Any]:
        breached, sla_status = compute_sla_metrics(ticket)
        inc = self.db.query(Incident).filter(Incident.id == ticket.incident_id).first() if ticket.incident_id else None
        pending_count = (
            self.db.query(JiraComment)
            .filter(JiraComment.ticket_id == ticket.id, JiraComment.sync_state == "PENDING_RETRY")
            .count()
        )
        return {
            "id": ticket.id,
            "incident_id": ticket.incident_id,
            "incident_code": inc.incident_code if inc else None,
            "incident_status": inc.status if inc else None,
            "incident_severity": inc.severity if inc else None,
            "jira_issue_id": ticket.jira_issue_id,
            "jira_issue_key": ticket.jira_issue_key,
            "project_key": ticket.project_key,
            "jira_url": ticket.jira_url,
            "summary": ticket.summary,
            "description": ticket.description,
            "issue_type": ticket.issue_type,
            "status_name": ticket.status_name,
            "status_category": ticket.status_category,
            "board_column": compute_board_column(ticket.status_name, ticket.status_category),
            "priority_name": ticket.priority_name,
            "assignee_account_id": ticket.assignee_account_id,
            "assignee_display_name": ticket.assignee_display_name,
            "reporter_display_name": ticket.reporter_display_name,
            "labels": ticket.labels or [],
            "sla_target_hours": ticket.sla_target_hours,
            "sla_due_at": ticket.sla_due_at,
            "sla_breached": breached,
            "sla_status": sla_status,
            "jira_created_at": ticket.jira_created_at,
            "jira_updated_at": ticket.jira_updated_at,
            "jira_resolved_at": ticket.jira_resolved_at,
            "last_synced_at": ticket.last_synced_at,
            "sync_status": ticket.sync_status,
            "last_sync_error": ticket.last_sync_error,
            "pending_comments_count": pending_count,
        }

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        cfg = self.get_config_status()
        tickets = self.db.query(JiraTicket).order_by(desc(JiraTicket.jira_updated_at)).all()

        on_track = 0
        at_risk = 0
        breached = 0
        met_resolved = 0
        open_tickets = 0
        resolved_tickets = 0
        partial_failures = 0

        column_counts = {"TO_DO": 0, "IN_PROGRESS": 0, "ESCALATED": 0, "CONTAINMENT": 0, "DONE": 0}
        priority_counts: Dict[str, int] = {}
        assignee_counts: Dict[str, int] = {}

        now_utc = datetime.now(timezone.utc)
        last_synced_at: Optional[datetime] = None

        # Build 7-day Created vs Resolved buckets
        trend_buckets: Dict[str, Dict[str, int]] = {}
        for day_offset in range(6, -1, -1):
            d = (now_utc - timedelta(days=day_offset)).strftime("%Y-%m-%d")
            trend_buckets[d] = {"created": 0, "resolved": 0}

        for t in tickets:
            if t.last_synced_at:
                ls = t.last_synced_at.replace(tzinfo=timezone.utc) if t.last_synced_at.tzinfo is None else t.last_synced_at
                if last_synced_at is None or ls > last_synced_at:
                    last_synced_at = ls

            col = compute_board_column(t.status_name, t.status_category)
            column_counts[col] = column_counts.get(col, 0) + 1

            is_done = col == "DONE"
            if is_done:
                resolved_tickets += 1
            else:
                open_tickets += 1

            if t.sync_status != "SYNCED":
                partial_failures += 1

            is_breached, sla_state = compute_sla_metrics(t, now=now_utc)
            if sla_state == "MET":
                met_resolved += 1
            elif sla_state == "BREACHED":
                breached += 1
            elif sla_state == "AT_RISK":
                at_risk += 1
            else:
                on_track += 1

            prio = t.priority_name or "Medium"
            priority_counts[prio] = priority_counts.get(prio, 0) + 1

            assignee = t.assignee_display_name or "Unassigned"
            assignee_counts[assignee] = assignee_counts.get(assignee, 0) + 1

            if t.jira_created_at:
                cd = t.jira_created_at.strftime("%Y-%m-%d")
                if cd in trend_buckets:
                    trend_buckets[cd]["created"] += 1
            if t.jira_resolved_at:
                rd = t.jira_resolved_at.strftime("%Y-%m-%d")
                if rd in trend_buckets:
                    trend_buckets[rd]["resolved"] += 1

        total = len(tickets)
        compliance = round(((total - breached) / total) * 100, 1) if total > 0 else None

        return {
            "configured": cfg["configured"],
            "configuration_error": cfg["configuration_error"],
            "project_key": cfg["project_key"],
            "base_url": cfg["base_url"],
            "last_synced_at": last_synced_at,
            "total_tickets": total,
            "open_tickets": open_tickets,
            "resolved_tickets": resolved_tickets,
            "linked_incidents_count": sum(1 for t in tickets if t.incident_id is not None),
            "partial_failure_count": partial_failures,
            "sla_summary": {
                "total_tracked": total,
                "on_track": on_track,
                "at_risk": at_risk,
                "breached": breached,
                "met_resolved": met_resolved,
                "compliance_percentage": compliance,
            },
            "created_vs_resolved": [
                {"date": d, "created": vals["created"], "resolved": vals["resolved"]}
                for d, vals in trend_buckets.items()
            ],
            "priority_breakdown": [
                {"name": k, "count": v}
                for k, v in sorted(priority_counts.items(), key=lambda x: x[1], reverse=True)
            ],
            "assignee_workload": [
                {"name": k, "count": v}
                for k, v in sorted(assignee_counts.items(), key=lambda x: x[1], reverse=True)
            ],
            "column_counts": column_counts,
        }
