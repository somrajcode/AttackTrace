from datetime import datetime, timezone
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session

from app.models.response import ResponseAction
from app.models.incident import Incident, InvestigationNote
from app.models.user import User
from app.core.audit import log_audit_event


class ResponseEngine:
    """
    Simulated SOC Incident Response & Containment Engine.
    Executes controlled response actions and maintains an audit trail.
    All actions are clearly labeled as simulated.
    """

    ACTION_TARGET_MAP = {
        "ISOLATE_HOST": "HOST",
        "DISABLE_ACCOUNT": "USER",
        "REVOKE_SESSIONS": "USER",
        "BLOCK_IP": "IP",
        "COLLECT_FORENSICS": "HOST",
    }

    def __init__(self, db: Session):
        self.db = db

    def execute_action(
        self,
        action_type: str,
        target_identifier: str,
        executed_by: User,
        incident_id: Optional[int] = None,
        execution_notes: Optional[str] = None,
        parameters: Optional[Dict[str, Any]] = None
    ) -> ResponseAction:
        clean_action = action_type.upper()
        if clean_action not in self.ACTION_TARGET_MAP:
            raise ValueError(f"Unsupported response action type: {action_type}")

        target_type = self.ACTION_TARGET_MAP[clean_action]
        clean_target = target_identifier.strip()
        params = parameters or {}

        # Fetch incident if provided
        incident_code = None
        incident = None
        if incident_id:
            incident = self.db.query(Incident).filter(Incident.id == incident_id).first()
            if incident:
                incident_code = incident.incident_code

        # Generate realistic simulated execution result
        now_utc = datetime.now(timezone.utc)
        if clean_action == "ISOLATE_HOST":
            result_message = (
                f"[SIMULATED] Network isolation applied via EDR agent to endpoint '{clean_target}'. "
                f"Workstation inbound/outbound TCP/UDP dropped. Agent C2 telemetry channel maintained."
            )
        elif clean_action == "DISABLE_ACCOUNT":
            result_message = (
                f"[SIMULATED] User account '{clean_target}' disabled in Active Directory / Azure AD. "
                f"Subsequent Kerberos and NTLM authentication attempts will fail with STATUS_ACCOUNT_DISABLED."
            )
        elif clean_action == "REVOKE_SESSIONS":
            result_message = (
                f"[SIMULATED] Revoked all active OAuth refresh tokens, session cookies, and Kerberos TGTs for '{clean_target}'."
            )
        elif clean_action == "BLOCK_IP":
            result_message = (
                f"[SIMULATED] Ingress/Egress drop rule deployed for IP '{clean_target}' at perimeter firewall cluster."
            )
        elif clean_action == "COLLECT_FORENSICS":
            result_message = (
                f"[SIMULATED] Forensic acquisition job dispatched to host '{clean_target}'. "
                f"Volatile RAM dump + CyLR triage archive (.tar.gz) queued for upload to forensic vault."
            )
        else:
            result_message = f"[SIMULATED] Action {clean_action} executed on {clean_target}."

        # Create response action record
        action_record = ResponseAction(
            action_type=clean_action,
            target_type=target_type,
            target_identifier=clean_target,
            incident_id=incident_id,
            incident_code=incident_code,
            status="EXECUTED",
            executed_by_id=executed_by.id,
            executed_by_name=executed_by.full_name or executed_by.username,
            execution_notes=execution_notes,
            result_message=result_message,
            parameters=params,
            is_simulated=True,
            executed_at=now_utc
        )
        self.db.add(action_record)

        # If linked to an incident, automatically append an investigation note
        if incident:
            note_content = (
                f"[CONTAINMENT EXECUTED] {clean_action} applied to {clean_target} by {action_record.executed_by_name}.\n"
                f"Result: {result_message}"
            )
            note = InvestigationNote(
                incident_id=incident.id,
                author_id=executed_by.id,
                author_name=action_record.executed_by_name,
                content=note_content,
                tag="RESOLUTION"
            )
            self.db.add(note)

        self.db.commit()
        self.db.refresh(action_record)

        # Log system audit action
        log_audit_event(
            analyst_username=executed_by.username,
            action="RESPONSE_ACTION_EXECUTED",
            target_type=target_type,
            target_id=str(action_record.id),
            details={
                "action_type": clean_action,
                "target": clean_target,
                "incident_code": incident_code,
                "is_simulated": True
            }
        )

        # Retry-safe Jira comment sync (never loses local response action on Jira API error)
        try:
            from app.services.jira.engine import JiraSyncEngine
            JiraSyncEngine(self.db).post_response_action_comment(action_record, executed_by)
        except Exception:
            pass

        return action_record

    def rollback_action(
        self,
        action: ResponseAction,
        rolled_back_by: User,
        reason: Optional[str] = None
    ) -> ResponseAction:
        if action.status == "ROLLED_BACK":
            raise ValueError(f"Action {action.id} is already rolled back.")

        now_utc = datetime.now(timezone.utc)
        action.status = "ROLLED_BACK"
        action.rolled_back_at = now_utc
        action.rolled_back_by_name = rolled_back_by.full_name or rolled_back_by.username
        action.rollback_reason = reason or "Analyst requested remediation reversal."

        # Update result message
        if action.action_type == "ISOLATE_HOST":
            action.result_message += f" | [ROLLED BACK at {now_utc.strftime('%H:%M:%S UTC')}]: Host network isolation released."
        elif action.action_type == "DISABLE_ACCOUNT":
            action.result_message += f" | [ROLLED BACK at {now_utc.strftime('%H:%M:%S UTC')}]: User account re-enabled."
        elif action.action_type == "BLOCK_IP":
            action.result_message += f" | [ROLLED BACK at {now_utc.strftime('%H:%M:%S UTC')}]: Firewall drop rule removed."
        else:
            action.result_message += f" | [ROLLED BACK at {now_utc.strftime('%H:%M:%S UTC')}]: Action reversed."

        # If linked to an incident, add a rollback investigation note
        if action.incident_id:
            incident = self.db.query(Incident).filter(Incident.id == action.incident_id).first()
            if incident:
                note_content = (
                    f"[CONTAINMENT ROLLED BACK] {action.action_type} on {action.target_identifier} reversed by {action.rolled_back_by_name}.\n"
                    f"Reason: {action.rollback_reason}"
                )
                note = InvestigationNote(
                    incident_id=incident.id,
                    author_id=rolled_back_by.id,
                    author_name=action.rolled_back_by_name,
                    content=note_content,
                    tag="RESOLUTION"
                )
                self.db.add(note)

        self.db.commit()
        self.db.refresh(action)

        log_audit_event(
            analyst_username=rolled_back_by.username,
            action="RESPONSE_ACTION_ROLLED_BACK",
            target_type=action.target_type,
            target_id=str(action.id),
            details={
                "action_type": action.action_type,
                "target": action.target_identifier,
                "reason": action.rollback_reason
            }
        )

        # Retry-safe Jira rollback comment sync
        try:
            from app.services.jira.engine import JiraSyncEngine
            JiraSyncEngine(self.db).post_response_action_comment(action, rolled_back_by)
        except Exception:
            pass

        return action
