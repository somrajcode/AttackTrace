import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any

logger = logging.getLogger("attacktrace.audit")
logger.setLevel(logging.INFO)
if not logger.handlers:
    ch = logging.StreamHandler()
    formatter = logging.Formatter('[AUDIT %(asctime)s] %(message)s')
    ch.setFormatter(formatter)
    logger.addHandler(ch)


def log_audit_event(
    analyst_username: str,
    action: str,
    target_type: str,
    target_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None
):
    """Record an audit trail log for security and compliance."""
    log_msg = (
        f"Analyst='{analyst_username}' Action='{action}' "
        f"Target='{target_type}' TargetId='{target_id}' Details={details or {}}"
    )
    logger.info(log_msg)
