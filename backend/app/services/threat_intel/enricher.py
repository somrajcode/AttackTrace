from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.event import SecurityEvent
from app.models.incident import IncidentEvent
from app.models.user import User
from app.models.threat_intel import ThreatIndicator, ThreatEnrichmentResult, EventIndicatorLink
from app.services.threat_intel.base import (
    IndicatorValidationError,
    PrivateIndicatorExcludedError,
    validate_and_classify_indicator,
)
from app.services.threat_intel.engine import ThreatIntelEngine

URL_EXTRACT_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
CVE_EXTRACT_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
HASH_EXTRACT_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


class EventEnrichmentService:
    """
    Extracts valid public indicators from normalized SecurityEvents, invokes ThreatIntelEngine,
    and attaches provider-attributed enrichments via EventIndicatorLink without mutating raw payloads.
    """

    def __init__(self, db: Session, ti_engine: ThreatIntelEngine = None):
        self.db = db
        self.ti_engine = ti_engine or ThreatIntelEngine(db)

    def extract_candidates(self, event: SecurityEvent) -> List[Tuple[str, str, str]]:
        """Extract (raw_value, hint_type_or_None, field_name) tuples from an event."""
        candidates: List[Tuple[str, str, str]] = []
        seen: Set[str] = set()

        def _add(val: Any, hint: Any, field: str):
            if not val or not isinstance(val, str):
                return
            clean = val.strip().rstrip(".,;)'\"")
            if not clean or clean in seen:
                return
            seen.add(clean)
            candidates.append((clean, hint, field))

        if event.source_ip:
            _add(event.source_ip, None, "source_ip")
        if event.destination_ip:
            _add(event.destination_ip, None, "destination_ip")

        text_blobs = [
            ("process_command_line", event.process_command_line or ""),
            ("event_description", event.event_description or ""),
        ]
        for field_name, blob in text_blobs:
            if not blob:
                continue
            for m in URL_EXTRACT_RE.findall(blob):
                _add(m, "url", field_name)
            for m in CVE_EXTRACT_RE.findall(blob):
                _add(m, "cve", field_name)
            for m in HASH_EXTRACT_RE.findall(blob):
                _add(m, "hash", field_name)

        # Extract optional CVE or hash fields if present in generic raw_payload telemetry
        raw = event.raw_payload or {}
        if isinstance(raw, dict):
            src = raw.get("_source") if isinstance(raw.get("_source"), dict) else raw
            vuln = ((src.get("data") or {}).get("vulnerability") or {})
            if isinstance(vuln, dict) and vuln.get("cve"):
                _add(str(vuln.get("cve")), "cve", "raw_payload.vulnerability.cve")
            for hash_key in ("sha256", "sha1", "md5", "file_hash"):
                if src.get(hash_key):
                    _add(str(src.get(hash_key)), "hash", f"raw_payload.{hash_key}")

        return candidates

    def enrich_event(self, event: SecurityEvent, force_refresh: bool = False) -> Dict[str, Any]:
        candidates = self.extract_candidates(event)
        if not candidates:
            event.enrichment_status = "NO_INDICATORS"
            event.threat_intel_matches_count = 0
            self.db.flush()
            return {"event_id": event.id, "indicators_checked": 0, "matches_count": 0, "errors": {}}

        checked = 0
        errors: Dict[str, str] = {}
        linked_indicator_ids: Set[int] = set()

        for raw_val, hint_type, field_name in candidates:
            try:
                norm_val, norm_type = validate_and_classify_indicator(raw_val, hint_type)
            except (IndicatorValidationError, PrivateIndicatorExcludedError):
                continue

            res = self.ti_engine.lookup_indicator(norm_val, explicit_type=norm_type, force_refresh=force_refresh)
            ind_id = res["indicator"]["id"]
            linked_indicator_ids.add(ind_id)
            checked += 1
            if res.get("provider_errors"):
                errors.update(res["provider_errors"])

            existing_link = (
                self.db.query(EventIndicatorLink)
                .filter(EventIndicatorLink.event_id == event.id, EventIndicatorLink.indicator_id == ind_id)
                .first()
            )
            if not existing_link:
                self.db.add(
                    EventIndicatorLink(
                        event_id=event.id,
                        indicator_id=ind_id,
                        extracted_field=field_name,
                    )
                )

        if checked == 0:
            event.enrichment_status = "NO_INDICATORS"
            event.threat_intel_matches_count = 0
        else:
            matches_count = (
                self.db.query(ThreatEnrichmentResult)
                .filter(
                    ThreatEnrichmentResult.indicator_id.in_(list(linked_indicator_ids)),
                    ThreatEnrichmentResult.provider_verdict.in_(["MALICIOUS", "SUSPICIOUS", "KNOWN_EXPLOITED"]),
                )
                .count()
            )
            event.threat_intel_matches_count = matches_count
            event.enrichment_status = "PARTIAL_ERROR" if errors else "ENRICHED"

        self.db.commit()
        return {
            "event_id": event.id,
            "indicators_checked": checked,
            "matches_count": event.threat_intel_matches_count,
            "errors": errors,
        }

    def enrich_pending_events(self, limit: int = 50) -> Dict[str, Any]:
        pending = (
            self.db.query(SecurityEvent)
            .filter(SecurityEvent.enrichment_status == "NOT_CHECKED")
            .limit(limit)
            .all()
        )
        processed = 0
        total_matches = 0
        for ev in pending:
            r = self.enrich_event(ev)
            processed += 1
            total_matches += r["matches_count"]
        return {"events_processed": processed, "total_matches": total_matches}

    def get_event_enrichments(self, event_id: int) -> List[Dict[str, Any]]:
        links = self.db.query(EventIndicatorLink).filter(EventIndicatorLink.event_id == event_id).all()
        if not links:
            return []
        results: List[Dict[str, Any]] = []
        for lnk in links:
            ind = lnk.indicator
            if not ind:
                continue
            for enr in ind.enrichments:
                results.append({
                    "link_id": lnk.id,
                    "indicator_value": ind.indicator_value,
                    "indicator_type": ind.indicator_type,
                    "extracted_field": lnk.extracted_field,
                    "analyst_relevance": lnk.analyst_relevance or "UNREVIEWED",
                    "relevance_notes": lnk.relevance_notes,
                    "reviewed_by": lnk.reviewed_by,
                    "reviewed_at": lnk.reviewed_at.isoformat() if lnk.reviewed_at else None,
                    "provider_name": enr.provider_name,
                    "provider_verdict": enr.provider_verdict,
                    "provider_score": enr.provider_score,
                    "reference_title": enr.reference_title,
                    "reference_url": enr.reference_url,
                    "last_checked_at": enr.last_checked_at.isoformat() if enr.last_checked_at else None,
                    "metadata": enr.metadata_json or {},
                })
        return results

    def get_incident_enrichments(self, incident_id: int) -> List[Dict[str, Any]]:
        inc_events = self.db.query(IncidentEvent).filter(IncidentEvent.incident_id == incident_id).all()
        event_ids = [ie.event_id for ie in inc_events]
        if not event_ids:
            return []
        links = self.db.query(EventIndicatorLink).filter(EventIndicatorLink.event_id.in_(event_ids)).all()
        seen_pairs: Set[Tuple[int, str]] = set()
        findings: List[Dict[str, Any]] = []
        for lnk in links:
            ind = lnk.indicator
            if not ind:
                continue
            for enr in ind.enrichments:
                key = (ind.id, enr.provider_name)
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)
                findings.append({
                    "link_id": lnk.id,
                    "event_id": lnk.event_id,
                    "indicator_value": ind.indicator_value,
                    "indicator_type": ind.indicator_type,
                    "extracted_field": lnk.extracted_field,
                    "analyst_relevance": lnk.analyst_relevance or "UNREVIEWED",
                    "relevance_notes": lnk.relevance_notes,
                    "reviewed_by": lnk.reviewed_by,
                    "reviewed_at": lnk.reviewed_at.isoformat() if lnk.reviewed_at else None,
                    "provider_name": enr.provider_name,
                    "provider_verdict": enr.provider_verdict,
                    "provider_score": enr.provider_score,
                    "reference_title": enr.reference_title,
                    "reference_url": enr.reference_url,
                    "last_checked_at": enr.last_checked_at.isoformat() if enr.last_checked_at else None,
                    "metadata": enr.metadata_json or {},
                })
        return findings

    def update_match_relevance(
        self,
        link_id: int,
        analyst_relevance: str,
        relevance_notes: Optional[str] = None,
        actor: Optional[User] = None,
    ) -> Dict[str, Any]:
        lnk = self.db.query(EventIndicatorLink).filter(EventIndicatorLink.id == link_id).first()
        if not lnk:
            raise ValueError(f"Event indicator match link {link_id} not found.")
        lnk.analyst_relevance = analyst_relevance
        if relevance_notes is not None:
            lnk.relevance_notes = relevance_notes
        lnk.reviewed_by = actor.username if actor else "analyst"
        lnk.reviewed_at = datetime.now(timezone.utc)
        self.db.commit()
        self.db.refresh(lnk)
        return {
            "link_id": lnk.id,
            "event_id": lnk.event_id,
            "indicator_id": lnk.indicator_id,
            "analyst_relevance": lnk.analyst_relevance,
            "relevance_notes": lnk.relevance_notes,
            "reviewed_by": lnk.reviewed_by,
            "reviewed_at": lnk.reviewed_at.isoformat() if lnk.reviewed_at else None,
        }

    def list_recent_matches(self, limit: int = 30, offset: int = 0) -> Dict[str, Any]:
        query = (
            self.db.query(EventIndicatorLink)
            .join(ThreatIndicator, ThreatIndicator.id == EventIndicatorLink.indicator_id)
            .filter(ThreatIndicator.match_count > 0)
        )
        total = query.count()
        links = query.order_by(desc(EventIndicatorLink.created_at)).offset(offset).limit(limit).all()
        items: List[Dict[str, Any]] = []
        for lnk in links:
            ev = self.db.query(SecurityEvent).filter(SecurityEvent.id == lnk.event_id).first()
            ind = lnk.indicator
            if not ev or not ind:
                continue
            flagged = [
                e for e in ind.enrichments
                if e.provider_verdict in ("MALICIOUS", "SUSPICIOUS", "KNOWN_EXPLOITED")
            ]
            if not flagged:
                continue
            top = flagged[0]
            items.append({
                "link_id": lnk.id,
                "event_id": ev.id,
                "event_timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "hostname": ev.hostname,
                "username": ev.username,
                "source_type": ev.source_type,
                "indicator_value": ind.indicator_value,
                "indicator_type": ind.indicator_type,
                "extracted_field": lnk.extracted_field,
                "provider_name": top.provider_name,
                "provider_verdict": top.provider_verdict,
                "reference_title": top.reference_title,
                "reference_url": top.reference_url,
                "metadata": top.metadata_json or {},
                "analyst_relevance": lnk.analyst_relevance or "UNREVIEWED",
                "relevance_notes": lnk.relevance_notes,
                "reviewed_by": lnk.reviewed_by,
            })
        return {"total": total, "limit": limit, "offset": offset, "items": items}
