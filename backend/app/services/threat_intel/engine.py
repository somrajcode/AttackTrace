from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.core.config import settings
from app.models.threat_intel import ThreatIndicator, ThreatEnrichmentResult, CisaKevEntry, ThreatPulse, EventIndicatorLink
from app.models.event import SecurityEvent
from app.models.integration import ProviderSyncState, IntegrationAuditLog
from app.models.user import User
from app.services.threat_intel.base import (
    BaseThreatIntelProvider,
    IndicatorValidationError,
    PrivateIndicatorExcludedError,
    ProviderLookupResult,
    ThreatProviderError,
    validate_and_classify_indicator,
)
from app.services.threat_intel.otx import OtxProvider
from app.services.threat_intel.abuseipdb import AbuseIpdbProvider
from app.services.threat_intel.urlhaus import UrlhausProvider
from app.services.threat_intel.cisa_kev import CisaKevProvider


class ThreatIntelEngine:
    """
    Central Threat Intelligence Engine managing validation, private IP exclusion,
    multi-provider enrichment caching, provider attribution, and graceful degradation.
    """

    def __init__(
        self,
        db: Session,
        providers: Optional[List[BaseThreatIntelProvider]] = None,
    ):
        self.db = db
        self.providers: List[BaseThreatIntelProvider] = providers or [
            OtxProvider(),
            AbuseIpdbProvider(),
            UrlhausProvider(),
            CisaKevProvider(db),
        ]

    def _get_provider(self, provider_name: str) -> Optional[BaseThreatIntelProvider]:
        for p in self.providers:
            if p.provider_name == provider_name:
                return p
        return None

    def _get_or_create_state(self, provider: BaseThreatIntelProvider) -> ProviderSyncState:
        row = (
            self.db.query(ProviderSyncState)
            .filter(ProviderSyncState.provider_name == provider.provider_name)
            .first()
        )
        configured, _ = provider.is_configured()
        if not row:
            row = ProviderSyncState(
                provider_name=provider.provider_name,
                enabled=provider.is_enabled(),
                status="CONNECTED" if (configured and not provider.requires_api_key) else ("DISCONNECTED" if configured else "UNCONFIGURED"),
                metadata_json={},
            )
            self.db.add(row)
            self.db.flush()
        return row

    def _audit(
        self,
        provider_name: str,
        action: str,
        status: str,
        actor: Optional[User] = None,
        records_processed: int = 0,
        error_message: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.db.add(
            IntegrationAuditLog(
                provider_name=provider_name,
                action=action,
                status=status,
                actor_username=actor.username if actor else "system",
                records_processed=records_processed,
                error_message=error_message,
                details=details or {},
            )
        )

    def _is_provider_enabled(self, provider: BaseThreatIntelProvider) -> bool:
        """Respect runtime ProviderSyncState enabled_override when toggled by Admin, else env setting."""
        row = (
            self.db.query(ProviderSyncState)
            .filter(ProviderSyncState.provider_name == provider.provider_name)
            .first()
        )
        if row and isinstance(row.metadata_json, dict) and "enabled_override" in row.metadata_json:
            return bool(row.metadata_json["enabled_override"])
        return provider.is_enabled()

    def _is_provider_configured(self, provider: BaseThreatIntelProvider):
        configured, missing = provider.is_configured()
        enabled = self._is_provider_enabled(provider)
        return (enabled and len(missing) == 0), missing, enabled

    def get_provider_statuses(self) -> List[Dict[str, Any]]:
        statuses = []
        for p in self.providers:
            configured, missing, enabled = self._is_provider_configured(p)
            state = self._get_or_create_state(p)
            effective_status = state.status
            if not configured:
                effective_status = "UNCONFIGURED"
            elif state.status == "UNCONFIGURED":
                effective_status = "DISCONNECTED"

            statuses.append({
                "provider_name": p.provider_name,
                "display_name": p.display_name,
                "enabled": enabled,
                "configured": configured,
                "status": effective_status,
                "requires_api_key": p.requires_api_key,
                "last_sync_at": state.last_sync_at,
                "last_success_at": state.last_success_at,
                "last_watermark": state.last_watermark,
                "records_synced_total": state.records_synced_total,
                "last_error": state.last_error,
                "missing_fields": missing,
            })
        self.db.commit()
        return statuses

    def get_otx_status(self) -> Dict[str, Any]:
        otx = self._get_provider("otx")
        if not isinstance(otx, OtxProvider):
            raise ThreatProviderError("OTX provider not registered.")
        configured, missing, enabled = self._is_provider_configured(otx)
        state = self._get_or_create_state(otx)
        effective_status = state.status
        if not enabled:
            effective_status = "DISABLED"
        elif not configured:
            effective_status = "UNCONFIGURED"
        elif state.status in ("UNCONFIGURED", "DISABLED"):
            effective_status = "DISCONNECTED"

        total_pulses = self.db.query(ThreatPulse).count()
        total_otx_indicators = (
            self.db.query(ThreatEnrichmentResult)
            .filter(ThreatEnrichmentResult.provider_name == "otx")
            .count()
        )
        matched_events_count = (
            self.db.query(SecurityEvent)
            .filter(SecurityEvent.threat_intel_matches_count > 0)
            .count()
        )
        self.db.commit()
        return {
            "provider_name": "otx",
            "display_name": "AlienVault OTX",
            "enabled": enabled,
            "configured": configured,
            "api_key_present": bool(otx.api_key),
            "base_url": otx.base_url,
            "status": effective_status,
            "last_sync_at": state.last_sync_at,
            "last_success_at": state.last_success_at,
            "last_watermark": state.last_watermark,
            "total_pulses": total_pulses,
            "total_indicators": total_otx_indicators,
            "matched_events_count": matched_events_count,
            "last_error": state.last_error,
            "missing_fields": missing,
        }

    def set_otx_enabled(self, enabled: bool, actor: Optional[User] = None) -> Dict[str, Any]:
        otx = self._get_provider("otx")
        if not isinstance(otx, OtxProvider):
            raise ThreatProviderError("OTX provider not registered.")
        state = self._get_or_create_state(otx)
        meta = dict(state.metadata_json or {})
        meta["enabled_override"] = bool(enabled)
        state.metadata_json = meta
        state.enabled = bool(enabled)
        if not enabled:
            state.status = "DISABLED"
        elif state.status == "DISABLED":
            state.status = "DISCONNECTED" if bool(otx.api_key) else "UNCONFIGURED"
        self._audit(
            "otx",
            "UPDATE_CONFIG",
            "SUCCESS",
            actor=actor,
            details={"enabled": bool(enabled)},
        )
        self.db.commit()
        return self.get_otx_status()

    def test_provider(self, provider_name: str, actor: Optional[User] = None) -> Dict[str, Any]:
        p = self._get_provider(provider_name)
        if not p:
            raise ValueError(f"Unknown threat intelligence provider '{provider_name}'.")

        now_utc = datetime.now(timezone.utc)
        state = self._get_or_create_state(p)
        configured, missing, enabled = self._is_provider_configured(p)
        if not configured:
            err = f"Provider disabled or missing config: {', '.join(missing) or f'{provider_name.upper()}_ENABLED=false'}"
            state.status = "DISABLED" if not enabled else "UNCONFIGURED"
            state.last_error = err
            self._audit(p.provider_name, "TEST_CONNECTION", "ERROR", actor=actor, error_message=err)
            self.db.commit()
            return {"provider_name": p.provider_name, "configured": False, "connected": False, "error": err, "checked_at": now_utc}

        try:
            result = p.test_connection()
            state.status = "CONNECTED" if result.get("connected") else "DISCONNECTED"
            state.last_error = result.get("error")
            if result.get("connected"):
                state.last_success_at = now_utc
                state.last_sync_at = now_utc
            self._audit(
                p.provider_name,
                "TEST_CONNECTION",
                "SUCCESS" if result.get("connected") else "ERROR",
                actor=actor,
                error_message=result.get("error"),
            )
            self.db.commit()
            return {
                "provider_name": p.provider_name,
                "configured": True,
                "connected": bool(result.get("connected")),
                "details": result,
                "error": result.get("error"),
                "checked_at": now_utc,
            }
        except ThreatProviderError as exc:
            state.status = "DEGRADED" if exc.status_code == 429 else "DISCONNECTED"
            state.last_error = str(exc)
            self._audit(p.provider_name, "TEST_CONNECTION", "ERROR", actor=actor, error_message=str(exc))
            self.db.commit()
            return {
                "provider_name": p.provider_name,
                "configured": True,
                "connected": False,
                "error": str(exc),
                "checked_at": now_utc,
            }

    def _upsert_indicator(self, value: str, ind_type: str) -> ThreatIndicator:
        ind = (
            self.db.query(ThreatIndicator)
            .filter(ThreatIndicator.indicator_value == value, ThreatIndicator.indicator_type == ind_type)
            .first()
        )
        now_utc = datetime.now(timezone.utc)
        if not ind:
            ind = ThreatIndicator(
                indicator_value=value,
                indicator_type=ind_type,
                first_observed_at=now_utc,
                last_checked_at=now_utc,
                match_count=0,
            )
            self.db.add(ind)
            self.db.flush()
        else:
            ind.last_checked_at = now_utc
        return ind

    def _save_enrichment(self, indicator: ThreatIndicator, res: ProviderLookupResult) -> ThreatEnrichmentResult:
        now_utc = datetime.now(timezone.utc)
        ttl_hours = max(1, int(settings.THREAT_INTEL_CACHE_TTL_HOURS or 24))
        expires_at = now_utc + timedelta(hours=ttl_hours)

        row = (
            self.db.query(ThreatEnrichmentResult)
            .filter(
                ThreatEnrichmentResult.indicator_value == indicator.indicator_value,
                ThreatEnrichmentResult.indicator_type == indicator.indicator_type,
                ThreatEnrichmentResult.provider_name == res.provider_name,
            )
            .first()
        )
        if not row:
            row = ThreatEnrichmentResult(
                indicator_id=indicator.id,
                indicator_value=indicator.indicator_value,
                indicator_type=indicator.indicator_type,
                provider_name=res.provider_name,
                provider_score=res.provider_score,
                provider_verdict=res.provider_verdict,
                reference_title=res.reference_title,
                reference_url=res.reference_url,
                metadata_json=res.metadata_json,
                first_observed_at=now_utc,
                last_checked_at=res.retrieved_at,
                expires_at=expires_at,
                last_error=None,
            )
            self.db.add(row)
        else:
            row.provider_score = res.provider_score
            row.provider_verdict = res.provider_verdict
            row.reference_title = res.reference_title
            row.reference_url = res.reference_url
            row.metadata_json = res.metadata_json
            row.last_checked_at = res.retrieved_at
            row.expires_at = expires_at
            row.last_error = None

        self.db.flush()
        return row

    def lookup_indicator(
        self,
        raw_value: str,
        explicit_type: Optional[str] = None,
        force_refresh: bool = False,
        actor: Optional[User] = None,
    ) -> Dict[str, Any]:
        """
        Validate indicator, exclude private/loopback/reserved IPs, check DB cache TTL,
        and query eligible configured providers with graceful outage isolation.
        """
        norm_val, ind_type = validate_and_classify_indicator(raw_value, explicit_type)
        indicator = self._upsert_indicator(norm_val, ind_type)

        now_utc = datetime.now(timezone.utc)
        cache_hits = 0
        providers_queried: List[str] = []
        provider_errors: Dict[str, str] = {}

        for provider in self.providers:
            if ind_type not in provider.supported_types:
                continue
            configured, _, _ = self._is_provider_configured(provider)
            if not configured:
                continue

            existing = (
                self.db.query(ThreatEnrichmentResult)
                .filter(
                    ThreatEnrichmentResult.indicator_value == norm_val,
                    ThreatEnrichmentResult.indicator_type == ind_type,
                    ThreatEnrichmentResult.provider_name == provider.provider_name,
                )
                .first()
            )
            if existing and not force_refresh and existing.expires_at:
                exp = existing.expires_at.replace(tzinfo=timezone.utc) if existing.expires_at.tzinfo is None else existing.expires_at
                if exp > now_utc and not existing.last_error:
                    cache_hits += 1
                    continue

            state = self._get_or_create_state(provider)
            providers_queried.append(provider.provider_name)
            try:
                lookup_res = provider.lookup(norm_val, ind_type)
                if lookup_res:
                    self._save_enrichment(indicator, lookup_res)
                    state.status = "CONNECTED"
                    state.last_sync_at = now_utc
                    state.last_success_at = now_utc
                    state.records_synced_total += 1
                    state.last_error = None
            except ThreatProviderError as exc:
                provider_errors[provider.provider_name] = str(exc)
                state.status = "DEGRADED"
                state.last_sync_at = now_utc
                state.last_error = str(exc)
                self._audit(
                    provider.provider_name,
                    "INDICATOR_LOOKUP",
                    "ERROR",
                    actor=actor,
                    error_message=str(exc),
                    details={"indicator_value": norm_val, "indicator_type": ind_type},
                )

        # Recompute match_count from external flagged enrichments (never proof of compromise)
        flagged_count = (
            self.db.query(ThreatEnrichmentResult)
            .filter(
                ThreatEnrichmentResult.indicator_id == indicator.id,
                ThreatEnrichmentResult.provider_verdict.in_(["MALICIOUS", "SUSPICIOUS", "KNOWN_EXPLOITED"]),
            )
            .count()
        )
        indicator.match_count = flagged_count
        self.db.commit()
        self.db.refresh(indicator)

        return {
            "indicator": self.serialize_indicator(indicator),
            "cache_hits": cache_hits,
            "providers_queried": providers_queried,
            "provider_errors": provider_errors,
            "excluded_reason": None,
        }

    @staticmethod
    def _parse_dt(val: Any) -> Optional[datetime]:
        if not val or not isinstance(val, str):
            return None
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    def _upsert_pulse(self, pulse: Dict[str, Any], now_utc: datetime) -> ThreatPulse:
        pulse_id = str(pulse.get("id") or "").strip()
        if not pulse_id:
            raise ValueError("OTX pulse missing id")
        row = self.db.query(ThreatPulse).filter(ThreatPulse.pulse_id == pulse_id).first()
        tags = [str(t) for t in (pulse.get("tags") or []) if t]
        refs = [str(r) for r in (pulse.get("references") or []) if r]
        countries = [str(c) for c in (pulse.get("targeted_countries") or []) if c]
        first_seen = self._parse_dt(pulse.get("created"))
        modified = self._parse_dt(pulse.get("modified"))
        indicators = pulse.get("indicators") or []

        if not row:
            row = ThreatPulse(
                pulse_id=pulse_id,
                name=(pulse.get("name") or f"OTX Pulse {pulse_id}")[:300],
                description=pulse.get("description"),
                source="AlienVault OTX",
                author_name=pulse.get("author_name"),
                tlp=pulse.get("TLP") or pulse.get("tlp"),
                tags=tags,
                references=refs,
                targeted_countries=countries,
                adversary=pulse.get("adversary"),
                indicator_count=len(indicators),
                first_seen_at=first_seen,
                modified_at=modified,
                retrieved_at=now_utc,
            )
            self.db.add(row)
        else:
            row.name = (pulse.get("name") or row.name)[:300]
            if pulse.get("description") is not None:
                row.description = pulse.get("description")
            row.author_name = pulse.get("author_name") or row.author_name
            row.tlp = pulse.get("TLP") or pulse.get("tlp") or row.tlp
            row.tags = tags or row.tags
            row.references = refs or row.references
            row.targeted_countries = countries or row.targeted_countries
            row.adversary = pulse.get("adversary") or row.adversary
            if indicators:
                row.indicator_count = len(indicators)
            row.first_seen_at = first_seen or row.first_seen_at
            row.modified_at = modified or row.modified_at
            row.retrieved_at = now_utc
        self.db.flush()
        return row

    def sync_otx_pulses(
        self,
        limit: int = 20,
        max_pages: int = 3,
        full_sync: bool = False,
        actor: Optional[User] = None,
    ) -> Dict[str, Any]:
        """Pull subscribed AlienVault OTX pulses (paginated + incremental) and normalize pulses & indicators."""
        otx = self._get_provider("otx")
        if not isinstance(otx, OtxProvider):
            raise ThreatProviderError("OTX provider not registered.")
        configured, missing, enabled = self._is_provider_configured(otx)
        if not configured:
            raise ThreatProviderError(f"OTX is disabled or missing: {', '.join(missing) or 'OTX disabled'}")

        now_utc = datetime.now(timezone.utc)
        state = self._get_or_create_state(otx)
        modified_since = None if full_sync else state.last_watermark

        try:
            pulses = otx.get_subscribed_pulses(
                limit=limit,
                modified_since=modified_since,
                max_pages=max_pages,
            )
        except ThreatProviderError as exc:
            state.status = "DEGRADED" if exc.status_code == 429 else "DISCONNECTED"
            state.last_sync_at = now_utc
            state.last_error = str(exc)
            self._audit("otx", "SYNC_PULSES", "ERROR", actor=actor, error_message=str(exc))
            self.db.commit()
            raise

        extracted = 0
        latest_modified: Optional[str] = state.last_watermark

        type_map = {
            "IPv4": "ipv4",
            "IPv6": "ipv6",
            "domain": "domain",
            "hostname": "domain",
            "URL": "url",
            "FileHash-MD5": "hash",
            "FileHash-SHA1": "hash",
            "FileHash-SHA256": "hash",
            "CVE": "cve",
        }

        for pulse in pulses:
            pulse_id = str(pulse.get("id") or "").strip()
            if not pulse_id:
                continue
            self._upsert_pulse(pulse, now_utc)
            pulse_name = pulse.get("name") or f"OTX Pulse {pulse_id}"
            mod_str = pulse.get("modified")
            if isinstance(mod_str, str) and (not latest_modified or mod_str > latest_modified):
                latest_modified = mod_str

            for ioc in (pulse.get("indicators") or []):
                mapped_type = type_map.get(ioc.get("type"))
                raw_val = ioc.get("indicator")
                if not mapped_type or not raw_val:
                    continue
                try:
                    norm_val, norm_type = validate_and_classify_indicator(raw_val, mapped_type)
                except (IndicatorValidationError, PrivateIndicatorExcludedError):
                    continue

                ind = self._upsert_indicator(norm_val, norm_type)
                res = ProviderLookupResult(
                    provider_name="otx",
                    indicator_value=norm_val,
                    indicator_type=norm_type,
                    provider_verdict="SUSPICIOUS",
                    provider_score=1.0,
                    reference_title=pulse_name,
                    reference_url=f"{otx.base_url}/pulse/{pulse_id}",
                    metadata_json={
                        "pulse_id": pulse_id,
                        "pulse_name": pulse_name,
                        "pulse_description": pulse.get("description"),
                        "pulse_tags": pulse.get("tags") or [],
                        "tlp": pulse.get("TLP") or pulse.get("tlp"),
                        "references": (pulse.get("references") or [])[:6],
                        "author_name": pulse.get("author_name"),
                        "created": pulse.get("created"),
                        "modified": pulse.get("modified"),
                    },
                    retrieved_at=now_utc,
                )
                self._save_enrichment(ind, res)
                ind.match_count = (
                    self.db.query(ThreatEnrichmentResult)
                    .filter(
                        ThreatEnrichmentResult.indicator_id == ind.id,
                        ThreatEnrichmentResult.provider_verdict.in_(["MALICIOUS", "SUSPICIOUS", "KNOWN_EXPLOITED"]),
                    )
                    .count()
                )
                extracted += 1

        state.status = "CONNECTED"
        state.last_sync_at = now_utc
        state.last_success_at = now_utc
        if latest_modified:
            state.last_watermark = latest_modified
        state.records_synced_total += extracted
        state.last_error = None
        self._audit(
            "otx",
            "SYNC_PULSES",
            "SUCCESS",
            actor=actor,
            records_processed=extracted,
            details={"pulses_count": len(pulses), "full_sync": full_sync},
        )
        self.db.commit()
        return {
            "pulses_fetched": len(pulses),
            "indicators_extracted": extracted,
            "synced_at": now_utc,
            "last_watermark": state.last_watermark,
        }

    def list_pulses(self, search: Optional[str] = None, limit: int = 25, offset: int = 0) -> Dict[str, Any]:
        query = self.db.query(ThreatPulse)
        if search:
            like = f"%{search}%"
            query = query.filter(
                (ThreatPulse.name.ilike(like))
                | (ThreatPulse.description.ilike(like))
                | (ThreatPulse.pulse_id.ilike(like))
                | (ThreatPulse.adversary.ilike(like))
            )
        total = query.count()
        rows = query.order_by(desc(ThreatPulse.modified_at), desc(ThreatPulse.retrieved_at)).offset(offset).limit(limit).all()
        return {"total": total, "limit": limit, "offset": offset, "items": rows}

    def get_pulse_detail(self, pulse_id: str) -> Dict[str, Any]:
        """Return normalized local ThreatPulse details and optionally refresh from GET /api/v1/pulses/{pulse_id}."""
        now_utc = datetime.now(timezone.utc)
        pulse_row = self.db.query(ThreatPulse).filter(ThreatPulse.pulse_id == pulse_id).first()
        otx = self._get_provider("otx")
        remote_indicators: List[Dict[str, Any]] = []

        if isinstance(otx, OtxProvider):
            configured, _, _ = self._is_provider_configured(otx)
            if configured and (not pulse_row or not pulse_row.description):
                try:
                    remote = otx.get_pulse_details(pulse_id)
                    if remote and remote.get("id"):
                        pulse_row = self._upsert_pulse(remote, now_utc)
                        remote_indicators = remote.get("indicators") or []
                        self.db.commit()
                except ThreatProviderError:
                    pass

        if not pulse_row:
            return {}

        linked_enrichments = (
            self.db.query(ThreatEnrichmentResult)
            .filter(ThreatEnrichmentResult.provider_name == "otx")
            .order_by(desc(ThreatEnrichmentResult.last_checked_at))
            .limit(200)
            .all()
        )
        local_indicators = [
            {
                "indicator_value": e.indicator_value,
                "indicator_type": e.indicator_type,
                "provider_verdict": e.provider_verdict,
                "last_checked_at": e.last_checked_at,
            }
            for e in linked_enrichments
            if str((e.metadata_json or {}).get("pulse_id") or "") == pulse_row.pulse_id
        ]

        return {
            "pulse": {
                "id": pulse_row.id,
                "pulse_id": pulse_row.pulse_id,
                "name": pulse_row.name,
                "description": pulse_row.description,
                "source": pulse_row.source,
                "author_name": pulse_row.author_name,
                "tlp": pulse_row.tlp,
                "tags": pulse_row.tags or [],
                "references": pulse_row.references or [],
                "targeted_countries": pulse_row.targeted_countries or [],
                "adversary": pulse_row.adversary,
                "indicator_count": pulse_row.indicator_count,
                "first_seen_at": pulse_row.first_seen_at,
                "modified_at": pulse_row.modified_at,
                "retrieved_at": pulse_row.retrieved_at,
            },
            "indicators": local_indicators if local_indicators else [
                {"indicator_value": i.get("indicator"), "indicator_type": i.get("type"), "provider_verdict": "SUSPICIOUS"}
                for i in remote_indicators[:50]
                if i.get("indicator")
            ],
        }

    def sync_cisa_kev(self, force: bool = False, actor: Optional[User] = None) -> Dict[str, Any]:
        cisa = self._get_provider("cisa_kev")
        if not isinstance(cisa, CisaKevProvider):
            raise ThreatProviderError("CISA KEV provider not registered.")
        res = cisa.sync_catalog(force=force)
        self._audit(
            "cisa_kev",
            "SYNC_CATALOG",
            "SUCCESS",
            actor=actor,
            records_processed=res.get("added", 0) + res.get("updated", 0),
            details={"skipped": res.get("skipped"), "catalog_version": res.get("catalog_version")},
        )
        self.db.commit()
        return res

    def serialize_indicator(self, ind: ThreatIndicator) -> Dict[str, Any]:
        now_utc = datetime.now(timezone.utc)
        enrichments = []
        for e in ind.enrichments:
            is_fresh = False
            if e.expires_at:
                exp = e.expires_at.replace(tzinfo=timezone.utc) if e.expires_at.tzinfo is None else e.expires_at
                is_fresh = exp > now_utc
            enrichments.append({
                "id": e.id,
                "indicator_value": e.indicator_value,
                "indicator_type": e.indicator_type,
                "provider_name": e.provider_name,
                "provider_score": e.provider_score,
                "provider_verdict": e.provider_verdict,
                "reference_title": e.reference_title,
                "reference_url": e.reference_url,
                "metadata_json": e.metadata_json or {},
                "first_observed_at": e.first_observed_at,
                "last_checked_at": e.last_checked_at,
                "expires_at": e.expires_at,
                "is_fresh": is_fresh,
                "last_error": e.last_error,
            })

        return {
            "id": ind.id,
            "indicator_value": ind.indicator_value,
            "indicator_type": ind.indicator_type,
            "first_observed_at": ind.first_observed_at,
            "last_checked_at": ind.last_checked_at,
            "match_count": ind.match_count,
            "enrichments": enrichments,
        }

    def get_overview(self) -> Dict[str, Any]:
        providers = self.get_provider_statuses()
        total_indicators = self.db.query(ThreatIndicator).count()
        total_enrichments = self.db.query(ThreatEnrichmentResult).count()
        matches = (
            self.db.query(ThreatIndicator)
            .filter(ThreatIndicator.match_count > 0)
            .count()
        )
        kev_count = self.db.query(CisaKevEntry).count()
        pulses_count = self.db.query(ThreatPulse).count()
        recent_pulses = (
            self.db.query(ThreatPulse)
            .order_by(desc(ThreatPulse.modified_at), desc(ThreatPulse.retrieved_at))
            .limit(8)
            .all()
        )
        recent = (
            self.db.query(ThreatIndicator)
            .order_by(desc(ThreatIndicator.updated_at))
            .limit(12)
            .all()
        )
        return {
            "total_indicators": total_indicators,
            "total_enrichments": total_enrichments,
            "malicious_or_suspicious_matches": matches,
            "cisa_kev_count": kev_count,
            "pulses_count": pulses_count,
            "providers": providers,
            "recent_indicators": [self.serialize_indicator(i) for i in recent],
            "recent_pulses": recent_pulses,
        }
