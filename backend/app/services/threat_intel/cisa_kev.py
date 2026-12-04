from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.threat_intel import CisaKevEntry
from app.models.integration import ProviderSyncState
from app.services.threat_intel.base import (
    BaseThreatIntelProvider,
    ProviderLookupResult,
    ThreatProviderError,
)


class CisaKevProvider(BaseThreatIntelProvider):
    """
    CISA Known Exploited Vulnerabilities (KEV) public catalog provider.
    Maintains a locally indexed vulnerability table and supports conditional sync to avoid unnecessary downloads.
    """

    provider_name = "cisa_kev"
    display_name = "CISA KEV Catalog"
    requires_api_key = False
    supported_types = ("cve",)
    FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(
        self,
        db: Session,
        enabled: Optional[bool] = None,
        timeout_seconds: float = 20.0,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.db = db
        self._enabled = bool(settings.CISA_KEV_ENABLED) if enabled is None else bool(enabled)
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def is_enabled(self) -> bool:
        return self._enabled

    def is_configured(self) -> Tuple[bool, List[str]]:
        return self._enabled, ([] if self._enabled else ["CISA_KEV_ENABLED"])

    def _get_sync_state(self) -> ProviderSyncState:
        row = self.db.query(ProviderSyncState).filter(ProviderSyncState.provider_name == self.provider_name).first()
        if not row:
            row = ProviderSyncState(
                provider_name=self.provider_name,
                enabled=self._enabled,
                status="CONNECTED" if self._enabled else "UNCONFIGURED",
                metadata_json={},
            )
            self.db.add(row)
            self.db.flush()
        return row

    def sync_catalog(self, force: bool = False) -> Dict[str, Any]:
        """Download and index CISA KEV vulnerabilities, skipping unchanged catalog revisions via ETag / catalogVersion."""
        if not self._enabled:
            raise ThreatProviderError("CISA KEV provider is disabled.")

        state = self._get_sync_state()
        headers: Dict[str, str] = {"Accept": "application/json"}
        etag = (state.metadata_json or {}).get("etag")
        if etag and not force:
            headers["If-None-Match"] = etag

        now_utc = datetime.now(timezone.utc)
        try:
            with httpx.Client(
                headers=headers,
                verify=True,
                timeout=self.timeout_seconds,
                transport=self._transport,
            ) as client:
                resp = client.get(self.FEED_URL)

            if resp.status_code == 304:
                state.last_sync_at = now_utc
                state.last_success_at = now_utc
                state.status = "CONNECTED"
                state.last_error = None
                self.db.commit()
                total_local = self.db.query(CisaKevEntry).count()
                return {
                    "skipped": True,
                    "reason": "Catalog unchanged (HTTP 304 Not Modified)",
                    "catalog_version": state.last_watermark,
                    "added": 0,
                    "updated": 0,
                    "total_indexed": total_local,
                    "synced_at": now_utc,
                }

            if resp.status_code >= 400:
                raise ThreatProviderError(f"CISA KEV download failed ({resp.status_code}).", status_code=resp.status_code)

            payload = resp.json()
            catalog_version = str(payload.get("catalogVersion") or payload.get("dateReleased") or "")
            if not force and catalog_version and catalog_version == state.last_watermark and self.db.query(CisaKevEntry).count() > 0:
                state.last_sync_at = now_utc
                state.last_success_at = now_utc
                state.status = "CONNECTED"
                state.last_error = None
                self.db.commit()
                return {
                    "skipped": True,
                    "reason": f"Catalog version {catalog_version} already indexed",
                    "catalog_version": catalog_version,
                    "added": 0,
                    "updated": 0,
                    "total_indexed": self.db.query(CisaKevEntry).count(),
                    "synced_at": now_utc,
                }

            vulns = payload.get("vulnerabilities") or []
            existing_map = {
                e.cve_id: e for e in self.db.query(CisaKevEntry).all()
            }

            added = 0
            updated = 0
            for v in vulns:
                cve_id = str(v.get("cveID") or "").strip().upper()
                if not cve_id:
                    continue
                entry = existing_map.get(cve_id)
                if not entry:
                    entry = CisaKevEntry(
                        cve_id=cve_id,
                        vendor_project=v.get("vendorProject"),
                        product=v.get("product"),
                        vulnerability_name=v.get("vulnerabilityName") or cve_id,
                        date_added=v.get("dateAdded"),
                        short_description=v.get("shortDescription"),
                        required_action=v.get("requiredAction"),
                        due_date=v.get("dueDate"),
                        known_ransomware_campaign_use=v.get("knownRansomwareCampaignUse"),
                        notes=v.get("notes"),
                        synced_at=now_utc,
                    )
                    self.db.add(entry)
                    added += 1
                else:
                    entry.vendor_project = v.get("vendorProject")
                    entry.product = v.get("product")
                    entry.vulnerability_name = v.get("vulnerabilityName") or entry.vulnerability_name
                    entry.date_added = v.get("dateAdded")
                    entry.short_description = v.get("shortDescription")
                    entry.required_action = v.get("requiredAction")
                    entry.due_date = v.get("dueDate")
                    entry.known_ransomware_campaign_use = v.get("knownRansomwareCampaignUse")
                    entry.notes = v.get("notes")
                    entry.synced_at = now_utc
                    updated += 1

            state.last_sync_at = now_utc
            state.last_success_at = now_utc
            state.last_watermark = catalog_version or now_utc.date().isoformat()
            state.records_synced_total = len(vulns)
            state.status = "CONNECTED"
            state.last_error = None
            new_meta = dict(state.metadata_json or {})
            if resp.headers.get("ETag"):
                new_meta["etag"] = resp.headers.get("ETag")
            state.metadata_json = new_meta
            self.db.commit()

            return {
                "skipped": False,
                "reason": "Catalog synchronized",
                "catalog_version": state.last_watermark,
                "added": added,
                "updated": updated,
                "total_indexed": self.db.query(CisaKevEntry).count(),
                "synced_at": now_utc,
            }
        except ThreatProviderError as exc:
            state.status = "DEGRADED"
            state.last_error = str(exc)
            self.db.commit()
            raise
        except httpx.TimeoutException as exc:
            state.status = "DEGRADED"
            state.last_error = "CISA KEV download timed out."
            self.db.commit()
            raise ThreatProviderError("CISA KEV catalog download timed out.") from exc
        except httpx.RequestError as exc:
            state.status = "DISCONNECTED"
            state.last_error = f"Network error downloading CISA KEV: {type(exc).__name__}"
            self.db.commit()
            raise ThreatProviderError(state.last_error) from exc

    def test_connection(self) -> Dict[str, Any]:
        if not self._enabled:
            return {"connected": False, "error": "CISA_KEV_ENABLED is false."}
        res = self.sync_catalog(force=False)
        return {
            "connected": True,
            "total_indexed": res["total_indexed"],
            "catalog_version": res["catalog_version"],
            "skipped": res["skipped"],
        }

    def lookup(self, value: str, indicator_type: str) -> Optional[ProviderLookupResult]:
        if indicator_type != "cve":
            return None

        clean_cve = value.strip().upper()
        entry = self.db.query(CisaKevEntry).filter(CisaKevEntry.cve_id == clean_cve).first()
        if not entry and self._enabled and self.db.query(CisaKevEntry).count() == 0:
            # Populate local index once on first CVE check if still empty
            self.sync_catalog(force=False)
            entry = self.db.query(CisaKevEntry).filter(CisaKevEntry.cve_id == clean_cve).first()

        if entry:
            return ProviderLookupResult(
                provider_name=self.provider_name,
                indicator_value=clean_cve,
                indicator_type="cve",
                provider_verdict="KNOWN_EXPLOITED",
                provider_score=100.0,
                reference_title=f"{entry.cve_id}: {entry.vulnerability_name}",
                reference_url=f"https://nvd.nist.gov/vuln/detail/{clean_cve}",
                metadata_json={
                    "vendor_project": entry.vendor_project,
                    "product": entry.product,
                    "vulnerability_name": entry.vulnerability_name,
                    "date_added": entry.date_added,
                    "due_date": entry.due_date,
                    "required_action": entry.required_action,
                    "known_ransomware_campaign_use": entry.known_ransomware_campaign_use,
                    "short_description": entry.short_description,
                },
                retrieved_at=datetime.now(timezone.utc),
            )

        return ProviderLookupResult(
            provider_name=self.provider_name,
            indicator_value=clean_cve,
            indicator_type="cve",
            provider_verdict="CLEAN",
            provider_score=0.0,
            reference_title=f"{clean_cve}: Not listed in CISA KEV catalog",
            reference_url=f"https://nvd.nist.gov/vuln/detail/{clean_cve}",
            metadata_json={"in_cisa_kev": False},
            retrieved_at=datetime.now(timezone.utc),
        )
