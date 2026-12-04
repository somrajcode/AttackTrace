from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.core.config import settings
from app.services.threat_intel.base import (
    BaseThreatIntelProvider,
    ProviderLookupResult,
    ThreatProviderError,
    ThreatProviderRateLimitError,
)


class AbuseIpdbProvider(BaseThreatIntelProvider):
    """
    AbuseIPDB API v2 IP reputation lookup provider (read-only).
    Never automatically submits abuse reports.
    """

    provider_name = "abuseipdb"
    display_name = "AbuseIPDB"
    requires_api_key = True
    supported_types = ("ipv4", "ipv6")
    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(
        self,
        api_key: Optional[str] = None,
        enabled: Optional[bool] = None,
        timeout_seconds: float = 15.0,
        max_retries: int = 1,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.api_key = (settings.ABUSEIPDB_API_KEY if api_key is None else api_key).strip()
        self._enabled = bool(settings.ABUSEIPDB_ENABLED) if enabled is None else bool(enabled)
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._transport = transport

    def is_enabled(self) -> bool:
        return self._enabled

    def is_configured(self) -> Tuple[bool, List[str]]:
        missing = [] if self.api_key else ["ABUSEIPDB_API_KEY"]
        return self._enabled and len(missing) == 0, missing

    def _check_ip(self, ip_address: str, max_age_days: int = 90) -> Dict[str, Any]:
        url = f"{self.BASE_URL}/check"
        headers = {
            "Accept": "application/json",
            "Key": self.api_key,
        }
        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": max_age_days,
            "verbose": "true",
        }
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(
                    headers=headers,
                    verify=True,
                    timeout=self.timeout_seconds,
                    transport=self._transport,
                ) as client:
                    resp = client.get(url, params=params)

                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", "2") or 2)
                    if attempt < self.max_retries:
                        time.sleep(min(max(retry_after, 1), 5))
                        continue
                    raise ThreatProviderRateLimitError("AbuseIPDB API rate limit exceeded (HTTP 429).", retry_after=retry_after)

                if resp.status_code in (401, 403):
                    raise ThreatProviderError("AbuseIPDB authentication failed. Verify ABUSEIPDB_API_KEY.", status_code=resp.status_code)

                if resp.status_code >= 500 and attempt < self.max_retries:
                    time.sleep(1)
                    continue

                if resp.status_code >= 400:
                    raise ThreatProviderError(f"AbuseIPDB API error ({resp.status_code}).", status_code=resp.status_code)

                payload = resp.json() if resp.content else {}
                data = payload.get("data") or {}
                data["_rate_limit_remaining"] = resp.headers.get("X-RateLimit-Remaining")
                return data
            except ThreatProviderError:
                raise
            except httpx.TimeoutException as exc:
                if attempt < self.max_retries:
                    time.sleep(1)
                    continue
                raise ThreatProviderError("AbuseIPDB request timed out.") from exc
            except httpx.RequestError as exc:
                raise ThreatProviderError(f"Network error contacting AbuseIPDB: {type(exc).__name__}") from exc

        raise ThreatProviderError("AbuseIPDB request failed.")

    def test_connection(self) -> Dict[str, Any]:
        configured, missing = self.is_configured()
        if not configured:
            return {"connected": False, "error": f"Missing or disabled: {', '.join(missing) or 'ABUSEIPDB_ENABLED=false'}"}
        # Query benign well-known public resolver 8.8.8.8 without modifying state
        data = self._check_ip("8.8.8.8", max_age_days=30)
        return {
            "connected": True,
            "rate_limit_remaining": data.get("_rate_limit_remaining"),
        }

    def lookup(self, value: str, indicator_type: str) -> Optional[ProviderLookupResult]:
        if indicator_type not in self.supported_types:
            return None

        data = self._check_ip(value, max_age_days=90)
        score = float(data.get("abuseConfidenceScore") or 0)
        total_reports = int(data.get("totalReports") or 0)

        if score >= 75:
            verdict = "MALICIOUS"
        elif score >= 25 or total_reports > 0:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        return ProviderLookupResult(
            provider_name=self.provider_name,
            indicator_value=value,
            indicator_type=indicator_type,
            provider_verdict=verdict,
            provider_score=score,
            reference_title=f"AbuseIPDB Score {int(score)}% ({total_reports} reports)",
            reference_url=f"https://www.abuseipdb.com/check/{value}",
            metadata_json={
                "abuse_confidence_score": score,
                "total_reports": total_reports,
                "num_distinct_users": data.get("numDistinctUsers"),
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "usage_type": data.get("usageType"),
                "is_tor": data.get("isTor"),
                "last_reported_at": data.get("lastReportedAt"),
                "rate_limit_remaining": data.get("_rate_limit_remaining"),
            },
            retrieved_at=datetime.now(timezone.utc),
        )
