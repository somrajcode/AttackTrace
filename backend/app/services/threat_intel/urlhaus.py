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


class UrlhausProvider(BaseThreatIntelProvider):
    """
    Abuse.ch URLhaus API v1 lookup provider.
    Queries known malware-distribution URLs, hosts, and payload hashes without visiting URLs or downloading payloads.
    """

    provider_name = "urlhaus"
    display_name = "Abuse.ch URLhaus"
    requires_api_key = True
    supported_types = ("url", "domain", "ipv4", "hash")
    BASE_URL = "https://urlhaus-api.abuse.ch/v1"

    def __init__(
        self,
        auth_key: Optional[str] = None,
        enabled: Optional[bool] = None,
        timeout_seconds: float = 15.0,
        max_retries: int = 1,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.auth_key = (settings.URLHAUS_AUTH_KEY if auth_key is None else auth_key).strip()
        self._enabled = bool(settings.URLHAUS_ENABLED) if enabled is None else bool(enabled)
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._transport = transport

    def is_enabled(self) -> bool:
        return self._enabled

    def is_configured(self) -> Tuple[bool, List[str]]:
        missing = [] if self.auth_key else ["URLHAUS_AUTH_KEY"]
        return self._enabled and len(missing) == 0, missing

    def _post_query(self, endpoint: str, form_data: Dict[str, str]) -> Dict[str, Any]:
        url = f"{self.BASE_URL}{endpoint}"
        headers = {
            "Accept": "application/json",
            "Auth-Key": self.auth_key,
        }
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(
                    headers=headers,
                    verify=True,
                    timeout=self.timeout_seconds,
                    transport=self._transport,
                ) as client:
                    resp = client.post(url, data=form_data)

                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", "2") or 2)
                    if attempt < self.max_retries:
                        time.sleep(min(max(retry_after, 1), 5))
                        continue
                    raise ThreatProviderRateLimitError("URLhaus API rate limit exceeded (HTTP 429).", retry_after=retry_after)

                if resp.status_code in (401, 403):
                    raise ThreatProviderError("URLhaus Auth-Key rejected. Verify URLHAUS_AUTH_KEY.", status_code=resp.status_code)

                if resp.status_code >= 500 and attempt < self.max_retries:
                    time.sleep(1)
                    continue

                if resp.status_code >= 400:
                    raise ThreatProviderError(f"URLhaus API error ({resp.status_code}).", status_code=resp.status_code)

                return resp.json() if resp.content else {}
            except ThreatProviderError:
                raise
            except httpx.TimeoutException as exc:
                if attempt < self.max_retries:
                    time.sleep(1)
                    continue
                raise ThreatProviderError("URLhaus request timed out.") from exc
            except httpx.RequestError as exc:
                raise ThreatProviderError(f"Network error contacting URLhaus: {type(exc).__name__}") from exc

        raise ThreatProviderError("URLhaus request failed.")

    def test_connection(self) -> Dict[str, Any]:
        configured, missing = self.is_configured()
        if not configured:
            return {"connected": False, "error": f"Missing or disabled: {', '.join(missing) or 'URLHAUS_ENABLED=false'}"}
        data = self._post_query("/host/", {"host": "example.com"})
        return {
            "connected": True,
            "query_status": data.get("query_status"),
        }

    def lookup(self, value: str, indicator_type: str) -> Optional[ProviderLookupResult]:
        if indicator_type not in self.supported_types:
            return None

        if indicator_type == "url":
            data = self._post_query("/url/", {"url": value})
        elif indicator_type in ("domain", "ipv4"):
            data = self._post_query("/host/", {"host": value})
        elif indicator_type == "hash":
            if len(value) == 32:
                data = self._post_query("/payload/", {"md5_hash": value})
            elif len(value) == 64:
                data = self._post_query("/payload/", {"sha256_hash": value})
            else:
                return None
        else:
            return None

        q_status = data.get("query_status")
        if q_status == "ok":
            threat = data.get("threat") or (data.get("signature") or "malware_distribution")
            url_count = data.get("url_count") or (1 if indicator_type == "url" else 0)
            tags = data.get("tags") or []
            ref_url = data.get("urlhaus_reference") or "https://urlhaus.abuse.ch/"
            verdict = "MALICIOUS"
            score = 100.0 if (data.get("url_status") == "online" or url_count > 0) else 80.0
            title = f"URLhaus Match: {threat}"
        elif q_status in ("no_results", "not_found"):
            verdict = "CLEAN"
            score = 0.0
            threat = None
            tags = []
            ref_url = "https://urlhaus.abuse.ch/"
            title = "URLhaus: No matching entries"
        else:
            verdict = "UNKNOWN"
            score = None
            threat = None
            tags = []
            ref_url = "https://urlhaus.abuse.ch/"
            title = f"URLhaus query status: {q_status}"

        return ProviderLookupResult(
            provider_name=self.provider_name,
            indicator_value=value,
            indicator_type=indicator_type,
            provider_verdict=verdict,
            provider_score=score,
            reference_title=title,
            reference_url=ref_url,
            metadata_json={
                "query_status": q_status,
                "threat": threat,
                "url_status": data.get("url_status"),
                "url_count": data.get("url_count"),
                "tags": tags,
                "signature": data.get("signature"),
                "file_type": data.get("file_type"),
            },
            retrieved_at=datetime.now(timezone.utc),
        )
