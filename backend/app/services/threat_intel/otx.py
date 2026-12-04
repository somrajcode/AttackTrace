from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse
import httpx

from app.core.config import settings
from app.services.threat_intel.base import (
    BaseThreatIntelProvider,
    ProviderLookupResult,
    ThreatProviderError,
    ThreatProviderRateLimitError,
    is_private_or_reserved_ip,
)


def normalize_otx_base_url(raw_url: Optional[str]) -> str:
    """Validate and normalize OTX_BASE_URL, enforcing HTTPS and blocking local/private SSRF targets."""
    val = (raw_url or "https://otx.alienvault.com").strip().rstrip("/")
    if val.endswith("/api/v1"):
        val = val[:-7].rstrip("/")
    parsed = urlparse(val)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ThreatProviderError("OTX_BASE_URL must be a valid HTTPS URL (e.g. https://otx.alienvault.com).")
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local") or host.endswith(".internal") or is_private_or_reserved_ip(host):
        raise ThreatProviderError("OTX_BASE_URL cannot target localhost or private network addresses.")
    return f"{parsed.scheme}://{parsed.netloc}"


class OtxProvider(BaseThreatIntelProvider):
    """AlienVault OTX API v1 threat intelligence provider."""

    provider_name = "otx"
    display_name = "AlienVault OTX"
    requires_api_key = True
    supported_types = ("ipv4", "ipv6", "domain", "url", "hash", "cve")

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        enabled: Optional[bool] = None,
        timeout_seconds: float = 15.0,
        max_retries: int = 1,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.api_key = (settings.OTX_API_KEY if api_key is None else api_key).strip()
        raw_base = settings.OTX_BASE_URL if base_url is None else base_url
        try:
            self.base_url = normalize_otx_base_url(raw_base)
            self._base_url_error: Optional[str] = None
        except ThreatProviderError as exc:
            self.base_url = "https://otx.alienvault.com"
            self._base_url_error = str(exc)
        self._enabled = bool(settings.OTX_ENABLED) if enabled is None else bool(enabled)
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._transport = transport

    @property
    def api_base(self) -> str:
        return f"{self.base_url}/api/v1"

    def is_enabled(self) -> bool:
        return self._enabled

    def is_configured(self) -> Tuple[bool, List[str]]:
        missing = []
        if not self.api_key:
            missing.append("OTX_API_KEY")
        if self._base_url_error:
            missing.append("OTX_BASE_URL")
        return self._enabled and len(missing) == 0, missing

    def _request(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._base_url_error:
            raise ThreatProviderError(self._base_url_error)
        if not self.api_key:
            raise ThreatProviderError("OTX_API_KEY is not configured.", status_code=401)

        url = f"{self.api_base}{path}"
        headers = {
            "Accept": "application/json",
            "X-OTX-API-KEY": self.api_key,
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
                    raise ThreatProviderRateLimitError("AlienVault OTX rate limit exceeded (HTTP 429).", retry_after=retry_after)

                if resp.status_code in (401, 403):
                    raise ThreatProviderError("AlienVault OTX authentication failed. Verify OTX_API_KEY.", status_code=resp.status_code)

                if resp.status_code == 404:
                    return {}

                if resp.status_code >= 500 and attempt < self.max_retries:
                    time.sleep(1)
                    continue

                if resp.status_code >= 400:
                    raise ThreatProviderError(f"AlienVault OTX API error ({resp.status_code}).", status_code=resp.status_code)

                return resp.json() if resp.content else {}
            except ThreatProviderError:
                raise
            except httpx.TimeoutException as exc:
                if attempt < self.max_retries:
                    time.sleep(1)
                    continue
                raise ThreatProviderError("AlienVault OTX request timed out.") from exc
            except httpx.RequestError as exc:
                raise ThreatProviderError(f"Network error contacting AlienVault OTX: {type(exc).__name__}") from exc

        raise ThreatProviderError("AlienVault OTX request failed.")

    def test_connection(self) -> Dict[str, Any]:
        configured, missing = self.is_configured()
        if not configured:
            return {"connected": False, "error": f"Missing or disabled: {', '.join(missing) or 'OTX_ENABLED=false'}"}
        data = self._request("/user/me")
        # Also verify pulse subscription endpoint readability if /user/me returned minimal payload
        return {
            "connected": True,
            "username": data.get("username"),
            "member_since": data.get("member_since"),
            "base_url": self.base_url,
        }

    def get_subscribed_pulses(
        self,
        limit: int = 20,
        modified_since: Optional[str] = None,
        max_pages: int = 3,
    ) -> List[Dict[str, Any]]:
        """Retrieve subscribed pulses from GET /api/v1/pulses/subscribed with page pagination and incremental modified_since."""
        all_results: List[Dict[str, Any]] = []
        for page in range(1, max(1, max_pages) + 1):
            params: Dict[str, Any] = {"limit": limit, "page": page}
            if modified_since:
                params["modified_since"] = modified_since
            data = self._request("/pulses/subscribed", params=params)
            batch = data.get("results") or []
            if not batch:
                break
            all_results.extend(batch)
            if not data.get("next") or len(batch) < limit:
                break
        return all_results

    def get_pulse_details(self, pulse_id: str) -> Dict[str, Any]:
        """Retrieve complete metadata and indicators for a pulse via GET /api/v1/pulses/{pulse_id}."""
        clean_id = (pulse_id or "").strip()
        if not clean_id:
            return {}
        return self._request(f"/pulses/{quote(clean_id, safe='')}")

    def lookup(self, value: str, indicator_type: str) -> Optional[ProviderLookupResult]:
        if indicator_type not in self.supported_types:
            return None

        type_segments = {
            "ipv4": "IPv4",
            "ipv6": "IPv6",
            "domain": "domain",
            "url": "url",
            "hash": "file",
            "cve": "cve",
        }
        seg = type_segments.get(indicator_type, "file")
        path = f"/indicators/{seg}/{quote(value, safe='')}/general"

        data = self._request(path)
        pulse_info = data.get("pulse_info") or {}
        pulse_count = int(pulse_info.get("count") or 0)
        pulses = pulse_info.get("pulses") or []

        pulse_names = [p.get("name") for p in pulses[:5] if p.get("name")]
        pulse_ids = [str(p.get("id")) for p in pulses[:5] if p.get("id")]
        first_pulse = pulses[0] if pulses else {}
        first_pulse_id = first_pulse.get("id")

        tags: List[str] = []
        references: List[str] = []
        for p in pulses[:5]:
            for t in (p.get("tags") or []):
                if t and t not in tags:
                    tags.append(str(t))
            for r in (p.get("references") or []):
                if r and r not in references:
                    references.append(str(r))

        if pulse_count >= 3:
            verdict = "MALICIOUS"
        elif pulse_count >= 1:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN" if data else "UNKNOWN"

        indicator_web_seg = "ip" if indicator_type in ("ipv4", "ipv6") else indicator_type
        return ProviderLookupResult(
            provider_name=self.provider_name,
            indicator_value=value,
            indicator_type=indicator_type,
            provider_verdict=verdict,
            provider_score=float(pulse_count),
            reference_title=pulse_names[0] if pulse_names else f"OTX Pulses: {pulse_count}",
            reference_url=(
                f"{self.base_url}/pulse/{first_pulse_id}"
                if first_pulse_id
                else f"{self.base_url}/indicator/{indicator_web_seg}/{quote(value, safe='')}"
            ),
            metadata_json={
                "pulse_count": pulse_count,
                "pulse_ids": pulse_ids,
                "pulse_id": str(first_pulse_id) if first_pulse_id else None,
                "pulse_name": pulse_names[0] if pulse_names else None,
                "pulse_names": pulse_names,
                "pulse_tags": tags[:12],
                "tlp": first_pulse.get("TLP") or first_pulse.get("tlp"),
                "references": references[:6],
                "country_name": data.get("country_name"),
                "asn": data.get("asn"),
                "reputation": data.get("reputation"),
            },
            retrieved_at=datetime.now(timezone.utc),
        )
