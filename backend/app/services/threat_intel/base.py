from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
MD5_REGEX = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_REGEX = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")
CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class IndicatorValidationError(Exception):
    """Raised when an indicator does not conform to a valid IOC or CVE format."""


class PrivateIndicatorExcludedError(Exception):
    """Raised when an indicator is private, loopback, link-local, or reserved and must not be sent externally."""


class ThreatProviderError(Exception):
    """Raised when a threat intelligence provider returns an error or network failure."""

    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class ThreatProviderRateLimitError(ThreatProviderError):
    """Raised when a threat intelligence provider enforces HTTP 429 rate limiting."""

    def __init__(self, message: str, retry_after: Optional[int] = None):
        super().__init__(message, status_code=429)
        self.retry_after = retry_after


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if IP is private, loopback, link-local, multicast, reserved, or unspecified."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def validate_and_classify_indicator(
    raw_value: str,
    explicit_type: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Validate indicator syntax and classify into: ipv4, ipv6, domain, url, hash, or cve.
    Raises PrivateIndicatorExcludedError for private/loopback/reserved IPs or local URLs/domains.
    Raises IndicatorValidationError for invalid formats.
    """
    val = (raw_value or "").strip()
    if not val or len(val) > 500:
        raise IndicatorValidationError("Indicator value is empty or exceeds maximum length.")

    req_type = (explicit_type or "").strip().lower() or None

    # 1. CVE Check
    if req_type == "cve" or CVE_REGEX.match(val):
        if not CVE_REGEX.match(val):
            raise IndicatorValidationError(f"Invalid CVE identifier format: {val}")
        return val.upper(), "cve"

    # 2. IP Check (IPv4 / IPv6)
    if req_type in (None, "ipv4", "ipv6"):
        try:
            ip_obj = ipaddress.ip_address(val)
            detected_type = "ipv4" if ip_obj.version == 4 else "ipv6"
            if req_type and req_type != detected_type:
                raise IndicatorValidationError(f"Value '{val}' is {detected_type}, expected {req_type}.")
            if is_private_or_reserved_ip(val):
                raise PrivateIndicatorExcludedError(
                    f"IP address '{val}' is private, loopback, link-local, or reserved and will not be sent to external intelligence providers."
                )
            return str(ip_obj), detected_type
        except ValueError:
            if req_type in ("ipv4", "ipv6"):
                raise IndicatorValidationError(f"Invalid {req_type} address: {val}")

    # 3. Hash Check (MD5, SHA1, SHA256)
    if req_type == "hash" or MD5_REGEX.match(val) or SHA1_REGEX.match(val) or SHA256_REGEX.match(val):
        if MD5_REGEX.match(val) or SHA1_REGEX.match(val) or SHA256_REGEX.match(val):
            return val.lower(), "hash"
        raise IndicatorValidationError(f"Invalid file hash format (expected MD5, SHA1, or SHA256): {val}")

    # 4. URL Check
    if req_type == "url" or val.lower().startswith(("http://", "https://")):
        parsed = urlparse(val)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise IndicatorValidationError(f"Invalid URL format: {val}")
        host = parsed.hostname.lower().rstrip(".")
        if host in ("localhost", "127.0.0.1") or host.endswith((".local", ".internal", ".localhost")):
            raise PrivateIndicatorExcludedError(
                f"URL host '{host}' is internal/local and excluded from public threat intelligence lookups."
            )
        if is_private_or_reserved_ip(host):
            raise PrivateIndicatorExcludedError(
                f"URL host '{host}' resolves to a private/reserved IP and is excluded from public lookups."
            )
        return val, "url"

    # 5. Domain Check
    if req_type in (None, "domain"):
        host = val.lower().rstrip(".")
        if host in ("localhost",) or host.endswith((".local", ".internal", ".localhost")):
            raise PrivateIndicatorExcludedError(
                f"Domain '{host}' is local/internal and excluded from external threat intelligence."
            )
        if DOMAIN_REGEX.match(host) and not host.split(".")[-1].isdigit():
            return host, "domain"
        if req_type == "domain":
            raise IndicatorValidationError(f"Invalid domain format: {val}")

    raise IndicatorValidationError(f"Unrecognized or unsupported indicator format: {val}")


@dataclass
class ProviderLookupResult:
    provider_name: str
    indicator_value: str
    indicator_type: str
    provider_verdict: str = "UNKNOWN"
    provider_score: Optional[float] = None
    reference_title: Optional[str] = None
    reference_url: Optional[str] = None
    metadata_json: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class BaseThreatIntelProvider(ABC):
    """Common interface implemented by all external threat intelligence providers."""

    provider_name: str = ""
    display_name: str = ""
    requires_api_key: bool = True
    supported_types: Tuple[str, ...] = ()

    @abstractmethod
    def is_enabled(self) -> bool:
        pass

    @abstractmethod
    def is_configured(self) -> Tuple[bool, List[str]]:
        pass

    @abstractmethod
    def lookup(self, value: str, indicator_type: str) -> Optional[ProviderLookupResult]:
        pass

    @abstractmethod
    def test_connection(self) -> Dict[str, Any]:
        pass
