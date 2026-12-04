import json
import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings
from app.database.session import SessionLocal
from app.database.init_db import init_db
from app.models.threat_intel import ThreatIndicator, ThreatEnrichmentResult, CisaKevEntry, ThreatPulse, EventIndicatorLink
from app.models.integration import ProviderSyncState, IntegrationAuditLog
from app.services.threat_intel.base import (
    IndicatorValidationError,
    PrivateIndicatorExcludedError,
    ThreatProviderError,
    validate_and_classify_indicator,
)
from app.services.threat_intel.otx import OtxProvider, normalize_otx_base_url
from app.services.threat_intel.abuseipdb import AbuseIpdbProvider
from app.services.threat_intel.urlhaus import UrlhausProvider
from app.services.threat_intel.cisa_kev import CisaKevProvider
from app.services.threat_intel.engine import ThreatIntelEngine

client = TestClient(app)


@pytest.fixture(scope="module", autouse=True)
def ensure_db_migrated():
    db = SessionLocal()
    try:
        init_db(db)
    finally:
        db.close()


@pytest.fixture(scope="module")
def analyst_headers():
    res = client.post("/api/auth/login", data={"username": "analyst", "password": "AttackTrace2026!"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.fixture(scope="module")
def admin_headers():
    res = client.post("/api/auth/login", data={"username": "admin", "password": "AdminTrace2026!"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.fixture(autouse=True)
def clean_ti_state():
    db = SessionLocal()
    try:
        db.query(EventIndicatorLink).delete()
        db.query(ThreatEnrichmentResult).delete()
        db.query(ThreatIndicator).delete()
        db.query(CisaKevEntry).delete()
        db.query(ThreatPulse).delete()
        db.query(ProviderSyncState).filter(
            ProviderSyncState.provider_name.in_(["otx", "abuseipdb", "urlhaus", "cisa_kev"])
        ).delete(synchronize_session=False)
        db.query(IntegrationAuditLog).filter(
            IntegrationAuditLog.provider_name.in_(["otx", "abuseipdb", "urlhaus", "cisa_kev"])
        ).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def test_indicator_validation_and_private_ip_exclusion(analyst_headers):
    assert validate_and_classify_indicator("185.220.101.45") == ("185.220.101.45", "ipv4")
    assert validate_and_classify_indicator("2001:4860:4860::8888") == ("2001:4860:4860::8888", "ipv6")
    assert validate_and_classify_indicator("Evil-Domain.Example") == ("evil-domain.example", "domain")
    assert validate_and_classify_indicator("https://bad.example.com/payload.exe") == ("https://bad.example.com/payload.exe", "url")
    assert validate_and_classify_indicator("44D88612FEA8A8F36DE82E1278ABB02F") == ("44d88612fea8a8f36de82e1278abb02f", "hash")
    assert validate_and_classify_indicator("cve-2024-3400") == ("CVE-2024-3400", "cve")

    # Private / loopback / link-local / reserved IPs MUST be excluded
    for private_ip in ["10.0.0.1", "192.168.1.10", "172.16.0.5", "127.0.0.1", "169.254.169.254", "::1"]:
        with pytest.raises(PrivateIndicatorExcludedError):
            validate_and_classify_indicator(private_ip)

    # Invalid indicators rejected
    for bad in ["not-an-indicator", "999.999.999.999", "CVE-24-1"]:
        with pytest.raises(IndicatorValidationError):
            validate_and_classify_indicator(bad)

    # API rejects private IP with 400 and invalid format with 422
    r_priv = client.post("/api/threat-intel/lookup", json={"value": "192.168.1.50"}, headers=analyst_headers)
    assert r_priv.status_code == 400
    r_bad = client.post("/api/threat-intel/lookup", json={"value": "invalid!!!"}, headers=analyst_headers)
    assert r_bad.status_code == 422


def test_otx_abuseipdb_urlhaus_cisa_kev_enrichment_caching_and_outage_resilience(monkeypatch):
    calls = {"otx": 0, "abuseipdb": 0, "urlhaus": 0, "cisa": 0}

    def otx_handler(request: httpx.Request) -> httpx.Response:
        calls["otx"] += 1
        assert request.headers.get("X-OTX-API-KEY") == "otx-secret-key"
        if request.url.path == "/api/v1/pulses/subscribed":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "id": "pulse-99",
                            "name": "Cobalt Strike Staging Servers",
                            "tags": ["c2", "cobaltstrike"],
                            "TLP": "amber",
                            "indicators": [
                                {"type": "IPv4", "indicator": "93.184.216.34"},
                                {"type": "IPv4", "indicator": "10.0.0.8"},  # Private IP inside pulse must be skipped!
                            ],
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "pulse_info": {"count": 4, "pulses": [{"id": "pulse-1", "name": "Tor Exit Nodes"}]},
                "country_name": "Germany",
                "asn": "AS1234",
            },
        )

    def abuse_handler(request: httpx.Request) -> httpx.Response:
        calls["abuseipdb"] += 1
        assert request.headers.get("Key") == "abuse-secret-key"
        # Simulate temporary HTTP 503 outage when forced, else healthy
        if calls["abuseipdb"] == 2:
            return httpx.Response(503, json={"errors": [{"detail": "Service unavailable"}]})
        return httpx.Response(
            200,
            headers={"X-RateLimit-Remaining": "999"},
            json={
                "data": {
                    "abuseConfidenceScore": 92,
                    "totalReports": 41,
                    "countryCode": "DE",
                    "isp": "Example ISP",
                    "isTor": True,
                }
            },
        )

    def urlhaus_handler(request: httpx.Request) -> httpx.Response:
        calls["urlhaus"] += 1
        assert request.headers.get("Auth-Key") == "urlhaus-secret-key"
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "threat": "malware_download",
                "url_status": "online",
                "tags": ["emotet"],
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
            },
        )

    def cisa_handler(request: httpx.Request) -> httpx.Response:
        calls["cisa"] += 1
        if request.headers.get("If-None-Match") == '"kev-v1"':
            return httpx.Response(304)
        return httpx.Response(
            200,
            headers={"ETag": '"kev-v1"'},
            json={
                "catalogVersion": "2026.12.04",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-3400",
                        "vendorProject": "Palo Alto Networks",
                        "product": "PAN-OS",
                        "vulnerabilityName": "PAN-OS GlobalProtect Command Injection",
                        "dateAdded": "2024-04-12",
                        "dueDate": "2024-04-19",
                        "requiredAction": "Apply mitigations per vendor instructions",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            },
        )

    db = SessionLocal()
    try:
        otx = OtxProvider(api_key="otx-secret-key", enabled=True, max_retries=0, transport=httpx.MockTransport(otx_handler))
        abuse = AbuseIpdbProvider(api_key="abuse-secret-key", enabled=True, max_retries=0, transport=httpx.MockTransport(abuse_handler))
        urlhaus = UrlhausProvider(auth_key="urlhaus-secret-key", enabled=True, max_retries=0, transport=httpx.MockTransport(urlhaus_handler))
        cisa = CisaKevProvider(db, enabled=True, transport=httpx.MockTransport(cisa_handler))
        engine = ThreatIntelEngine(db, providers=[otx, abuse, urlhaus, cisa])

        # 1. Lookup public IP across OTX + AbuseIPDB + URLhaus -> preserves separate provider attribution & scores
        res1 = engine.lookup_indicator("185.220.101.45")
        assert res1["cache_hits"] == 0
        assert set(res1["providers_queried"]) == {"otx", "abuseipdb", "urlhaus"}
        enrichments = {e["provider_name"]: e for e in res1["indicator"]["enrichments"]}
        assert enrichments["otx"]["provider_score"] == 4.0
        assert enrichments["otx"]["provider_verdict"] == "MALICIOUS"
        assert enrichments["abuseipdb"]["provider_score"] == 92.0
        assert enrichments["urlhaus"]["provider_verdict"] == "MALICIOUS"

        # 2. Second lookup hits cache (0 external queries!)
        res2 = engine.lookup_indicator("185.220.101.45")
        assert res2["cache_hits"] == 3
        assert res2["providers_queried"] == []
        assert calls["otx"] == 1
        assert calls["abuseipdb"] == 1

        # 3. Force refresh while AbuseIPDB suffers 503 outage -> OTX + URLhaus still succeed cleanly!
        res3 = engine.lookup_indicator("185.220.101.45", force_refresh=True)
        assert "abuseipdb" in res3["provider_errors"]
        assert calls["otx"] == 2  # Still succeeded despite AbuseIPDB failure

        # 4. OTX pulse sync skips private IP 10.0.0.8 and stores 93.184.216.34 + ThreatPulse
        pulse_res = engine.sync_otx_pulses(limit=5)
        assert pulse_res["pulses_fetched"] == 1
        assert pulse_res["indicators_extracted"] == 1
        assert db.query(ThreatPulse).count() == 1

        # 5. CISA KEV conditional sync & CVE enrichment
        kev1 = engine.sync_cisa_kev()
        assert kev1["skipped"] is False
        assert kev1["added"] == 1
        kev2 = engine.sync_cisa_kev()
        assert kev2["skipped"] is True  # ETag 304 skipped duplicate download

        cve_res = engine.lookup_indicator("CVE-2024-3400")
        cisa_enrich = next(e for e in cve_res["indicator"]["enrichments"] if e["provider_name"] == "cisa_kev")
        assert cisa_enrich["provider_verdict"] == "KNOWN_EXPLOITED"
        assert cisa_enrich["metadata_json"]["vendor_project"] == "Palo Alto Networks"
    finally:
        db.close()


def test_otx_api_auth_pagination_pulses_and_config_security(analyst_headers, admin_headers, monkeypatch):
    # 1. Verify OTX_BASE_URL SSRF rejection
    with pytest.raises(ThreatProviderError):
        normalize_otx_base_url("http://127.0.0.1:8080")
    assert normalize_otx_base_url("https://otx.alienvault.com/") == "https://otx.alienvault.com"

    # 2. Verify invalid API key (401) handled gracefully without leaking key
    def invalid_key_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("X-OTX-API-KEY") == "bad-secret-token"
        return httpx.Response(401, json={"detail": "Invalid API key"})

    db = SessionLocal()
    try:
        bad_otx = OtxProvider(
            api_key="bad-secret-token",
            enabled=True,
            max_retries=0,
            transport=httpx.MockTransport(invalid_key_handler),
        )
        eng_bad = ThreatIntelEngine(db, providers=[bad_otx])
        test_res = eng_bad.test_provider("otx")
        assert test_res["connected"] is False
        assert "authentication failed" in test_res["error"].lower()
        assert "bad-secret-token" not in json.dumps(test_res, default=str)
    finally:
        db.close()

    # 3. Verify paginated subscribed pulses, pulse detail endpoint, deduplication & watermark
    pages_called = []

    def paginated_otx_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("X-OTX-API-KEY") == "valid-secret-key"
        if request.url.path == "/api/v1/pulses/subscribed":
            page = int(request.url.params.get("page", "1"))
            pages_called.append((page, request.url.params.get("modified_since")))
            if page == 1:
                return httpx.Response(
                    200,
                    json={
                        "next": "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2",
                        "results": [
                            {
                                "id": "pulse-a",
                                "name": "APT Infrastructure Wave 1",
                                "description": "Active phishing & C2 nodes",
                                "TLP": "amber",
                                "tags": ["phishing", "c2"],
                                "references": ["https://example.org/advisory-1"],
                                "created": "2026-12-01T10:00:00Z",
                                "modified": "2026-12-04T08:00:00Z",
                                "indicators": [
                                    {"type": "domain", "indicator": "c2.badexample.org"},
                                    {"type": "IPv4", "indicator": "192.168.10.20"},  # private skipped
                                ],
                            }
                        ],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "next": None,
                    "results": [
                        {
                            "id": "pulse-b",
                            "name": "Malware Hash Batch",
                            "TLP": "green",
                            "tags": ["malware"],
                            "modified": "2026-12-04T09:00:00Z",
                            "indicators": [
                                {"type": "FileHash-SHA256", "indicator": "A" * 64},
                                {"type": "domain", "indicator": "c2.badexample.org"},  # duplicate normalized cleanly
                            ],
                        }
                    ],
                },
            )
        if request.url.path == "/api/v1/pulses/pulse-a":
            return httpx.Response(200, json={"id": "pulse-a", "name": "APT Infrastructure Wave 1", "indicators": []})
        return httpx.Response(404)

    db = SessionLocal()
    try:
        otx = OtxProvider(
            api_key="valid-secret-key",
            enabled=True,
            max_retries=0,
            transport=httpx.MockTransport(paginated_otx_handler),
        )
        eng = ThreatIntelEngine(db, providers=[otx])
        sync1 = eng.sync_otx_pulses(limit=1, max_pages=3)
        assert sync1["pulses_fetched"] == 2
        assert pages_called[0] == (1, None)
        assert pages_called[1] == (2, None)
        assert db.query(ThreatPulse).count() == 2
        assert db.query(ThreatIndicator).filter(ThreatIndicator.indicator_value == "c2.badexample.org").count() == 1
        assert sync1["last_watermark"] == "2026-12-04T09:00:00Z"

        # Second sync passes last_watermark as modified_since
        eng.sync_otx_pulses(limit=1, max_pages=1)
        assert pages_called[-1][1] == "2026-12-04T09:00:00Z"
    finally:
        db.close()

    # 4. Verify API endpoints & never expose API key
    monkeypatch.setattr(settings, "OTX_API_KEY", "never-leak-this-otx-key")
    st_res = client.get("/api/threat-intel/otx/status", headers=analyst_headers)
    assert st_res.status_code == 200
    assert st_res.json()["api_key_present"] is True
    assert "never-leak-this-otx-key" not in st_res.text

    pulses_res = client.get("/api/threat-intel/pulses", headers=analyst_headers)
    assert pulses_res.status_code == 200
    assert pulses_res.json()["total"] == 2

    detail_res = client.get("/api/threat-intel/pulses/pulse-a", headers=analyst_headers)
    assert detail_res.status_code == 200
    assert detail_res.json()["pulse"]["tlp"] == "amber"

    # Admin disable/enable OTX config toggle
    tog_res = client.patch("/api/threat-intel/otx/config", json={"enabled": False}, headers=admin_headers)
    assert tog_res.status_code == 200
    assert tog_res.json()["enabled"] is False
    assert tog_res.json()["status"] == "DISABLED"

    tog_on = client.patch("/api/threat-intel/otx/config", json={"enabled": True}, headers=admin_headers)
    assert tog_on.status_code == 200
    assert tog_on.json()["enabled"] is True


def test_provider_rate_limit_error_handled():
    def handler_429(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "12"})

    db = SessionLocal()
    try:
        abuse = AbuseIpdbProvider(
            api_key="abuse-key",
            enabled=True,
            max_retries=0,
            transport=httpx.MockTransport(handler_429),
        )
        engine = ThreatIntelEngine(db, providers=[abuse])
        res = engine.lookup_indicator("8.8.4.4")
        assert "abuseipdb" in res["provider_errors"]
        assert "429" in res["provider_errors"]["abuseipdb"]
    finally:
        db.close()
