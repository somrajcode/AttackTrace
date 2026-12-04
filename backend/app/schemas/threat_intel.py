from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, ConfigDict, Field


class ThreatEnrichmentResultResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    indicator_value: str
    indicator_type: str
    provider_name: str
    provider_score: Optional[float] = None
    provider_verdict: str
    reference_title: Optional[str] = None
    reference_url: Optional[str] = None
    metadata_json: Dict[str, Any] = {}
    first_observed_at: datetime
    last_checked_at: datetime
    expires_at: Optional[datetime] = None
    is_fresh: bool = True
    last_error: Optional[str] = None


class ThreatIndicatorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    indicator_value: str
    indicator_type: str
    first_observed_at: datetime
    last_checked_at: Optional[datetime] = None
    match_count: int
    enrichments: List[ThreatEnrichmentResultResponse] = []


class IndicatorLookupRequest(BaseModel):
    value: str = Field(..., min_length=2, max_length=500)
    indicator_type: Optional[str] = None
    force_refresh: bool = False


class IndicatorLookupResponse(BaseModel):
    indicator: ThreatIndicatorResponse
    cache_hits: int
    providers_queried: List[str]
    provider_errors: Dict[str, str] = {}
    excluded_reason: Optional[str] = None


class ThreatProviderStatusItem(BaseModel):
    provider_name: str
    display_name: str
    enabled: bool
    configured: bool
    status: str  # CONNECTED, DEGRADED, DISCONNECTED, UNCONFIGURED
    requires_api_key: bool
    last_sync_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_watermark: Optional[str] = None
    records_synced_total: int = 0
    last_error: Optional[str] = None
    missing_fields: List[str] = []


class ThreatPulseResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: Optional[int] = None
    pulse_id: str
    name: str
    description: Optional[str] = None
    source: str = "AlienVault OTX"
    author_name: Optional[str] = None
    tlp: Optional[str] = None
    tags: List[str] = []
    references: List[str] = []
    targeted_countries: List[str] = []
    adversary: Optional[str] = None
    indicator_count: int = 0
    first_seen_at: Optional[datetime] = None
    modified_at: Optional[datetime] = None
    retrieved_at: Optional[datetime] = None


class ThreatIntelOverviewResponse(BaseModel):
    total_indicators: int
    total_enrichments: int
    malicious_or_suspicious_matches: int
    cisa_kev_count: int
    pulses_count: int = 0
    providers: List[ThreatProviderStatusItem]
    recent_indicators: List[ThreatIndicatorResponse]
    recent_pulses: List[ThreatPulseResponse] = []


class OtxStatusResponse(BaseModel):
    provider_name: str = "otx"
    display_name: str = "AlienVault OTX"
    enabled: bool
    configured: bool
    api_key_present: bool
    base_url: str
    status: str
    last_sync_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_watermark: Optional[str] = None
    total_pulses: int = 0
    total_indicators: int = 0
    matched_events_count: int = 0
    last_error: Optional[str] = None


class OtxConfigUpdateRequest(BaseModel):
    enabled: bool


class EventMatchRelevanceUpdate(BaseModel):
    analyst_relevance: str = Field(..., pattern="^(UNREVIEWED|RELEVANT|NOT_RELEVANT)$")
    relevance_notes: Optional[str] = Field(default=None, max_length=1000)


class CisaKevEntryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    cve_id: str
    vendor_project: Optional[str] = None
    product: Optional[str] = None
    vulnerability_name: str
    date_added: Optional[str] = None
    short_description: Optional[str] = None
    required_action: Optional[str] = None
    due_date: Optional[str] = None
    known_ransomware_campaign_use: Optional[str] = None
    synced_at: datetime
