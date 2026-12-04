from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON, ForeignKey, Float, UniqueConstraint
from sqlalchemy.orm import relationship
from app.database.session import Base


class ThreatIndicator(Base):
    """Canonical threat indicator observed in telemetry or looked up by analysts."""

    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("indicator_value", "indicator_type", name="uq_indicator_val_type"),
    )

    id = Column(Integer, primary_key=True, index=True)
    indicator_value = Column(String(500), index=True, nullable=False)
    indicator_type = Column(String(20), index=True, nullable=False)  # ipv4, ipv6, domain, url, hash, cve
    first_observed_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    last_checked_at = Column(DateTime, nullable=True)
    match_count = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    enrichments = relationship("ThreatEnrichmentResult", back_populates="indicator", cascade="all, delete-orphan")


class ThreatEnrichmentResult(Base):
    """Provider-attributed threat intelligence lookup result with explicit caching freshness."""

    __tablename__ = "threat_enrichment_results"
    __table_args__ = (
        UniqueConstraint("indicator_value", "indicator_type", "provider_name", name="uq_enrich_ind_provider"),
    )

    id = Column(Integer, primary_key=True, index=True)
    indicator_id = Column(Integer, ForeignKey("threat_indicators.id", ondelete="CASCADE"), index=True, nullable=False)
    indicator_value = Column(String(500), index=True, nullable=False)
    indicator_type = Column(String(20), index=True, nullable=False)
    provider_name = Column(String(40), index=True, nullable=False)  # otx, abuseipdb, urlhaus, cisa_kev

    # Provider raw confidence/score kept strictly separate per provider
    provider_score = Column(Float, nullable=True)
    provider_verdict = Column(String(40), default="UNKNOWN", index=True, nullable=False)  # MALICIOUS, SUSPICIOUS, CLEAN, KNOWN_EXPLOITED, UNKNOWN
    reference_title = Column(String(300), nullable=True)
    reference_url = Column(String(500), nullable=True)
    metadata_json = Column(JSON, default=dict, nullable=False)

    first_observed_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    last_checked_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)

    indicator = relationship("ThreatIndicator", back_populates="enrichments")


class CisaKevEntry(Base):
    """Locally indexed CISA Known Exploited Vulnerabilities (KEV) catalog entry."""

    __tablename__ = "cisa_kev_entries"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(32), unique=True, index=True, nullable=False)
    vendor_project = Column(String(150), index=True, nullable=True)
    product = Column(String(150), index=True, nullable=True)
    vulnerability_name = Column(String(300), nullable=False)
    date_added = Column(String(32), nullable=True)
    short_description = Column(Text, nullable=True)
    required_action = Column(Text, nullable=True)
    due_date = Column(String(32), nullable=True)
    known_ransomware_campaign_use = Column(String(40), nullable=True)
    notes = Column(Text, nullable=True)
    synced_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class ThreatPulse(Base):
    """Normalized AlienVault OTX Threat Pulse metadata synced via /api/v1/pulses/subscribed."""

    __tablename__ = "threat_pulses"

    id = Column(Integer, primary_key=True, index=True)
    pulse_id = Column(String(120), unique=True, index=True, nullable=False)
    name = Column(String(300), nullable=False)
    description = Column(Text, nullable=True)
    source = Column(String(60), default="AlienVault OTX", nullable=False)
    author_name = Column(String(120), nullable=True)
    tlp = Column(String(32), nullable=True)
    tags = Column(JSON, default=list, nullable=False)
    references = Column(JSON, default=list, nullable=False)
    targeted_countries = Column(JSON, default=list, nullable=False)
    adversary = Column(String(150), nullable=True)
    indicator_count = Column(Integer, default=0, nullable=False)
    first_seen_at = Column(DateTime, nullable=True)
    modified_at = Column(DateTime, nullable=True)
    retrieved_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class EventIndicatorLink(Base):
    """Associates original SecurityEvent records with extracted ThreatIndicators (keeps raw payload untouched)."""

    __tablename__ = "event_indicator_links"
    __table_args__ = (
        UniqueConstraint("event_id", "indicator_id", name="uq_event_indicator"),
    )

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id", ondelete="CASCADE"), index=True, nullable=False)
    indicator_id = Column(Integer, ForeignKey("threat_indicators.id", ondelete="CASCADE"), index=True, nullable=False)
    extracted_field = Column(String(60), nullable=False)
    analyst_relevance = Column(String(30), default="UNREVIEWED", nullable=False)  # UNREVIEWED, RELEVANT, NOT_RELEVANT
    relevance_notes = Column(Text, nullable=True)
    reviewed_by = Column(String(100), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    indicator = relationship("ThreatIndicator")
