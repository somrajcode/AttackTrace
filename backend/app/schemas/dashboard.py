from pydantic import BaseModel
from typing import List, Dict, Optional


class DashboardSummaryResponse(BaseModel):
    total_events: int
    total_alerts: int
    open_incidents: int
    critical_incidents: int
    high_incidents: int
    resolved_incidents: int
    events_last_24h: int
    mtta_formatted: str
    mttr_formatted: str
    simulation_mode: bool = True


class TrendPoint(BaseModel):
    time_label: str  # e.g., "09:00"
    alerts: int
    events: int


class DistributionItem(BaseModel):
    name: str
    count: int
    percentage: Optional[float] = 0.0


class DashboardDistributionsResponse(BaseModel):
    severity_distribution: List[DistributionItem]
    top_targeted_users: List[DistributionItem]
    top_suspicious_ips: List[DistributionItem]
    category_distribution: List[DistributionItem]
    mitre_tactics_distribution: List[DistributionItem]
