from pydantic import BaseModel
from typing import List, Optional, Dict, Any


class MitreTechniqueSummary(BaseModel):
    technique_id: str
    name: str
    tactic_id: str
    tactic_name: str
    is_covered: bool
    rule_code: Optional[str] = None
    severity: Optional[str] = None


class MitreTechniqueDetail(BaseModel):
    technique_id: str
    name: str
    tactic_id: str
    tactic_name: str
    description: str
    is_covered: bool
    rule_code: Optional[str] = None
    data_sources_needed: List[str]
    soc_analyst_significance: str
    detection_logic_summary: Optional[str] = None
    mitre_url: str


class MitreTacticColumn(BaseModel):
    tactic_id: str
    tactic_name: str
    description: str
    total_techniques: int
    covered_techniques: int
    techniques: List[MitreTechniqueSummary]


class MitreMatrixResponse(BaseModel):
    total_tactics: int
    total_techniques: int
    covered_techniques: int
    coverage_percentage: float
    tactics: List[MitreTacticColumn]


class MitreCoverageSummary(BaseModel):
    total_techniques: int
    covered_techniques: int
    coverage_percentage: float
    detected_tactics: List[str]
    active_alerts_count: int
