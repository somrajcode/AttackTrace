from pydantic import BaseModel
from typing import List, Optional


class KqlDetectionSummary(BaseModel):
    kql_id: str
    rule_code: str
    rule_name: str
    mitre_technique_id: str
    mitre_technique_name: str
    mitre_tactic: str
    target_tables: List[str]
    severity: str


class KqlDetectionDetail(BaseModel):
    kql_id: str
    rule_code: str
    rule_name: str
    mitre_technique_id: str
    mitre_technique_name: str
    mitre_tactic: str
    target_tables: List[str]
    severity: str
    query: str
    explanation: str
    expected_false_positives: str
    tuning_advice: str
    investigation_guidance: List[str]


class KqlListResponse(BaseModel):
    total: int
    items: List[KqlDetectionDetail]
    available_tables: List[str]
    available_tactics: List[str]
