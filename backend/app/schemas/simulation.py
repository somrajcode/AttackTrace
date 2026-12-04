from pydantic import BaseModel
from typing import List, Optional, Dict, Any


class ScenarioStage(BaseModel):
    stage_number: int
    stage_title: str
    explanation: str
    mitre_tactic: str
    mitre_technique_id: str
    expected_event_count: int


class ScenarioSummary(BaseModel):
    scenario_id: str
    name: str
    difficulty: str  # Entry-Level, Intermediate, Advanced
    estimated_duration: str
    description: str
    mitre_tactics: List[str]
    total_stages: int
    total_events: int


class ScenarioDetail(BaseModel):
    scenario_id: str
    name: str
    difficulty: str
    estimated_duration: str
    description: str
    mitre_tactics: List[str]
    learning_objectives: List[str]
    total_stages: int
    total_events: int
    stages: List[ScenarioStage]


class ScenarioPlaybackResponse(BaseModel):
    scenario_id: str
    scenario_name: str
    stage_executed: Optional[int] = None
    stage_title: Optional[str] = None
    is_all_stages: bool = False
    events_injected: int
    alerts_generated: int
    incidents_created: int
    is_final_stage: bool = False
    message: str
