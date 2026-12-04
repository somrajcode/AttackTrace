from typing import List
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.api.deps import get_current_user
from app.schemas.simulation import (
    ScenarioSummary,
    ScenarioDetail,
    ScenarioPlaybackResponse
)
from app.services.simulation.scenarios import ScenarioService
from app.services.simulation.engine import SimulationPlaybackEngine

router = APIRouter(prefix="/simulation", tags=["SOC Replay Lab"])


@router.get("/scenarios", response_model=List[ScenarioSummary])
def list_scenarios(
    current_user: User = Depends(get_current_user)
):
    """Retrieve catalog of guided SOC attack replay scenarios."""
    return ScenarioService.get_all_scenarios()


@router.get("/scenarios/{scenario_id}", response_model=ScenarioDetail)
def get_scenario_detail(
    scenario_id: str,
    current_user: User = Depends(get_current_user)
):
    """Retrieve in-depth scenario definition with learning objectives and stage breakdowns."""
    scen = ScenarioService.get_scenario_by_id(scenario_id)
    if not scen:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scenario {scenario_id} not found"
        )
    return scen


@router.post("/scenarios/{scenario_id}/play-all", response_model=ScenarioPlaybackResponse)
def play_all_stages(
    scenario_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    1-Click complete attack replay.
    Injects all scenario events, runs detection rules, and correlates multi-stage incidents.
    """
    engine = SimulationPlaybackEngine(db)
    try:
        result = engine.play_all(scenario_id=scenario_id)
        return result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/scenarios/{scenario_id}/step/{stage_number}", response_model=ScenarioPlaybackResponse)
def play_scenario_stage(
    scenario_id: str,
    stage_number: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Step-by-step playback mode.
    Injects telemetry events for a specific stage, evaluates rules, and updates incident workbench.
    """
    engine = SimulationPlaybackEngine(db)
    try:
        result = engine.play_stage(scenario_id=scenario_id, stage_number=stage_number)
        return result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/reset", response_model=dict)
def reset_simulation_lab(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Reset the SOC Replay Lab environment: clears all simulated events, alerts, incidents, and actions."""
    engine = SimulationPlaybackEngine(db)
    return engine.reset_lab()
