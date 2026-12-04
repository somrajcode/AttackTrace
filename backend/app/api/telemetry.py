from typing import Dict, Any
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin
from app.database.session import get_db
from app.models.user import User
from app.services.telemetry.windows_collector import WindowsLiveTelemetryCollector

router = APIRouter(prefix="/telemetry/live", tags=["Live Host Telemetry"])


class LiveTelemetryConfigUpdate(BaseModel):
    enabled: bool


@router.get("/status", response_model=Dict[str, Any])
def get_live_telemetry_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return status and ingested counts of the real Windows host telemetry collector."""
    return WindowsLiveTelemetryCollector(db).get_status()


@router.post("/collect", response_model=Dict[str, Any])
def collect_live_telemetry_now(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Immediately collect real Windows Event Logs + TCP connections, enrich with OTX, and run detection/correlation."""
    return WindowsLiveTelemetryCollector(db).collect_and_process(actor=current_user, force=True)


@router.patch("/config", response_model=Dict[str, Any])
def update_live_telemetry_config(
    req: LiveTelemetryConfigUpdate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    """Enable or disable background Windows live host telemetry collection (Admin only)."""
    return WindowsLiveTelemetryCollector(db).set_enabled(req.enabled, actor=admin_user)
