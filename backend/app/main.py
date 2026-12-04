import asyncio
import logging
import sys
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.database.session import SessionLocal
from app.database.init_db import init_db
from app.api.auth import router as auth_router
from app.api.events import router as events_router
from app.api.alerts import router as alerts_router
from app.api.rules import router as rules_router
from app.api.incidents import router as incidents_router
from app.api.dashboard import router as dashboard_router
from app.api.mitre import router as mitre_router
from app.api.kql import router as kql_router
from app.api.response import router as response_router
from app.api.simulation import router as simulation_router
from app.api.reports import router as reports_router
from app.api.jira import router as jira_router
from app.api.threat_intel import router as threat_intel_router
from app.api.telemetry import router as telemetry_router
from app.services.jira.engine import JiraSyncEngine
from app.services.telemetry.windows_collector import WindowsLiveTelemetryCollector

logger = logging.getLogger("attacktrace.main")


async def _jira_reconciliation_loop():
    """Optional scheduled reconciliation loop when JIRA_ENABLE_BACKGROUND_SYNC is true."""
    interval = max(60, int(settings.JIRA_SYNC_INTERVAL_SECONDS or 300))
    while True:
        await asyncio.sleep(interval)
        db = SessionLocal()
        try:
            engine = JiraSyncEngine(db)
            if engine.get_config_status()["configured"]:
                engine.sync_project_issues()
        except Exception as exc:
            logger.warning("Scheduled Jira reconciliation encountered an issue: %s", type(exc).__name__)
        finally:
            db.close()


async def _live_telemetry_loop():
    """Periodically collect real local Windows telemetry, enrich via OTX, detect, and correlate incidents."""
    interval = max(15, int(settings.LIVE_TELEMETRY_INTERVAL_SECONDS or 30))
    while True:
        db = SessionLocal()
        try:
            collector = WindowsLiveTelemetryCollector(db)
            if collector.is_enabled():
                await asyncio.to_thread(collector.collect_and_process)
        except Exception as exc:
            logger.warning("Live telemetry loop error: %s", type(exc).__name__)
        finally:
            db.close()
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Ensure database tables and initial seed users exist
    db = SessionLocal()
    try:
        init_db(db)
    finally:
        db.close()

    sync_task = None
    live_task = None
    if settings.JIRA_ENABLE_BACKGROUND_SYNC:
        sync_task = asyncio.create_task(_jira_reconciliation_loop())
    if settings.LIVE_TELEMETRY_ENABLED and "pytest" not in sys.modules:
        live_task = asyncio.create_task(_live_telemetry_loop())

    yield

    for task in (sync_task, live_task):
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.PROJECT_VERSION,
    description="Identity-to-Endpoint Threat Investigation & Response Platform API",
    lifespan=lifespan
)

# Set up CORS for frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# API Routers
app.include_router(auth_router, prefix="/api")
app.include_router(events_router, prefix="/api")
app.include_router(alerts_router, prefix="/api")
app.include_router(rules_router, prefix="/api")
app.include_router(incidents_router, prefix="/api")
app.include_router(dashboard_router, prefix="/api")
app.include_router(mitre_router, prefix="/api")
app.include_router(kql_router, prefix="/api")
app.include_router(response_router, prefix="/api")
app.include_router(simulation_router, prefix="/api")
app.include_router(reports_router, prefix="/api")
app.include_router(jira_router, prefix="/api")
app.include_router(threat_intel_router, prefix="/api")
app.include_router(telemetry_router, prefix="/api")


@app.get("/api/health", tags=["System"])
def health_check():
    """Health check endpoint to verify backend running state."""
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.PROJECT_VERSION,
        "simulation_mode": settings.SIMULATION_MODE
    }
