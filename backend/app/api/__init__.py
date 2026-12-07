from fastapi import APIRouter
from app.api.health import router as health_router
from app.api.auth import router as auth_router
from app.api.threats import router as threats_router
from app.api.admin import router as admin_router
from app.api.dashboard import router as dashboard_router
from app.api.alerts import router as alerts_router
from app.api.brands import router as brands_router
from app.api.reports import router as reports_router
from app.api.exports import router as exports_router
from app.api.feeds import router as feeds_router
from app.api.watchlist import router as watchlist_router
from app.api.alert_rules import router as alert_rules_router
from app.api.investigations import router as investigations_router
from app.api.audit import router as audit_router

api_router = APIRouter()
api_router.include_router(health_router, tags=["health"])
api_router.include_router(auth_router, tags=["auth"])
api_router.include_router(threats_router, tags=["threats"])
api_router.include_router(admin_router, tags=["admin"])
api_router.include_router(dashboard_router, tags=["dashboard"])
api_router.include_router(alerts_router, tags=["alerts"])
api_router.include_router(brands_router, tags=["brands"])
api_router.include_router(reports_router, tags=["reports"])
api_router.include_router(exports_router, tags=["exports"])
api_router.include_router(feeds_router, tags=["feeds"])
api_router.include_router(watchlist_router, tags=["watchlist"])
api_router.include_router(alert_rules_router, tags=["alert-rules"])
api_router.include_router(investigations_router, tags=["investigations"])
api_router.include_router(audit_router, tags=["audit"])

__all__ = ["api_router"]
