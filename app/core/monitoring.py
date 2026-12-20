import logging
import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from app.core.database import SessionLocal
from app.models.request_metric import RequestMetric

logger = logging.getLogger(__name__)

EXCLUDED_PATHS = {
    "/",
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/dashboard/stats",
    "/monitoring/requests",
}


class RequestMetricsMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        if path in EXCLUDED_PATHS:
            return await call_next(request)

        started_at = time.perf_counter()
        status_code = 500

        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            duration_ms = (time.perf_counter() - started_at) * 1000

            db = SessionLocal()
            try:
                db.add(
                    RequestMetric(
                        method=request.method,
                        path=path,
                        status_code=status_code,
                        duration_ms=round(duration_ms, 2),
                    )
                )
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("API request metric could not be saved")
            finally:
                db.close()
