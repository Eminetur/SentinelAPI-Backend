import logging

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from app.core.database import SessionLocal
from app.core.security import decode_access_token
from app.models.audit_log import AuditLog
from app.models.user import User

logger = logging.getLogger(__name__)

EXCLUDED_PATHS = {
    "/", "/health", "/docs", "/redoc", "/openapi.json"
}

class AuditLogMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        method = request.method.upper()
        path = request.url.path
        status_code = 500

        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            if method not in {"POST", "PUT", "PATCH", "DELETE"}:
                continue_audit = False
            else:
                continue_audit = path not in EXCLUDED_PATHS

            if continue_audit:
                db = SessionLocal()
                try:
                    actor_id = None
                    actor_username = "anonymous"

                    authorization = request.headers.get("Authorization", "")
                    if authorization.startswith("Bearer "):
                        try:
                            payload = decode_access_token(authorization[7:])
                            actor_id = int(payload.get("sub", ""))
                            user = db.get(User, actor_id)
                            if user:
                                actor_username = user.username
                            else:
                                actor_id = None
                        except Exception:
                            actor_id = None

                    ip_address = (
                        request.client.host if request.client else "unknown"
                    )

                    action = (
                        "CREATE" if method == "POST"
                        else "UPDATE" if method in {"PUT", "PATCH"}
                        else "DELETE"
                    )

                    db.add(AuditLog(
                        actor_user_id=actor_id,
                        actor_username=actor_username,
                        action=action,
                        method=method,
                        path=path[:500],
                        ip_address=ip_address,
                        status_code=status_code,
                        description=f"{method} {path} returned HTTP {status_code}",
                    ))
                    db.commit()
                except Exception:
                    db.rollback()
                    logger.exception("Audit log could not be saved")
                finally:
                    db.close()
