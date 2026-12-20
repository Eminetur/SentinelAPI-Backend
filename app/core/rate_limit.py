import hashlib
import logging
from datetime import datetime, timezone

import redis.asyncio as redis
from sqlalchemy import select
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.api_key import ApiKey
from app.models.app_setting import AppSetting
from app.models.security_event import SecurityEvent

logger = logging.getLogger(__name__)

DEFAULT_IP_LIMIT = 60
DEFAULT_API_KEY_LIMIT = 120
DEFAULT_WINDOW_SECONDS = 60

EXCLUDED_PATHS = {
    "/", "/health", "/docs", "/redoc", "/openapi.json",
}

INCREMENT_SCRIPT = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"""


def get_rate_limits() -> tuple[int, int, int]:
    values = {
        "ip_limit": DEFAULT_IP_LIMIT,
        "api_key_limit": DEFAULT_API_KEY_LIMIT,
        "window_seconds": DEFAULT_WINDOW_SECONDS,
    }

    db = SessionLocal()
    try:
        rows = db.scalars(
            select(AppSetting).where(AppSetting.key.in_(values.keys()))
        ).all()

        for row in rows:
            try:
                number = int(row.value)
                if number > 0:
                    values[row.key] = number
            except (TypeError, ValueError):
                logger.warning("Invalid rate limit setting: %s", row.key)
    except Exception:
        logger.exception("Could not load rate limit settings; using defaults.")
    finally:
        db.close()

    return (
        min(values["ip_limit"], 100000),
        min(values["api_key_limit"], 100000),
        min(values["window_seconds"], 3600),
    )


def save_security_event(
    request: Request,
    event_type: str,
    details: str,
    api_key_id: int | None = None,
) -> None:
    db = SessionLocal()
    try:
        db.add(SecurityEvent(
            event_type=event_type,
            ip_address=request.client.host if request.client else "unknown",
            path=request.url.path[:500],
            method=request.method,
            api_key_id=api_key_id,
            details=details[:500],
        ))
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Security event could not be saved")
    finally:
        db.close()


def validate_api_key(raw_key: str) -> ApiKey | None:
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    db = SessionLocal()
    try:
        api_key = db.scalar(
            select(ApiKey).where(ApiKey.key_hash == digest)
        )
        if api_key is None or api_key.revoked_at is not None:
            return None

        if api_key.expires_at is not None:
            expiry = api_key.expires_at
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry <= datetime.now(timezone.utc):
                return None

        return api_key
    finally:
        db.close()


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.redis_client = redis.Redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )

    async def dispatch(self, request: Request, call_next):
        if request.url.path in EXCLUDED_PATHS:
            return await call_next(request)

        ip_limit, api_key_limit, window_seconds = get_rate_limits()

        ip_address = request.client.host if request.client else "unknown"
        raw_api_key = request.headers.get("X-API-Key")
        api_key_id = None

        if raw_api_key:
            api_key = validate_api_key(raw_api_key)
            if api_key is None:
                save_security_event(
                    request,
                    "invalid_api_key",
                    "Geçersiz, süresi dolmuş veya iptal edilmiş API Key.",
                )
                return JSONResponse(
                    status_code=401,
                    content={
                        "code": 401,
                        "detail": "Geçersiz veya kullanılamayan API Key.",
                    },
                )
            api_key_id = api_key.id

        try:
            ip_result = await self.redis_client.eval(
                INCREMENT_SCRIPT,
                1,
                f"sentinel:rate:ip:{ip_address}",
                window_seconds,
            )
            ip_count = int(ip_result[0])
            ip_ttl = max(int(ip_result[1]), 1)

            if ip_count > ip_limit:
                save_security_event(
                    request,
                    "ip_rate_limit_exceeded",
                    f"IP limiti aşıldı. Limit: {ip_limit}/pencere.",
                    api_key_id,
                )
                return JSONResponse(
                    status_code=429,
                    headers={
                        "Retry-After": str(ip_ttl),
                        "X-RateLimit-Limit": str(ip_limit),
                        "X-RateLimit-Remaining": "0",
                    },
                    content={
                        "code": 429,
                        "detail": "IP adresi için istek limiti aşıldı.",
                    },
                )

            if api_key_id is not None:
                key_result = await self.redis_client.eval(
                    INCREMENT_SCRIPT,
                    1,
                    f"sentinel:rate:api_key:{api_key_id}",
                    window_seconds,
                )
                key_count = int(key_result[0])
                key_ttl = max(int(key_result[1]), 1)

                if key_count > api_key_limit:
                    save_security_event(
                        request,
                        "api_key_rate_limit_exceeded",
                        f"API Key limiti aşıldı. Limit: {api_key_limit}/pencere.",
                        api_key_id,
                    )
                    return JSONResponse(
                        status_code=429,
                        headers={
                            "Retry-After": str(key_ttl),
                            "X-RateLimit-Limit": str(api_key_limit),
                            "X-RateLimit-Remaining": "0",
                        },
                        content={
                            "code": 429,
                            "detail": "API Key istek limiti aşıldı.",
                        },
                    )

        except Exception:
            logger.exception("Redis rate limit kontrolü başarısız oldu.")

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(
            api_key_limit if api_key_id else ip_limit
        )
        return response
