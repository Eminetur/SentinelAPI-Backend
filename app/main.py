from contextlib import asynccontextmanager

import redis
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.api.api_keys import router as api_keys_router
from app.api.audit_logs import router as audit_logs_router
from app.api.auth import router as auth_router
from app.api.dashboard import router as dashboard_router
from app.api.monitoring import router as monitoring_router
from app.api.organizations import router as organizations_router
from app.api.security import router as security_router
from app.api.settings import router as settings_router
from app.api.users import router as users_router

from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.core.monitoring import RequestMetricsMiddleware
from app.core.audit import AuditLogMiddleware
from app.core.rate_limit import RateLimitMiddleware
from app.core.security import hash_password

from app.models.api_key import ApiKey
from app.models.app_setting import AppSetting
from app.models.audit_log import AuditLog
from app.models.request_metric import RequestMetric
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.models.organization import Organization


def initialize_database():
    Base.metadata.create_all(bind=engine)

    with SessionLocal() as db:
        existing = db.scalar(
            select(User).where(
                User.username == settings.admin_username
            )
        )

        if existing is None:
            db.add(
                User(
                    username=settings.admin_username,
                    email=settings.admin_email,
                    full_name=settings.admin_full_name,
                    hashed_password=hash_password(
                        settings.admin_password
                    ),
                    role="super_admin",
                    is_active=True,
                )
            )
            db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="API Management, Security and Monitoring Platform",
    lifespan=lifespan,
)

# Middleware
app.add_middleware(RateLimitMiddleware)
app.add_middleware(AuditLogMiddleware)
app.add_middleware(RequestMetricsMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# API Routers
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(dashboard_router)
app.include_router(monitoring_router)
app.include_router(api_keys_router)
app.include_router(security_router)
app.include_router(audit_logs_router)
app.include_router(organizations_router)
app.include_router(settings_router)


@app.get("/health", tags=["System"])
def health_check():
    database_status = "ok"
    redis_status = "ok"

    try:
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
    except Exception:
        database_status = "error"

    try:
        redis_client = redis.Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=2,
        )
        redis_client.ping()
    except Exception:
        redis_status = "error"
    finally:
        if "redis_client" in locals():
            redis_client.close()

    return {
        "status": (
            "ok"
            if database_status == "ok" and redis_status == "ok"
            else "degraded"
        ),
        "database": database_status,
        "redis": redis_status,
    }


@app.get("/")
def root():
    return {
        "name": settings.app_name,
        "version": "1.0.0",
        "docs": "/docs",
    }
