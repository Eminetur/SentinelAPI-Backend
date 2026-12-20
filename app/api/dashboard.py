from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import redis
from fastapi import APIRouter, Depends
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.config import settings
from app.core.database import get_db
from app.models.request_metric import RequestMetric
from app.models.user import User

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/stats")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=24)

    totals = db.execute(
        select(
            func.count(RequestMetric.id),
            func.sum(case((RequestMetric.status_code < 400, 1), else_=0)),
            func.sum(case((RequestMetric.status_code >= 400, 1), else_=0)),
        ).where(RequestMetric.created_at >= start)
    ).one()

    total_requests = int(totals[0] or 0)
    successful_requests = int(totals[1] or 0)
    failed_requests = int(totals[2] or 0)

    total_users = db.scalar(select(func.count(User.id))) or 0

    hourly_rows = db.execute(
        select(
            func.date_trunc("hour", RequestMetric.created_at).label("hour"),
            func.count(RequestMetric.id).label("count"),
        )
        .where(RequestMetric.created_at >= start)
        .group_by("hour")
        .order_by("hour")
    ).all()

    hourly_counts = {}
    for row in hourly_rows:
        hour = row.hour
        if hour.tzinfo is None:
            hour = hour.replace(tzinfo=timezone.utc)
        hourly_counts[hour.astimezone(timezone.utc).replace(
            minute=0, second=0, microsecond=0
        )] = int(row.count)

    current_hour = now.replace(minute=0, second=0, microsecond=0)
    hourly_requests = []

    for offset in range(23, -1, -1):
        hour = current_hour - timedelta(hours=offset)
        local_hour = hour.astimezone(ZoneInfo("Europe/Istanbul"))
        hourly_requests.append({
            "time": local_hour.strftime("%H:%M"),
            "count": hourly_counts.get(hour, 0),
        })

    database_status = "ok"
    redis_status = "ok"

    try:
        db.execute(select(1))
    except Exception:
        database_status = "error"

    try:
        redis.Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=2,
        ).ping()
    except Exception:
        redis_status = "error"

    return {
        "code": 0,
        "data": {
            "total_requests": total_requests,
            "successful_requests": successful_requests,
            "failed_requests": failed_requests,
            "success_rate": round(
                successful_requests / total_requests * 100, 2
            ) if total_requests else 100,
            "total_users": int(total_users),
            "hourly_requests": hourly_requests,
            "services": {
                "backend": "ok",
                "database": database_status,
                "redis": redis_status,
            },
            "period": "last_24_hours",
            "generated_at": now.isoformat(),
        },
    }
