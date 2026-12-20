from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.request_metric import RequestMetric
from app.models.user import User

router = APIRouter(prefix="/monitoring", tags=["Monitoring"])


@router.get("/requests")
def get_requests(
    page: int = Query(1, ge=1),
    page_size: int = Query(10, ge=1, le=100),
    search: str | None = Query(None, max_length=200),
    method: str | None = Query(None, max_length=10),
    status_code: int | None = Query(None, ge=100, le=599),
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    filters = []

    if search and search.strip():
        filters.append(RequestMetric.path.ilike(f"%{search.strip()}%"))

    if method:
        filters.append(RequestMetric.method == method.upper())

    if status_code is not None:
        filters.append(RequestMetric.status_code == status_code)

    if date_from:
        filters.append(RequestMetric.created_at >= date_from)

    if date_to:
        filters.append(RequestMetric.created_at <= date_to)

    total = db.scalar(
        select(func.count(RequestMetric.id)).where(*filters)
    ) or 0

    rows = db.scalars(
        select(RequestMetric)
        .where(*filters)
        .order_by(RequestMetric.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return {
        "code": 0,
        "data": {
            "items": [
                {
                    "id": row.id,
                    "method": row.method,
                    "path": row.path,
                    "status_code": row.status_code,
                    "duration_ms": row.duration_ms,
                    "created_at": row.created_at.isoformat(),
                }
                for row in rows
            ],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size,
        },
    }



@router.get("/stats")
def get_monitoring_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total = db.scalar(
        select(func.count(RequestMetric.id))
    ) or 0

    successful = db.scalar(
        select(func.count(RequestMetric.id)).where(
            RequestMetric.status_code >= 200,
            RequestMetric.status_code < 400,
        )
    ) or 0

    failed = db.scalar(
        select(func.count(RequestMetric.id)).where(
            RequestMetric.status_code >= 400,
        )
    ) or 0

    average_duration = db.scalar(
        select(func.avg(RequestMetric.duration_ms))
    ) or 0

    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=23)

    hour_bucket = func.date_trunc(
        "hour", RequestMetric.created_at
    ).label("hour")

    hourly_rows = db.execute(
        select(
            hour_bucket,
            func.count(RequestMetric.id).label("count"),
        )
        .where(RequestMetric.created_at >= start)
        .group_by("hour")
        .order_by("hour")
    ).all()

    hourly_counts = {
        row.hour.strftime("%Y-%m-%d %H:00"): row.count
        for row in hourly_rows
    }

    hourly_traffic = []

    for offset in range(24):
        hour = (
            start.replace(minute=0, second=0, microsecond=0)
            + timedelta(hours=offset)
        )

        label = hour.strftime("%Y-%m-%d %H:00")

        hourly_traffic.append({
            "hour": hour.strftime("%H:00"),
            "requests": hourly_counts.get(label, 0),
        })

    return {
        "code": 0,
        "data": {
            "total": total,
            "successful": successful,
            "failed": failed,
            "average_duration_ms": round(float(average_duration), 2),
            "hourly_traffic": hourly_traffic,
        },
    }
