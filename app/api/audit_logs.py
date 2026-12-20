from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.audit_log import AuditLog
from app.models.user import User

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])

@router.get("")
def list_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = None,
    action: str | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.role not in {"super_admin", "admin"}:
        raise HTTPException(status_code=403, detail="Administrator access required")

    query = select(AuditLog)

    if search:
        term = f"%{search.strip()}%"
        query = query.where(or_(
            AuditLog.actor_username.ilike(term),
            AuditLog.path.ilike(term),
            AuditLog.ip_address.ilike(term),
            AuditLog.description.ilike(term),
            AuditLog.method.ilike(term),
        ))

    if action:
        query = query.where(AuditLog.action == action.upper())

    total = db.scalar(
        select(func.count()).select_from(query.subquery())
    ) or 0

    records = db.scalars(
        query.order_by(desc(AuditLog.created_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return {
        "code": 0,
        "data": {
            "items": [
                {
                    "id": item.id,
                    "actor": item.actor_username,
                    "actor_user_id": item.actor_user_id,
                    "action": item.action,
                    "method": item.method,
                    "path": item.path,
                    "ip": item.ip_address,
                    "status_code": item.status_code,
                    "result": "Success" if item.status_code < 400 else "Failed",
                    "description": item.description,
                    "timestamp": item.created_at,
                }
                for item in records
            ],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size,
        },
    }
