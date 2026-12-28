from dataclasses import dataclass
from secrets import compare_digest

from sqlalchemy import select
from sqlalchemy.orm import Session
from fastapi import Depends, Header, HTTPException, status

from .config import get_settings
from .database import get_db
from .models import AnalystAccount


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject: str
    role: str
    email: str
    display_name: str


def require_principal(
    db: Session = Depends(get_db),
    x_api_key: str | None = Header(default=None),
    x_user_email: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> Principal:
    settings = get_settings()
    if not settings.api_key or not settings.owner_email:
        raise HTTPException(status_code=503, detail="Private owner access is not configured")
    if not x_api_key or not compare_digest(x_api_key.encode(), settings.api_key.encode()):
        raise HTTPException(status_code=401, detail="Invalid service credential")
    if not x_user_email or x_user_email.strip().lower() != settings.owner_email:
        raise HTTPException(status_code=403, detail="Owner identity required")
    if x_tenant_id is not None and x_tenant_id != settings.tenant_id:
        raise HTTPException(status_code=403, detail="Wrong tenant")

    account = db.scalar(select(AnalystAccount).where(
        AnalystAccount.tenant_id == settings.tenant_id,
        AnalystAccount.email == settings.owner_email,
    ))
    if account is not None and (not account.active or account.role != "administrator"):
        raise HTTPException(status_code=403, detail="Owner account disabled or missing administrator role")
    # Only the single configured owner can bootstrap a new installation.
    return Principal(
        tenant_id=settings.tenant_id,
        subject=settings.owner_email,
        role="administrator",
        email=settings.owner_email,
        display_name=account.display_name if account else settings.owner_email,
    )


def require_analyst(principal: Principal) -> None:
    if principal.role not in {"analyst", "manager", "administrator"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Analyst role required")


def require_administrator(principal: Principal) -> None:
    if principal.role != "administrator":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required")
