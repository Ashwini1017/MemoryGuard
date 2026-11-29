from fastapi import Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from typing import Optional
from app.core.database import get_db
from app.core.config import settings
from app.core.security import SecurityService
from app.models.user import User

async def get_current_user_optional(
    request: Request,
    db: Session = Depends(get_db)
) -> Optional[User]:
    """
    Extracts and validates JWT from HTTP-only cookie or Authorization header.
    Returns User if valid, None otherwise (does not raise 401).
    """
    token = None

    # 1. Try reading from secure HTTP-only cookie
    token = request.cookies.get(settings.AUTH_COOKIE_NAME)

    # 2. Try reading from Authorization: Bearer <token>
    if not token:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1].strip()

    if not token:
        return None

    payload = SecurityService.decode_access_token(token)
    if not payload or not payload.get("sub"):
        return None

    try:
        user_id = int(payload["sub"])
    except (ValueError, TypeError):
        return None

    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    return user

async def get_current_user(
    user: Optional[User] = Depends(get_current_user_optional),
) -> User:
    """
    Strict dependency enforcing authenticated user presence.
    Raises HTTP 401 Unauthorized if invalid or missing.
    """
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in to access this forensic resource.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user
