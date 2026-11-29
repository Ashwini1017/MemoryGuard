from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status, Response, Request
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.config import settings
from app.core.logging import logger
from app.core.security import SecurityService
from app.core.auth import get_current_user
from app.models.user import User
from app.schemas.auth import (
    UserRegisterRequest,
    UserLoginRequest,
    UserResponse,
    AuthResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(req: UserRegisterRequest, response: Response, db: Session = Depends(get_db)):
    """
    Register a new forensic investigator account.
    - Hashes password using bcrypt (rounds=12)
    - Validates email uniqueness
    - Sets secure HTTP-only cookie and returns user profile
    """
    email_clean = req.email.strip().lower()

    existing = db.query(User).filter(User.email == email_clean).first()
    if existing:
        logger.warning(f"Registration rejected: email {email_clean} already registered")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email address is already registered.",
        )

    # Password complexity verification
    if len(req.password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters in length.",
        )

    hashed_pw = SecurityService.hash_password(req.password)
    user = User(
        full_name=req.full_name.strip(),
        email=email_clean,
        hashed_password=hashed_pw,
        is_active=True,
        created_at=datetime.now(timezone.utc),
        last_login=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    # Issue JWT token
    token = SecurityService.create_access_token(user_id=user.id, email=user.email)

    # Set secure HTTP-only cookie
    response.set_cookie(
        key=settings.AUTH_COOKIE_NAME,
        value=token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )

    logger.info(f"User registered successfully: {user.email} (ID: {user.id})")
    return AuthResponse(
        message="Account registered successfully.",
        user=UserResponse.from_orm(user),
        access_token=token,
    )

@router.post("/login", response_model=AuthResponse)
def login(req: UserLoginRequest, response: Response, db: Session = Depends(get_db)):
    """
    Authenticate investigator credentials.
    - Constant-time verification prevents account enumeration
    - Sets secure HTTP-only cookie with signed JWT
    """
    email_clean = req.email.strip().lower()
    user = db.query(User).filter(User.email == email_clean).first()

    # Always perform a hash comparison even if user not found to thwart timing attacks
    dummy_hash = "$2b$12$e80yvU3z0v7P.BwZ4G/cFeaQYnQz27t8g3H7ZlZJ/UvG7.1fKx1/W"
    target_hash = user.hashed_password if user else dummy_hash
    password_valid = SecurityService.verify_password(req.password, target_hash)

    if not user or not password_valid or not user.is_active:
        logger.warning(f"Failed login attempt for {email_clean}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials. Please verify your email and password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Update last login
    user.last_login = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    token = SecurityService.create_access_token(user_id=user.id, email=user.email)

    response.set_cookie(
        key=settings.AUTH_COOKIE_NAME,
        value=token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )

    logger.info(f"Investigator logged in: {user.email} (ID: {user.id})")
    return AuthResponse(
        message="Authentication successful.",
        user=UserResponse.from_orm(user),
        access_token=token,
    )

@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    """Return profile details of currently authenticated investigator."""
    return UserResponse.from_orm(current_user)

@router.post("/logout")
def logout(response: Response, current_user: User = Depends(get_current_user)):
    """
    Invalidate the current investigator session by deleting the HTTP-only cookie.
    """
    response.delete_cookie(
        key=settings.AUTH_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
    )
    logger.info(f"Investigator logged out: {current_user.email} (ID: {current_user.id})")
    return {"message": "Logged out successfully."}
