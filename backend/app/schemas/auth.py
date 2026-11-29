from pydantic import BaseModel, EmailStr, Field
from typing import Optional
from datetime import datetime

class UserRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=128, description="Investigator full name")
    email: EmailStr = Field(..., description="Investigator official email address")
    password: str = Field(..., min_length=8, max_length=128, description="Account password (min 8 characters)")

class UserLoginRequest(BaseModel):
    email: EmailStr = Field(..., description="Investigator email address")
    password: str = Field(..., description="Account password")

class UserResponse(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime] = None

    class Config:
        from_attributes = True

class AuthResponse(BaseModel):
    message: str
    user: UserResponse
    access_token: Optional[str] = None
