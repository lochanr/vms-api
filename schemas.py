from pydantic import BaseModel, ConfigDict, EmailStr
from datetime import datetime, date
from typing import Dict, Any, Optional, List
from enum import Enum

class RoleEnum(str, Enum):
    ADMIN = "admin"
    STAFF = "staff"
    HOST = "host"
    SECURITY = "security"

class UserDetailResponse(BaseModel):
    user_id: int
    name: str
    email: str
    phone: str
    gender: str
    company_id: Optional[int] = None
    company_name: Optional[str] = None
    department_id: Optional[int] = None
    department_name: Optional[str] = None
    roles: str
    status: int

    class Config:
        from_attributes = True

class MessageResponse(BaseModel):
    success: Optional[bool] = None
    message: str

class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    firetoken: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str

class RefreshTokenRequest(BaseModel):
    refresh_token: str

class LogoutRequest(BaseModel):
    refresh_token: str

class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str

class SessionLoginResponse(BaseModel):
    success: bool
    message: str
    session_token: str
    user: UserDetailResponse

class RefreshRequest(BaseModel):
    session_token: str

class CompanyCreate(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    location: str
    contacts: dict

class CompanyUpdate(BaseModel):
    name: Optional[str] = None
    location: Optional[str] = None
    contacts: Optional[dict] = None

class CompanyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    location: str
    contacts: dict
    tm_cr: datetime
    tm_up: Optional[datetime] = None
    status: int
    tm_rm: Optional[datetime] = None

class DeleteResponse(BaseModel):
    message: str

class DepartmentCreate(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    company: int

class DepartmentUpdate(BaseModel):
    name: Optional[str] = None
    company: Optional[int] = None


class DepartmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    company: int
    tm_cr: datetime
    tm_up: Optional[datetime] = None
    status: int
    tm_rm: Optional[datetime] = None

class UserCreate(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    company: int
    department: int
    pswd: str
    email: str
    phone: str
    gender: str
    dob: date
    photo: str
    roles: str

class UserUpdate(BaseModel):
    name: Optional[str] = None
    company: Optional[int] = None
    department: Optional[int] = None

    pswd: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None

    gender: Optional[str] = None
    dob: Optional[date] = None

    photo: Optional[str] = None
    roles: Optional[Dict[str, Any]] = None

class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    company: int
    department: int
    pswd: str
    email: str
    phone: str
    gender: str
    dob: date
    photo: str
    tm_cr: datetime
    tm_up: Optional[datetime] = None
    status: int
    roles: str
    tm_rm: Optional[datetime] = None

#Visitors
class VisitorCreate(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    gender: str
    email: str
    phone: str
    organisation: str
    photo: str

class VisitorUpdate(BaseModel):
    name: Optional[str] = None
    gender: Optional[str] = None

    email: Optional[str] = None
    phone: Optional[str] = None

    organisation: Optional[str] = None
    photo: Optional[str] = None

class VisitorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    gender: str
    email: str
    phone: str
    organisation: str
    photo: str
    status: int
    tm_cr: datetime
    tm_up: Optional[datetime] = None
    tm_rm: Optional[datetime] = None

#Visits

class VisitStatus(str, Enum):
    pending = "pending"
    approved = "approved"
    checked_in = "checked_in"
    checked_out = "checked_out"
    rejected = "rejected"
    cancelled = "cancelled"

class VisitCreate(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    
    visitor: int
    company: int
    department: int
    # NEW
    user: int | None = None
    purpose: str
    tm_in:datetime
    tm_out:datetime
    status: VisitStatus = VisitStatus.pending
    badge: str
    otp: str
    entry_gate: str
    exit_gate: str
    vehicle_number: str
    vehicle_type: str
        
class VisitUpdate(BaseModel):
    visitor: Optional[int] = None
    company: Optional[int] = None
    department: Optional[int] = None
    # NEW
    user: int | None = None

    purpose: Optional[str] = None

    tm_in: Optional[datetime] = None
    tm_out: Optional[datetime] = None

    status: Optional[VisitStatus] = None

    badge: Optional[str] = None
    otp: Optional[str] = None

    entry_gate: Optional[str] = None
    exit_gate: Optional[str] = None

    vehicle_number: Optional[str] = None
    vehicle_type: Optional[str] = None

class VisitResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    # Required Fields
    id: int
    visitor: int
    company: int
    department: int
    purpose: str
    status: VisitStatus | str

    # Timestamps
    tm_cr: datetime
    tm_in: datetime | None = None
    tm_out: datetime | None = None
    tm_up: datetime | None = None
    tm_rm: datetime | None = None

    # Optional Gate / Vehicle / User Fields (Set defaults to None)
    user: int | None = None
    badge: str | None = None
    otp: str | None = None
    entry_gate: str | None = None
    exit_gate: str | None = None
    vehicle_number: str | None = None
    vehicle_type: str | None = None

    # Joined Visitor Info Fields (Required for PassScreen UI)
    visitor_name: str | None = "Visitor"
    phone_number: str | None = "N/A"
    email: str | None = None

class VisitCheckIn(BaseModel):
    badge: Optional[str] = None
    entry_gate: Optional[str] = None

class VisitCheckInResponse(BaseModel):
    id: int
    status: str
    tm_in: datetime
    badge: Optional[str]
    entry_gate: Optional[str]

    model_config = {
        "from_attributes": True
    }

class VisitCheckOut(BaseModel):
    exit_gate: Optional[str] = None
    
class VisitCheckOutResponse(BaseModel):
    id: int
    status: str
    tm_in: Optional[datetime]
    tm_out: datetime
    exit_gate: Optional[str]

    model_config = {
        "from_attributes": True
    }
    
class VisitApprove(BaseModel):
    remarks: Optional[str] = None
    
class VisitApproveResponse(BaseModel):
    id: int
    status: str
    purpose: str
    badge: Optional[str]

    model_config = {
        "from_attributes": True
    }
    
class VisitReject(BaseModel):
    rejection_reason: Optional[str] = None
    
class VisitRejectResponse(BaseModel):
    id: int
    status: str
    rejection_reason: Optional[str]
    rejected_at: Optional[datetime]

    model_config = {
        "from_attributes": True
    }
