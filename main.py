import uuid
import base64
import os
import base64
import string
import random
from fastapi import FastAPI, Depends, HTTPException, Body, Response, Request, status
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from database import get_db, engine, Base, SessionLocal
from jose import jwt, JWTError
from passlib.context import CryptContext
from sqlalchemy import func
import secrets
import resend
from typing import Dict
from pydantic import BaseModel, EmailStr
from models import Company, Department, User, UserSession, Visitor, Visit, RefreshToken
from fastapi.staticfiles import StaticFiles
import json
from datetime import datetime, timezone
from dotenv import load_dotenv

from schemas import (
    MessageResponse,
    LoginRequest,
    SessionLoginResponse,
    TokenResponse,
    RefreshTokenRequest,
    RefreshRequest,
    LogoutRequest,
    ChangePasswordRequest,
    CompanyCreate,
    CompanyUpdate,
    CompanyResponse,
    DepartmentCreate,
    DepartmentUpdate,
    DepartmentResponse,
    UserCreate,
    UserUpdate,
    UserResponse,
    VisitorCreate,
    VisitorUpdate,
    VisitorResponse,
    VisitCreate,
    VisitUpdate,
    VisitResponse,
    VisitCheckIn,
    VisitCheckInResponse,
    VisitCheckOut,
    VisitCheckOutResponse,
    VisitApprove,
    VisitApproveResponse,
    VisitReject,
    VisitRejectResponse
)

Base.metadata.create_all(bind=engine)

UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

resend.api_key = os.getenv("resend_api_key")
otp_store: Dict[str, str] = {}

class OTPSendRequest(BaseModel):
    email: EmailStr
    phone: str

class OTPVerifyRequest(BaseModel):
    email: EmailStr
    otp: str

class KioskScanRequest(BaseModel):
    qr_payload: str  # The raw string from the QR scanner
    gate: str | None = None
    badge: str | None = None

app = FastAPI(
    openapi_url="/openapi.json",
    title="VMS API",
    description="API for VMS App",
    version="0.0.1",
    root_path="/vms"
)

app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")

SECRET_KEY = "YOUR_SECRET_KEY"

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 30

REFRESH_TOKEN_EXPIRE_DAYS = 7

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto"
)

def save_base64_image(base64_str: str) -> str:
    # Strip base64 header if present ("data:image/jpeg;base64,")
    if "," in base64_str:
        base64_str = base64_str.split(",")[1]
    # Decode image data
    image_bytes = base64.b64decode(base64_str)
    # Generate unique filename
    filename = f"visitor_{uuid.uuid4().hex[:8]}.jpg"
    file_path = os.path.join(UPLOAD_DIR, filename)
    # Save to uploads/ folder
    with open(file_path, "wb") as f:
        f.write(image_bytes)
    # Return relative path (not a full URL)
    return f"/uploads/{filename}"

def verify_password(
    plain_password: str,
    hashed_password: str
) -> bool:
    """
    Verifies a plain text password against a stored bcrypt hash.

    Parameters:
    - plain_password (str): The plain text password to verify.
    - hashed_password (str): The bcrypt hashed password to compare against.

    Returns:
    - bool: True if the password matches the hash, False otherwise.
    """
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except Exception:
        return False

def hash_password(password: str) -> str:
    """
    Hashes a plain text password using bcrypt.

    Parameters:
    - password (str): The plain text password to hash.

    Returns:
    - str: The bcrypt hash of the password.
    """
    return pwd_context.hash(password)

def invalidate_user_session(db: Session, session_token: str) -> bool:
    """
    Invalidates a cookie-based user session by deleting it from the database.

    Parameters:
    - db (Session): The database session.
    - session_token (str): The session token to invalidate.

    Returns:
    - bool: True if the session was found and deleted, False otherwise.
    """
    session = (
        db.query(UserSession)
        .filter(UserSession.session_token == session_token)
        .first()
    )
    if session:
        db.delete(session)
        db.commit()
        return True
    return False

def invalidate_jwt_refresh_token(db: Session, refresh_token: str) -> bool:
    """
    Invalidates a JWT refresh token by deleting it from the database.

    Parameters:
    - db (Session): The database session.
    - refresh_token (str): The refresh token to invalidate.

    Returns:
    - bool: True if the token was found and deleted, False otherwise.
    """
    token_record = (
        db.query(RefreshToken)
        .filter(RefreshToken.token == refresh_token)
        .first()
    )
    if token_record:
        db.delete(token_record)
        db.commit()
        return True
    return False

def create_access_token(data: dict):
    user = data.copy()
    expire = datetime.utcnow() + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )
    user.update(
        {"exp": expire}
    )
    return jwt.encode(
        user,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

def create_refresh_token(data: dict):
    user = data.copy()
    expire = datetime.utcnow() + timedelta(
        days=REFRESH_TOKEN_EXPIRE_DAYS
    )
    user.update(
        {"exp": expire}
    )
    return jwt.encode(
        user,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

def create_session(
    db: Session,
    user_id: int
):
    token = secrets.token_urlsafe(64)
    session = UserSession(
        user_id=user_id,
        session_token=token,
        expires_at=datetime.utcnow() + timedelta(days=7)
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session

@app.post(
    "/auth/session/login",
    response_model=SessionLoginResponse
)
def login_session(
    payload: LoginRequest,
    response: Response,
    db: Session = Depends(get_db)
):
    user = (
        db.query(User)
        .filter(
            User.email == payload.email,
            User.status == 1
        )
        .first()
    )

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )


    if not verify_password(
        payload.password,
        user.pswd
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )
    print("Email :", payload.email)
    print("Entered Password :", payload.password)
    print("DB Password :", user.pswd)
    print("Status :", user.status)
    print(type(user.pswd))

    if payload.firetoken:
        user.firetoken = payload.firetoken
        db.commit()  # Saves the token to PostgreSQL
        db.refresh(user)

    session = create_session(
        db,
        user.id
    )

    response.set_cookie(
        key="session_token",
        value=session.session_token,
        httponly=True,
        max_age=604800
    )

    # Query company name
    company_obj = db.query(Company).filter(Company.id == user.company).first() if user.company else None
    # Query department name
    dept_obj = db.query(Department).filter(Department.id == user.department).first() if user.department else None

    return {
        "success": True,
        "message": "Login successful",
        "session_token": session.session_token,
	"user": {
            "user_id": user.id,
            "name": user.name,
            "email": user.email,
            "phone": user.phone,
            "gender": user.gender,
            "company_id": user.company,
            "company_name": company_obj.name if company_obj else None,
            "department_id": user.department,
            "department_name": dept_obj.name if dept_obj else None,
            "roles": user.roles,
            "status": user.status
        }
    }



    '''

    user = db.query(User).filter(
    User.email == payload.email
).first()

if user is None:
    raise HTTPException(
        status_code=401,
        detail="Invalid email or password"
    )

if not pwd_context.verify(payload.password, user.password):
    raise HTTPException(
        status_code=401,
        detail="Invalid email or password"
    )

    '''

@app.get("/visitors/search")
def search_visitor_by_phone(phone: str, db: Session = Depends(get_db)):
    visitor = db.query(Visitor).filter(Visitor.phone == phone).first()
    if not visitor:
        raise HTTPException(status_code=404, detail="Visitor not found")

    full_photo_url = None

    if visitor.photo:
        if visitor.photo.startswith("http"):
            # Already a complete URL
            full_photo_url = visitor.photo
        else:
            # Dynamically extracts host base URL (e.g. "http://192.168.0.120:8000/")
            base_domain = str(Request.base_url).rstrip("/")

            # Ensures correct leading slash for path
            clean_path = visitor.photo if visitor.photo.startswith("/") else f"/{visitor.photo}"

            # Formats to: "http://<DYNAMIC_HOST_IP>:<PORT>/uploads/visitor_xxx.jpg"
            full_photo_url = f"{base_domain}{clean_path}"

    return {
        "id": visitor.id,
        "name": visitor.name,
        "email": visitor.email,
        "phone": visitor.phone,
        "organisation": visitor.organisation,
        "gender": visitor.gender,
        # Formats relative path (/uploads/xxx.jpg) to full URL for React Native <Image />
        "photo": f"http://192.168.0.117:8000/vms{visitor.photo}" if visitor.photo and not visitor.photo.startswith("http") else visitor.photo
    }


@app.post("/otp/send")
async def send_otp(request: OTPSendRequest):
    otp_code = "".join(random.choices(string.digits, k=6))
    otp_store[request.email.lower()] = otp_code

    try:
        # Send email via Resend HTTP API
        resend.Emails.send({
            "from": "VMS System <onboarding@resend.dev>",  # Use testing sender address provided by Resend
            "to": [request.email],
            "subject": "Your VMS Access Code",
            "html": f"<p>Your verification code is: <strong>{otp_code}</strong></p>"
        })
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to send email via third-party service: {str(e)}"
        )

    return {"success": True, "message": f"OTP successfully sent to {request.email}"}


@app.post("/otp/verify")
async def verify_otp(request: OTPVerifyRequest):
    user_email = request.email.lower()
    stored_otp = otp_store.get(user_email)

    if not stored_otp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No OTP requested for this email or OTP expired."
        )

    if stored_otp != request.otp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code."
        )

    # Clear OTP after successful verification
    del otp_store[user_email]

    return {"success": True, "message": "Email verified successfully!"}


@app.post(
    "/auth/session/refresh",
    response_model=MessageResponse
)
def refresh_session(
    request: Request,
    db: Session = Depends(get_db)
):
    token = request.cookies.get("session_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    session = (
        db.query(UserSession)
        .filter(
            UserSession.session_token
            == token
        )
        .first()
    )

    if not session:
        raise HTTPException(
            status_code=401,
            detail="Invalid session"
        )

    session.expires_at = (
        datetime.utcnow()
        + timedelta(days=7)
    )
    db.commit()

    return {
        "success": True,
        "message": "Session refreshed"
    }

@app.post(
    "/auth/session/logout",
    response_model=MessageResponse
)
def logout_session(
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    token = request.cookies.get(
        "session_token"
    )
    if token:
        invalidate_user_session(db, token)

    response.delete_cookie(
        "session_token"
    )

    return {
        "success": True,
        "message": "Logout successful"
    }

@app.post(
    "/auth/session/change-password",
    response_model=MessageResponse
)
def change_password_session(
    request: Request,
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db)
):
    token = request.cookies.get("session_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    session = db.query(UserSession).filter(UserSession.session_token == token).first()
    if not session:
        raise HTTPException(status_code=401, detail="Invalid session")
    user_id = session.user_id
    user = (
        db.query(User)
        .filter(User.id == user_id)
        .first()
    )

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if not verify_password(
        payload.old_password,
        user.pswd
    ):
        raise HTTPException(
            status_code=400,
            detail="Old password incorrect"
        )

    user.pswd = hash_password(
        payload.new_password
    )
    db.commit()

    return {
        "success": True,
        "message": "Password changed successfully"
    }

@app.post(
    "/auth/token/login",
    response_model=TokenResponse
)
def login_token(
    payload: LoginRequest,
    db: Session = Depends(get_db)
):
    user = (
        db.query(User)
        .filter(
            User.email == payload.email,
            User.status == 1
        )
        .first()
    )

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )

    if not verify_password(
        payload.password,
        user.pswd
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )

    access_token = create_access_token(
        {
            "sub": str(user.id),
            "email": user.email
        }
    )

    refresh_token = create_refresh_token(
        {
            "sub": str(user.id)
        }
    )

    db_token = RefreshToken(
        user_id=user.id,
        token=refresh_token,
        expires_at=datetime.utcnow()
        + timedelta(days=7)
    )

    db.add(db_token)
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }

@app.post(
    "/auth/token/refresh",
    response_model=TokenResponse
)
def refresh_token_endpoint(
    payload: RefreshTokenRequest,
    db: Session = Depends(get_db)
):
    token_record = (
        db.query(RefreshToken)
        .filter(
            RefreshToken.token
            == payload.refresh_token
        )
        .first()
    )

    if not token_record:
        raise HTTPException(
            status_code=401,
            detail="Invalid refresh token"
        )

    try:
        decoded = jwt.decode(
            payload.refresh_token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )
        user_id = decoded["sub"]
    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )

    access_token = create_access_token(
        {
            "sub": user_id
        }
    )

    new_refresh = create_refresh_token(
        {
            "sub": user_id
        }
    )

    token_record.token = new_refresh
    token_record.expires_at = (
        datetime.utcnow()
        + timedelta(days=7)
    )
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": new_refresh,
        "token_type": "bearer"
    }

@app.post(
    "/auth/token/logout",
    response_model=MessageResponse
)
def logout_token(
    payload: LogoutRequest,
    db: Session = Depends(get_db)
):
    invalidate_jwt_refresh_token(db, payload.refresh_token)

    return {
        "success": True,
        "message": "Logged out successfully"
    }

@app.post(
    "/auth/token/change-password",
    response_model=MessageResponse
)
def change_password_token(
    request: Request,
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db)
):
    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = auth.split(" ")[1]
    try:
        payload_data = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        current_user_id = int(payload_data.get("sub"))
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = (
        db.query(User)
        .filter(User.id == current_user_id)
        .first()
    )

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if not verify_password(
        payload.old_password,
        user.pswd
    ):
        raise HTTPException(
            status_code=400,
            detail="Old password incorrect"
        )

    user.pswd = hash_password(
        payload.new_password
    )
    db.commit()

    return {
        "success": True,
        "message": "Password changed successfully"
    }


@app.get("/")
def health():
    return {"status": "ok-with 8000 port"}

@app.get("/companies", response_model=list[CompanyResponse])
def get_companies(db: Session = Depends(get_db)):
    comps = (
        db.query(Company).filter(Company.status == 1).all()
    )

    if not comps:
        raise HTTPException(status_code=404, detail="Company not found")

    return comps

@app.get("/companies/{company_id}", response_model=CompanyResponse)
def get_company(company_id: int, db: Session = Depends(get_db)):
    comp = db.query(Company).filter(Company.id == company_id, Company.status == 1).first()

    if not comp:
        raise HTTPException(status_code=404, detail="Company not found")

    return comp

@app.put("/companies/{company_id}", response_model=CompanyResponse)
def update_company(
    company_id: int,
    company: CompanyUpdate,
    db: Session = Depends(get_db)
):
    db_company = (
        db.query(Company)
        .filter(Company.id == company_id)
        .first()
    )

    if not db_company:
        raise HTTPException(
            status_code=404,
            detail="Company not found"
        )

    update_data = company.model_dump(exclude_unset=True)

    for key, value in update_data.items():
        setattr(db_company, key, value)

    db_company.tm_up = datetime.utcnow()
    db.commit()
    db.refresh(db_company)

    return db_company

@app.post("/companies", response_model=CompanyResponse)
def add_company(comp: CompanyCreate, db: Session = Depends(get_db)):
    existing_company = (
        db.query(Company)
        .filter(func.lower(Company.name) == comp.name.lower())
        .first()
    )

    if existing_company:
        raise HTTPException(
            status_code=409,
            detail="Company already exists."
        )

    _comp = Company(
        name = comp.name,
        location = comp.location,
        contacts = comp.contacts,
        status = 1
    , tm_up=None
    )

    db.add(_comp)
    db.commit()
    db.refresh(_comp)
    return _comp

@app.delete(
    "/companies/{company_id}",
    response_model=MessageResponse
)
def delete_company(
    company_id: int,
    db: Session = Depends(get_db)
):
    db_company = (
        db.query(Company)
        .filter(Company.id == company_id)
        .first()
    )

    if not db_company:
        raise HTTPException(
            status_code=404,
            detail="Company not found"
        )

    if db_company.status == 0:
        raise HTTPException(
            status_code=400,
            detail="Company already deleted"
        )

    db_company.status = 0
    db_company.tm_rm = datetime.utcnow()

    db.commit()

    return {
        "success": True,
        "message": "Company deleted successfully"
    }

@app.get("/departments", response_model=list[DepartmentResponse])
def get_departments(db: Session = Depends(get_db)):
    depts = db.query(Department).filter(Department.status == 1).all()

    if not depts:
        raise HTTPException(status_code=404, detail="Depts not found")

    return depts

@app.get("/departments/{department_id}", response_model=DepartmentResponse)
def get_department(department_id: int, db: Session = Depends(get_db)):
    dept = db.query(Department).filter(Department.id == department_id,Department.status == 1).first()

    if not dept:
        raise HTTPException(status_code=404, detail="Department not found")

    return dept

@app.put("/departments/{department_id}", response_model=DepartmentResponse)
def update_department(
    department_id: int,
    department: DepartmentUpdate,
    db: Session = Depends(get_db)
):
    db_department = (
        db.query(Department)
        .filter(Department.id == department_id)
        .first()
    )

    if not db_department:
        raise HTTPException(
            status_code=404,
            detail="Department not found"
        )

    update_data = department.model_dump(exclude_unset=True)

    for key, value in update_data.items():
        setattr(db_department, key, value)

    db_department.tm_up = datetime.utcnow()
    db.commit()
    db.refresh(db_department)

    return db_department

@app.post("/departments", response_model=DepartmentResponse)
def add_department(dept: DepartmentCreate, db: Session = Depends(get_db)):
    existing_department = (
        db.query(Department)
        .filter(
            Department.company == dept.company,
            func.lower(Department.name) == dept.name.lower()
        )
        .first()
    )

    if existing_department:
        raise HTTPException(
            status_code=409,
            detail="Department already exists in this company."
        )
    _dept = Department(
        name = dept.name,
        company = dept.company,
        status = 1
    , tm_up=None
    )

    db.add(_dept)
    db.commit()
    db.refresh(_dept)
    return _dept

@app.delete(
    "/departments/{department_id}",
    response_model=MessageResponse
)
def delete_department(
    department_id: int,
    db: Session = Depends(get_db)
):
    db_department = (
        db.query(Department)
        .filter(Department.id == department_id)
        .first()
    )

    if not db_department:
        raise HTTPException(
            status_code=404,
            detail="Department not found"
        )

    if db_department.status == 0:
        raise HTTPException(
            status_code=400,
            detail="Department already deleted"
        )

    db_department.status = 0
    db_department.tm_rm = datetime.utcnow()

    db.commit()

    return {
        "success": True,
        "message": "Department deleted successfully"
    }

@app.get("/users", response_model=list[UserResponse])
def get_users(db: Session = Depends(get_db)):
    users = db.query(User).filter(User.status == 1).all()

    if not users:
        raise HTTPException(status_code=404, detail="Users not found")

    return users

@app.get("/users/{user_id}", response_model=UserResponse)
def get_user(user_id: int, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id, User.status == 1).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return user

@app.put("/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    user: UserUpdate,
    db: Session = Depends(get_db)
):
    db_user = (
        db.query(User)
        .filter(User.id == user_id)
        .first()
    )

    if not db_user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    update_data = user.model_dump(exclude_unset=True)
    if "pswd" in update_data and update_data["pswd"]:
        update_data["pswd"] = hash_password(update_data["pswd"])

    for key, value in update_data.items():
        setattr(db_user, key, value)

    db_user.tm_up = datetime.utcnow()
    db.commit()
    db.refresh(db_user)

    return db_user

@app.post("/users", response_model=UserResponse)
def add_user(user: UserCreate, db: Session = Depends(get_db)):
    existing_employee = (
        db.query(User)
        .filter(
            User.company == user.company,
            func.lower(User.email) == user.email.lower()
        )
        .first()
    )

    if existing_employee:
        raise HTTPException(
            status_code=409,
            detail="Employee / User email already registered."
        )

    '''
    existing = (
    db.query(User)
    .filter(func.lower(User.email) == payload.email.lower())
    .first()
)

if existing:
    raise HTTPException(
        status_c[r.value if hasattr(r, 'value') else r for r in user.roles] if isinstance(user.roles, list) else user.roles,ode=409,
        detail="Email already registered."
    )
    '''
    role_str = user.roles.value if hasattr(user.roles, 'value') else str(user.roles)

    _user = User(
        name = user.name,
        company = user.company,
        department = user.department,
        pswd = hash_password(user.pswd),
        email = user.email,
        phone = user.phone,
        gender = user.gender,
        dob = user.dob,
        photo = user.photo,
        status = 1,
        roles = role_str
    , tm_up=None
    )

    db.add(_user)
    db.commit()
    db.refresh(_user)
    return _user

@app.delete(
    "/users/{user_id}",
    response_model=MessageResponse
)
def delete_user(
    user_id: int,
    db: Session = Depends(get_db)
):
    db_user = (
        db.query(User)
        .filter(User.id == user_id)
        .first()
    )

    if not db_user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if db_user.status == 0:
        raise HTTPException(
            status_code=400,
            detail="User already deleted"
        )

    db_user.status = 0
    db_user.tm_rm = datetime.utcnow()

    db.commit()

    return {
        "success": True,
        "message": "User deleted successfully"
    }

#Visitors code
@app.get("/visitors", response_model=list[VisitorResponse])
def get_visitors(db: Session = Depends(get_db)):
    visitors = db.query(Visitor).filter(Visitor.status == 1).all()

    if not visitors:
        raise HTTPException(status_code=404, detail="Visitors not found")

    return visitors

@app.get("/visitors/{visitor_id}", response_model=VisitorResponse)
def get_visitor(visitor_id: int, db: Session = Depends(get_db)):
    visitor = db.query(Visitor).filter(Visitor.id == visitor_id, Visitor.status == 1).first()

    if not visitor:
        raise HTTPException(status_code=404, detail="Visitor not found")

    return visitor

@app.put("/visitors/{visitor_id}", response_model=VisitorResponse)
def update_visitor(
    visitor_id: int,
    visitor: VisitorUpdate,
    db: Session = Depends(get_db)
):
    db_visitor = (
        db.query(Visitor)
        .filter(Visitor.id == visitor_id)
        .first()
    )

    if not db_visitor:
        raise HTTPException(
            status_code=404,
            detail="Visitor not found"
        )

    update_data = visitor.model_dump(exclude_unset=True)

    if "photo" in update_data and update_data["photo"] and len(update_data["photo"]) > 100:
        try:
            base64_str = update_data["photo"]
            if "," in base64_str:
                base64_str = base64_str.split(",")[1]

            image_data = base64.b64decode(base64_str)
            filename = f"visitor_{uuid.uuid4().hex[:8]}.jpg"
            filepath = os.path.join(OS_UPLOADS_DIR, filename)

            with open(filepath, "wb") as f:
                f.write(image_data)

            update_data["photo"] = f"/uploads/{filename}"
        except Exception as e:
            print(f"Error saving image on update: {e}")

    for key, value in update_data.items():
        setattr(db_visitor, key, value)

    db_visitor.tm_up = datetime.utcnow()
    db.commit()
    db.refresh(db_visitor)

    return db_visitor

#OS_UPLOADS_DIR = "uploads"
#os.makedirs(OS_UPLOADS_DIR, exist_ok=True)

OS_UPLOADS_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(OS_UPLOADS_DIR, exist_ok=True)

@app.post("/visitors", response_model=VisitorResponse)
def add_visitor(
    visitor: VisitorCreate,
    db: Session = Depends(get_db)
):
    existing = (
        db.query(Visitor)
        .filter(Visitor.phone == visitor.phone)
        .first()
    )

    saved_photo_path = None

    if visitor.photo and visitor.photo.startswith("data:image"):
        try:
            base64_str = visitor.photo.split(",")[1] if "," in visitor.photo else visitor.photo
            image_data = base64.b64decode(base64_str)
            filename = f"visitor_{uuid.uuid4().hex[:8]}.jpg"
            filepath = os.path.join(OS_UPLOADS_DIR, filename)

            with open(filepath, "wb") as f:
                f.write(image_data)

            saved_photo_path = f"/uploads/{filename}"
        except Exception as e:
            print(f"Error saving image file: {e}")

    default_photo_path = "/uploads/default.jpg"

    # Update existing record
    if existing:
        existing.name = visitor.name
        existing.gender = visitor.gender
        existing.email = visitor.email
        existing.organisation = visitor.organisation
        if saved_photo_path:
            old_photo = existing.photo

            # Check if old photo exists, is in uploads, and is not default.jpg
            if old_photo and old_photo.startswith("/uploads/") and "default.jpg" not in old_photo:
                old_file_path = old_photo.lstrip("/") # Converts '/uploads/xyz.jpg' -> 'uploads/xyz.jpg'
                if os.path.exists(old_file_path):
                    try:
                        os.remove(old_file_path) # Deletes old file from server storage
                    except Exception as err:
                        print(f"Failed to remove old photo file {old_file_path}: {err}")

            # Overwrite PostgreSQL column with the new image URL path
            existing.photo = saved_photo_path

        db.commit()
        db.refresh(existing)
        return existing

    # Insert new record
    _visitor = Visitor(
        name=visitor.name,
        gender=visitor.gender,
        email=visitor.email,
        phone=visitor.phone,
        organisation=visitor.organisation,
        photo=saved_photo_path or default_photo_path,
        status=1,
        tm_up=None
    )

    db.add(_visitor)
    db.commit()
    db.refresh(_visitor)
    return _visitor

@app.delete(
    "/visitors/{visitor_id}",
    response_model=MessageResponse
)
def delete_visitor(
    visitor_id: int,
    db: Session = Depends(get_db)
):
    db_visitor = (
        db.query(Visitor)
        .filter(Visitor.id == visitor_id)
        .first()
    )

    if not db_visitor:
        raise HTTPException(
            status_code=404,
            detail="Visitor not found"
        )

    if db_visitor.status == 0:
        raise HTTPException(
            status_code=400,
            detail="Visitor already deleted"
        )

    db_visitor.status = 0
    db_visitor.tm_rm = datetime.utcnow()

    db.commit()

    return {
        "success": True,
        "message": "Visitor deleted successfully"
    }

# Visits Code

@app.get("/visits", response_model=list[VisitResponse])
def get_visits(db: Session = Depends(get_db)):
    visits = db.query(Visit).filter(Visit.status != "cancelled").all()

    if not visits:
        raise HTTPException(status_code=404, detail="Visits not found")

    return visits


@app.get("/visits/{visit_id}", response_model=VisitResponse)
def get_visit(visit_id: int, db: Session = Depends(get_db)):
    visit = db.query(Visit).filter(Visit.id == visit_id, Visit.status != "cancelled").first()

    if not visit:
        raise HTTPException(status_code=404, detail="Visit not found")

    visitor = db.query(Visitor).filter(Visitor.id == visit.visitor).first()

    # Pass kwargs cleanly to the VisitResponse Pydantic model constructor
    return VisitResponse(
        id=visit.id,
        visitor=visit.visitor,
        company=visit.company,
        department=visit.department,
        user=visit.user,
        purpose=visit.purpose,
        status=visit.status,
        tm_cr=visit.tm_cr,
        tm_in=visit.tm_in,
        tm_out=visit.tm_out,
        badge=visit.badge,
        otp=visit.otp,
        entry_gate=visit.entry_gate,
        exit_gate=visit.exit_gate,
        vehicle_number=visit.vehicle_number,
        vehicle_type=visit.vehicle_type,
        visitor_name=visitor.name if visitor else "Visitor",
        phone_number=visitor.phone if visitor else "N/A",
        email=visitor.email if visitor else None,
    )


@app.put("/visits/{visit_id}", response_model=VisitResponse)
def update_visit(
    visit_id: int,
    visit: VisitUpdate,
    db: Session = Depends(get_db)
):
    db_visit = (
        db.query(Visit)
        .filter(Visit.id == visit_id)
        .first()
    )

    if payload.user is not None:
        visit.user = payload.user

    if not db_visit:
        raise HTTPException(
            status_code=404,
            detail="Visit not found"
        )

    update_data = visit.model_dump(exclude_unset=True)

    for key, value in update_data.items():
        setattr(db_visit, key, value)

    db_visit.tm_up = datetime.utcnow()
    db.commit()
    db.refresh(db_visit)

    return db_visit

@app.post("/visits", response_model=VisitResponse)
def add_visit(visit: VisitCreate, db: Session = Depends(get_db)):

    saved_badge_path = visit.badge
    if visit.badge and len(visit.badge) > 100:
        try:
            saved_badge_path = save_base64_image(visit.badge)
        except Exception as e:
            print(f"Error saving badge image: {e}")
            saved_badge_path = visit.badge  # or a default, your call

    _visit = Visit(
        visitor=visit.visitor,
        company=visit.company,
        department=visit.department,
        user=visit.user,
        purpose=visit.purpose,
        tm_in=visit.tm_in,
        tm_out=visit.tm_out,
        status=visit.status,
        badge=saved_badge_path,
        otp=visit.otp,
        entry_gate=visit.entry_gate,
        exit_gate=visit.exit_gate,
        vehicle_number=visit.vehicle_number,
        vehicle_type=visit.vehicle_type
    , tm_up=None
    )

    db.add(_visit)
    db.commit()
    db.refresh(_visit)

    return _visit

@app.delete(
    "/visits/{visit_id}",
    response_model=MessageResponse
)
def delete_visit(
    visit_id: int,
    db: Session = Depends(get_db)
):
    db_visit = (
        db.query(Visit)
        .filter(Visit.id == visit_id)
        .first()
    )

    if not db_visit:
        raise HTTPException(
            status_code=404,
            detail="Visit not found"
        )

    if db_visit.status == "cancelled":
        raise HTTPException(
            status_code=400,
            detail="Visit already cancelled"
        )

    db_visit.status = "cancelled"
    db_visit.tm_rm = datetime.utcnow()

    db.commit()

    return {
        "success": True,
        "message": "Visit cancelled successfully"
    }

'''
@app.post(
    "/visits/{visit_id}/checkin",
    response_model=VisitCheckInResponse
)
def checkin_visit(
    visit_id: int,
    user: VisitCheckIn,
    db: Session = Depends(get_db)
):
    visit = (
        db.query(Visit)
        .filter(Visit.id == visit_id)
        .first()
    )

    if not visit:
        raise HTTPException(
            status_code=404,
            detail="Visit not found"
        )

    if visit.status == "checked_in":
        raise HTTPException(
            status_code=400,
            detail="Visitor already checked in"
        )

    if visit.status != "approved":
        raise HTTPException(
            status_code=400,
            detail=f"Cannot check in a {visit.status} visit. Must be approved first."
        )

    visit.status = "checked_in"
    visit.tm_in = datetime.utcnow()

    if user.badge:
        visit.badge = user.badge

    if user.entry_gate:
        visit.entry_gate = user.entry_gate

    db.commit()
    db.refresh(visit)

    return visit


@app.post(
    "/visits/{visit_id}/checkout",
    response_model=VisitCheckOutResponse
)
def checkout_visit(
    visit_id: int,
    user: VisitCheckOut,
    db: Session = Depends(get_db)
):
    visit = (
        db.query(Visit)
        .filter(Visit.id == visit_id)
        .first()
    )

    if not visit:
        raise HTTPException(
            status_code=404,
            detail="Visit not found"
        )

    if visit.status == "checked_out":
        raise HTTPException(
            status_code=400,
            detail="Visitor already checked out"
        )

    if visit.status != "checked_in":
        raise HTTPException(
            status_code=400,
            detail="Visitor must be checked in before checkout"
        )

    visit.status = "checked_out"
    visit.tm_out = datetime.utcnow()

    if user.exit_gate:
        visit.exit_gate = user.exit_gate

    db.commit()
    db.refresh(visit)

    return visit

'''

@app.post("/visits/scan")
def scan_visit_qr(payload: KioskScanRequest, db: Session = Depends(get_db)):
    # 1. Decode JSON string to extract visit_id
    try:
        data = json.loads(payload.qr_payload)
        visit_id = data.get("visit_id")
    except (json.JSONDecodeError, AttributeError):
        # Fallback if the payload was passed as a plain ID string instead of JSON
        visit_id = payload.qr_payload

    if not visit_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid QR payload: visit_id missing"
        )

    # 2. Fetch the visit record
    visit = db.query(Visit).filter(Visit.id == visit_id).first()
    if not visit:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Visit record not found"
        )

    now = datetime.now(timezone.utc)

    # 3. State 1: APPROVED -> Perform Check-In
    if visit.status.lower() in ["approved", "pending"]:
        visit.status = "checked_in"
        visit.tm_in = now
        if payload.badge:
            try:
                visit.badge = save_base64_image(payload.badge)
            except Exception as e:
                print(f"Error saving badge image: {e}")
        if payload.gate:
            visit.entry_gate = payload.gate

        db.commit()
        db.refresh(visit)

        return {
            "message": f"Welcome, {data.get('visitor_name', 'Visitor')}!",
            "visit_id": str(visit.id),
            "status": "CHECKED_IN",
            "timestamp": visit.tm_in.isoformat()
        }

    # 4. State 2: CHECKED_IN -> Perform Check-Out
    elif visit.status.lower() == "checked_in":
        visit.status = "checked_out"
        visit.tm_out = now
        if payload.gate:
            visit.exit_gate = payload.gate

        db.commit()
        db.refresh(visit)

        return {
            "message": f"Goodbye, {data.get('visitor_name', 'Visitor')}!",
            "visit_id": str(visit.id),
            "status": "CHECKED_OUT",
            "timestamp": visit.tm_out.isoformat()
        }

    # 5. Block reused or invalid scans
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot process scan. Visit status is currently '{visit.status}'."
        )

@app.patch(
    "/visits/{visit_id}/approve",
    response_model=VisitApproveResponse
)
def approve_visit(
    visit_id: int,
    user: VisitApprove,
    db: Session = Depends(get_db)
):
    visit = (
        db.query(Visit)
        .filter(Visit.id == visit_id)
        .first()
    )

    if not visit:
        raise HTTPException(
            status_code=404,
            detail="Visit not found"
        )

    if visit.status == "approved":
        raise HTTPException(
            status_code=400,
            detail="Visit already approved"
        )

    if visit.status != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Cannot approve visit with status '{visit.status}'"
        )

    visit.status = "approved"

    db.commit()
    db.refresh(visit)

    return visit


@app.patch(
    "/visits/{visit_id}/reject",
    response_model=VisitRejectResponse
)
def reject_visit(
    visit_id: int,
    user: VisitReject,
    db: Session = Depends(get_db)
):
    visit = (
        db.query(Visit)
        .filter(Visit.id == visit_id)
        .first()
    )

    if not visit:
        raise HTTPException(
            status_code=404,
            detail="Visit not found"
        )

    if visit.status == "rejected":
        raise HTTPException(
            status_code=400,
            detail="Visit already rejected"
        )

    if visit.status != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Cannot reject visit with status '{visit.status}'"
        )

    visit.status = "rejected"
    visit.rejected_at = datetime.utcnow()
    visit.rejection_reason = user.rejection_reason

    db.commit()
    db.refresh(visit)

    return visit
