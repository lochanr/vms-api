from sqlalchemy import Column, Integer, BigInteger, String, JSON, Date, DateTime, func, Enum, ForeignKey
from sqlalchemy.orm import relationship
from database import Base
from datetime import datetime, timedelta
from sqlalchemy import TypeDecorator
from sqlalchemy import UniqueConstraint
import enum
import uuid
class RoleEnum(str, enum.Enum):
    ADMIN = "admin"
    STAFF = "staff"
    HOST = "host"
    SECURITY = "security"

class ISTDateTime(TypeDecorator):
    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return value

    def process_result_value(self, value, dialect):
        return value


class Company(Base):
    __tablename__ = 'companies'
    __table_args__ = (
        #UniqueConstraint("company_name", name="uq_company_name"),
        UniqueConstraint("name", name="uq_name"),
    )
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    location  = Column(String(512), nullable=True) 
    contacts  = Column(JSON, nullable=True)
    tm_cr = Column(ISTDateTime, server_default=func.now())
    tm_up = Column(
        ISTDateTime,
        nullable=True,
        onupdate=func.now()
    )
    status = Column(Integer, default=1)
    tm_rm = Column(ISTDateTime, nullable=True, default=None)

class Department(Base):
    __tablename__ = 'departments'
    __table_args__ = (
        UniqueConstraint(
            "company",
            #"department_name",
            #name="uq_company_department"
            "name",
            name="uq_department_name"
        ),
    )
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    company  = Column(Integer, ForeignKey("companies.id"), nullable=True)
    tm_cr = Column(ISTDateTime, server_default=func.now())
    tm_up = Column(
        ISTDateTime,
        nullable=True,
        onupdate=func.now()
    )
    status = Column(Integer)
    tm_rm = Column(ISTDateTime, nullable=True, default=None)

class User(Base):
    __tablename__ = 'users'
    __table_args__ = (
        UniqueConstraint("email", name="uq_user_email"),
    )
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    company = Column(Integer, ForeignKey("companies.id"), nullable=True)
    department = Column(Integer, ForeignKey("departments.id"), nullable=True)
    pswd = Column(String(256), nullable=False)
    email = Column(String(128), nullable=False)
    phone = Column(String(32), nullable=False)
    gender = Column(String(16), nullable=False)
    dob = Column(Date)
    photo = Column(String(64), nullable=False)
    firetoken = Column(String(500), nullable=True)
    tm_cr = Column(ISTDateTime, server_default=func.now())
    tm_up = Column(
        ISTDateTime,
        nullable=True,
        onupdate=func.now()
    )
    status = Column(Integer, default=1)
    roles = Column(String)
    tm_rm = Column(ISTDateTime, nullable=True, default=None)
    
    sessions = relationship("UserSession", back_populates="user")

class Visitor(Base):
    __tablename__ = 'visitors'
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    gender = Column(String(20), nullable=False)
    email = Column(String(100), nullable=False)
    phone = Column(String(15), nullable=False)
    organisation = Column(String(100), nullable=False)
    photo = Column(String(500), default="/uploads/default.jpg")
    status = Column(Integer, default=1)
    tm_cr = Column(DateTime, server_default=func.now())
    tm_up = Column(
        DateTime,
        nullable=True,
        onupdate=func.now()
    )
    tm_rm = Column(ISTDateTime, nullable=True, default=None)
    
class Visit(Base):
    __tablename__ = 'visits'
    id = Column(Integer, primary_key=True, index=True)
    visitor = Column(Integer, ForeignKey("visitors.id"))
    company  = Column(Integer, ForeignKey("companies.id"))
    department  = Column(Integer, ForeignKey("departments.id"))
    # NEW COLUMN
    user = Column(Integer, ForeignKey("users.id"), nullable=True)
    purpose = Column(String(225), nullable=False)
    tm_in = Column(ISTDateTime, nullable=True)
    tm_out = Column(ISTDateTime, nullable=True)
    status = Column(
        Enum(
            "pending",
            "approved",
            "checked_in",
            "checked_out",
            "rejected",
            "cancelled",
            name="visit_status_enum"
        ),
        nullable=False,
        default="pending",
        server_default="pending"
    )
    badge = Column(String(64), nullable=False)
    otp = Column(String(6), nullable=False)
    entry_gate = Column(String(50), nullable=False)
    exit_gate = Column(String(50), nullable=False)
    vehicle_number = Column(String(20), nullable=False)
    vehicle_type = Column(String(30), nullable=False)
    # NEW FIELDS

    rejected_at = Column(ISTDateTime, nullable=True)

    rejection_reason = Column(String(255), nullable=True)
    tm_cr = Column(ISTDateTime, server_default=func.now())
    tm_up = Column(
        ISTDateTime,
        nullable=True,
        onupdate=func.now()
    )
    tm_rm = Column(ISTDateTime, nullable=True, default=None)
    # NEW Relationship
    user_rel = relationship("User")


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    token = Column(
        String(500),
        nullable=False,
        unique=True
    )

    expires_at = Column(
        ISTDateTime,
        nullable=False
    )

    created_at = Column(
        ISTDateTime,
        default=datetime.utcnow
    )
    
'''    
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    first_name = Column(String(100))
    last_name = Column(String(100))
    email = Column(String(255), unique=True, nullable=False)
    pswd = Column(String(255), nullable=False)
    role = Column(String(50))
    status = Column(Integer, default=1)

    sessions = relationship("UserSession", back_populates="user")
'''

class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    session_token = Column(
        String(255),
        unique=True,
        nullable=False
    )

    created_at = Column(
        ISTDateTime,
        default=datetime.utcnow
    )

    expires_at = Column(ISTDateTime)

    user = relationship(
        "User",
        back_populates="sessions"
    )
