"""SQLAlchemy models for the KYC Mesh.

The mesh stores **only privacy-preserving hashes**, never raw PII.
- A session is one onboarding attempt at one bank.
- A signal is a hashed observation about that session (device, ip subnet, face LSH, pan).
- An edge links two sessions that share at least one signal.
- An audit entry is a tamper-evident record of every report.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

Base = declarative_base()


class Session(Base):
    """One onboarding session reported by a bank to the mesh."""

    __tablename__ = "sessions"

    id = Column(String(64), primary_key=True)
    bank_id = Column(String(64), nullable=False, index=True)
    bank_name = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    decision = Column(String(16), nullable=False)
    risk_score = Column(Integer, nullable=False)
    risk_tier = Column(String(16), nullable=False)
    attack_tags = Column(String(256), nullable=False, default="")

    local_signals = Column(Text, nullable=False, default="{}")

    signals = relationship("Signal", back_populates="session", cascade="all, delete-orphan")


class Signal(Base):
    """A privacy-preserving observation tied to a session.

    `signal_type` is one of: device, ip_subnet, face_lsh, pan, ua.
    `signal_hash` is a salted SHA256 of the underlying value.
    """

    __tablename__ = "signals"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.id"), nullable=False, index=True)
    signal_type = Column(String(32), nullable=False, index=True)
    signal_hash = Column(String(64), nullable=False, index=True)

    session = relationship("Session", back_populates="signals")

    __table_args__ = (
        Index("ix_signal_type_hash", "signal_type", "signal_hash"),
    )


class AuditEntry(Base):
    """Tamper-evident SHA256 hash chain over every mesh action.

    entry_hash = SHA256(canonical_json(record) + prev_hash)
    """

    __tablename__ = "audit_log"

    sequence = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    action = Column(String(32), nullable=False)
    session_id = Column(String(64), nullable=True, index=True)
    bank_id = Column(String(64), nullable=False)
    payload = Column(Text, nullable=False)
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False)


_engine = None
_SessionLocal = None


def init_db(db_path: str = "mesh.db"):
    global _engine, _SessionLocal
    _engine = create_engine(f"sqlite:///{db_path}", echo=False, future=True)
    Base.metadata.create_all(_engine)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False)
    return _SessionLocal


def get_db():
    if _SessionLocal is None:
        init_db()
    db = _SessionLocal()
    try:
        yield db
    finally:
        db.close()
