"""Pydantic schemas for the public Mesh API."""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class SignalBundle(BaseModel):
    """Privacy-preserving signals computed by the ShieldKYC SDK.

    All values are salted SHA256 hashes computed in the browser.
    The mesh never sees the underlying device id, IP, face embedding, or PAN.
    """

    device: Optional[str] = Field(None, description="Hashed browser/device fingerprint")
    ip_subnet: Optional[str] = Field(None, description="Hashed IP /24 subnet")
    face_lsh: Optional[str] = Field(None, description="Locality-sensitive hash of face embedding")
    pan: Optional[str] = Field(None, description="Hashed PAN")
    ua: Optional[str] = Field(None, description="Hashed user-agent fingerprint")


class LocalShieldSignals(BaseModel):
    """ShieldKYC's local detection results — *not* used for cross-bank linkage."""

    deepfake_score: float = Field(0.0, ge=0.0, le=1.0)
    liveness_score: float = Field(1.0, ge=0.0, le=1.0)
    virtual_camera_detected: bool = False
    emulator_detected: bool = False
    headless_browser: bool = False
    attack_tags: List[str] = Field(default_factory=list)


class PrecheckRequest(BaseModel):
    bank_id: str
    bank_name: str
    signals: SignalBundle
    local: LocalShieldSignals


class PrecheckMatch(BaseModel):
    session_id: str
    bank_id: str
    bank_name: str
    decision: str
    risk_score: int
    minutes_ago: int
    matched_signals: List[str]


class PrecheckResponse(BaseModel):
    decision: str  # CLEAR / REVIEW / BLOCK
    risk_score: int
    risk_tier: str  # LOW / MEDIUM / HIGH / CRITICAL
    matches: List[PrecheckMatch]
    cluster_size: int
    reasons: List[str]


class ReportRequest(BaseModel):
    bank_id: str
    bank_name: str
    signals: SignalBundle
    local: LocalShieldSignals
    final_decision: str  # APPROVED / REJECTED / BLOCKED


class ReportResponse(BaseModel):
    session_id: str
    decision: str
    risk_score: int
    risk_tier: str
    cluster_id: Optional[str]
    cluster_size: int
    audit_entry_hash: str


class SessionSummary(BaseModel):
    id: str
    bank_id: str
    bank_name: str
    created_at: datetime
    decision: str
    risk_score: int
    risk_tier: str
    attack_tags: List[str]


class ClusterNode(BaseModel):
    id: str  # session id or signal hash
    type: str  # "session" or "signal"
    label: str
    bank_id: Optional[str] = None
    risk_tier: Optional[str] = None
    signal_type: Optional[str] = None


class ClusterEdge(BaseModel):
    source: str
    target: str
    via_signal_type: str


class ClusterResponse(BaseModel):
    cluster_id: str
    nodes: List[ClusterNode]
    edges: List[ClusterEdge]
    risk_score: int
    bank_count: int


class StatsResponse(BaseModel):
    total_sessions: int
    total_blocked: int
    total_clear: int
    sessions_last_hour: int
    cluster_count: int
    largest_cluster_size: int
    audit_entries: int


class AuditEntrySchema(BaseModel):
    sequence: int
    timestamp: datetime
    action: str
    bank_id: str
    session_id: Optional[str]
    prev_hash: str
    entry_hash: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    entries: int
    latest_hash: str
    tampered_at: Optional[int] = None
    message: str
