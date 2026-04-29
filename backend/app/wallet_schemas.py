"""Pydantic schemas for the Wallet / Credential API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class IssueRequest(BaseModel):
    """Bank-side: issue a credential after successful KYC."""

    bank_id: str
    bank_name: str
    holder_did: str
    full_name: str
    dob: str
    age: Optional[int] = None
    pan_verified: bool = True
    aadhaar_verified: bool = True
    biometric_bound: bool = True
    risk_tier: str = "LOW"
    kyc_level: str = "FULL"
    session_id: Optional[str] = Field(
        None, description="Mesh session id from /report so credential is anchored to the audit chain"
    )


class IssueResponse(BaseModel):
    vc: Dict[str, Any]
    wallet_secret: Dict[str, Any]
    audit_entry_hash: str


class CredentialStatus(BaseModel):
    vc_id: str
    issuer_did: str
    holder_did: str
    issued_at: datetime
    expires_at: datetime
    status: str
    revoked_at: Optional[datetime] = None
    revoked_reason: Optional[str] = None


class RevokeRequest(BaseModel):
    vc_id: str
    reason: Optional[str] = None
    by_holder: bool = True


class RevokeResponse(BaseModel):
    vc_id: str
    status: str
    revoked_at: datetime
    audit_entry_hash: str


class IssuerKey(BaseModel):
    bank_id: str
    did: str
    public_key_b64: str
    algorithm: str = "Ed25519"


class PresentationRequestSchema(BaseModel):
    """A verifier bank's request to the wallet."""

    verifier_bank_id: str
    verifier_did: str
    required_disclosures: List[str]
    required_predicates: List[str] = Field(default_factory=list)
    nonce: str


class PresentationVerifyRequest(BaseModel):
    presentation: Dict[str, Any]
    expected_nonce: str
    expected_verifier_did: str
    verifier_bank_id: str
    required_predicates: List[str] = Field(default_factory=list)


class PresentationVerifyResponse(BaseModel):
    ok: bool
    checks: Dict[str, bool]
    vc_id: Optional[str]
    issuer: Optional[Dict[str, Any]]
    revocation_status: str
    disclosed_fields: List[str]
    audit_entry_hash: str
    reason: Optional[str] = None


class ConsentEventSchema(BaseModel):
    timestamp: datetime
    verifier_bank_id: str
    verifier_did: str
    disclosed_fields: List[str]
    predicates: List[str]
    outcome: str
