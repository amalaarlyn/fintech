"""FastAPI application — KYC Mesh + ShieldKYC ingestion API."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta
from typing import List

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session as DbSession

from . import audit, cluster, credentials, risk
from .models import (
    AuditEntry,
    ConsentEvent,
    Credential,
    Session as MeshSession,
    Signal,
    UsedNonce,
    get_db,
    init_db,
)
from .schemas import (
    AuditEntrySchema,
    AuditVerifyResponse,
    ClusterResponse,
    PrecheckMatch,
    PrecheckRequest,
    PrecheckResponse,
    ReportRequest,
    ReportResponse,
    SessionSummary,
    StatsResponse,
)
from .wallet_schemas import (
    ConsentEventSchema,
    CredentialStatus,
    IssueRequest,
    IssueResponse,
    IssuerKey,
    PresentationVerifyRequest,
    PresentationVerifyResponse,
    RevokeRequest,
    RevokeResponse,
)

init_db()


def hashlib_sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

app = FastAPI(title="KYC Mesh + ShieldKYC", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"ok": True, "service": "kyc-mesh"}


@app.post("/precheck", response_model=PrecheckResponse)
def precheck(req: PrecheckRequest, db: DbSession = Depends(get_db)):
    """Pre-onboarding check. Banks call this BEFORE starting Video KYC.

    The mesh combines:
      1. The bank's local ShieldKYC signals (deepfake, virtual cam, etc.)
      2. Cross-institution cluster matches from prior reports.
    """
    pairs = risk.signal_pairs(req.signals)
    matches = cluster.find_matching_sessions(db, pairs)

    local_score, local_reasons = risk.score_local(req.local)
    final_score, reasons = risk.score_with_mesh(local_score, local_reasons, matches)
    tier = risk.tier_for(final_score)
    decision = risk.decision_for(tier)

    now = datetime.utcnow()
    match_objs: List[PrecheckMatch] = []
    for sid, info in matches.items():
        s: MeshSession = info["session"]
        minutes = max(0, int((now - s.created_at).total_seconds() / 60))
        match_objs.append(
            PrecheckMatch(
                session_id=s.id,
                bank_id=s.bank_id,
                bank_name=s.bank_name,
                decision=s.decision,
                risk_score=s.risk_score,
                minutes_ago=minutes,
                matched_signals=info["matched_signals"],
            )
        )

    cluster_size = 1 + len(matches)

    audit.append(
        db,
        action="PRECHECK",
        bank_id=req.bank_id,
        session_id=None,
        payload={
            "decision": decision,
            "risk_score": final_score,
            "match_count": len(matches),
            "signal_types": [t for t, _ in pairs],
        },
    )

    return PrecheckResponse(
        decision=decision,
        risk_score=final_score,
        risk_tier=tier,
        matches=match_objs,
        cluster_size=cluster_size,
        reasons=reasons,
    )


@app.post("/report", response_model=ReportResponse)
def report(req: ReportRequest, db: DbSession = Depends(get_db)):
    """Bank reports the final outcome of a session to the mesh.

    The mesh persists the session + signals so future precheck calls
    (from this or any other bank) will detect the linkage.
    """
    pairs = risk.signal_pairs(req.signals)
    matches = cluster.find_matching_sessions(db, pairs)

    local_score, local_reasons = risk.score_local(req.local)
    final_score, reasons = risk.score_with_mesh(local_score, local_reasons, matches)
    tier = risk.tier_for(final_score)

    decision = req.final_decision.upper()

    session_id = uuid.uuid4().hex[:16]
    sess = MeshSession(
        id=session_id,
        bank_id=req.bank_id,
        bank_name=req.bank_name,
        decision=decision,
        risk_score=final_score,
        risk_tier=tier,
        attack_tags=",".join(req.local.attack_tags),
        local_signals=json.dumps(req.local.model_dump()),
    )
    db.add(sess)
    for sig_type, sig_hash in pairs:
        db.add(Signal(session_id=session_id, signal_type=sig_type, signal_hash=sig_hash))
    db.commit()

    cluster_data = cluster.build_cluster_for_session(db, session_id)
    audit_hash = audit.append(
        db,
        action="REPORT",
        bank_id=req.bank_id,
        session_id=session_id,
        payload={
            "decision": decision,
            "risk_score": final_score,
            "risk_tier": tier,
            "signal_types": [t for t, _ in pairs],
            "match_count": len(matches),
            "reasons": reasons,
        },
    )

    return ReportResponse(
        session_id=session_id,
        decision=decision,
        risk_score=final_score,
        risk_tier=tier,
        cluster_id=cluster_data["cluster_id"],
        cluster_size=len([n for n in cluster_data["nodes"] if n["type"] == "session"]),
        audit_entry_hash=audit_hash,
    )


@app.get("/sessions", response_model=List[SessionSummary])
def list_sessions(limit: int = 100, db: DbSession = Depends(get_db)):
    rows = (
        db.query(MeshSession)
        .order_by(MeshSession.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        SessionSummary(
            id=r.id,
            bank_id=r.bank_id,
            bank_name=r.bank_name,
            created_at=r.created_at,
            decision=r.decision,
            risk_score=r.risk_score,
            risk_tier=r.risk_tier,
            attack_tags=[t for t in (r.attack_tags or "").split(",") if t],
        )
        for r in rows
    ]


@app.get("/cluster/{session_id}", response_model=ClusterResponse)
def get_cluster(session_id: str, db: DbSession = Depends(get_db)):
    if not db.query(MeshSession).filter(MeshSession.id == session_id).first():
        raise HTTPException(status_code=404, detail="Unknown session id")
    data = cluster.build_cluster_for_session(db, session_id)
    return ClusterResponse(**data)


@app.get("/clusters/largest", response_model=ClusterResponse)
def largest_cluster(db: DbSession = Depends(get_db)):
    clusters = cluster.all_clusters(db)
    if not clusters:
        return ClusterResponse(
            cluster_id="C:empty", nodes=[], edges=[], risk_score=0, bank_count=0
        )
    largest = max(clusters, key=len)
    seed = next(iter(largest))
    return ClusterResponse(**cluster.build_cluster_for_session(db, seed))


@app.get("/stats", response_model=StatsResponse)
def stats(db: DbSession = Depends(get_db)):
    total = db.query(MeshSession).count()
    blocked = db.query(MeshSession).filter(MeshSession.decision.in_(["BLOCKED", "REJECTED"])).count()
    clear = db.query(MeshSession).filter(MeshSession.decision == "APPROVED").count()
    cutoff = datetime.utcnow() - timedelta(hours=1)
    recent = db.query(MeshSession).filter(MeshSession.created_at >= cutoff).count()

    clusters = cluster.all_clusters(db)
    cluster_count = sum(1 for c in clusters if len(c) > 1)
    largest = max((len(c) for c in clusters), default=0)
    audit_count = db.query(AuditEntry).count()

    return StatsResponse(
        total_sessions=total,
        total_blocked=blocked,
        total_clear=clear,
        sessions_last_hour=recent,
        cluster_count=cluster_count,
        largest_cluster_size=largest,
        audit_entries=audit_count,
    )


@app.get("/audit/log", response_model=List[AuditEntrySchema])
def audit_log(limit: int = 50, db: DbSession = Depends(get_db)):
    rows = db.query(AuditEntry).order_by(AuditEntry.sequence.desc()).limit(limit).all()
    return [
        AuditEntrySchema(
            sequence=e.sequence,
            timestamp=e.timestamp,
            action=e.action,
            bank_id=e.bank_id,
            session_id=e.session_id,
            prev_hash=e.prev_hash,
            entry_hash=e.entry_hash,
        )
        for e in rows
    ]


@app.get("/audit/verify", response_model=AuditVerifyResponse)
def audit_verify(db: DbSession = Depends(get_db)):
    return AuditVerifyResponse(**audit.verify_chain(db))


# ────────────── TrustID Wallet / Credential API ──────────────


@app.post("/credentials/issue", response_model=IssueResponse)
def issue_credential(req: IssueRequest, db: DbSession = Depends(get_db)):
    """Issuer Bank issues a Verifiable Credential after a successful KYC.

    Document protection: the credential body contains only commitments (no
    plaintext name/DOB). The plaintext + salts are returned to the wallet
    once and are NEVER stored in the mesh.
    """
    fields = credentials.build_subject_fields(
        holder_did=req.holder_did,
        full_name=req.full_name,
        dob=req.dob,
        age=req.age,
        pan_verified=req.pan_verified,
        aadhaar_verified=req.aadhaar_verified,
        biometric_bound=req.biometric_bound,
        risk_tier=req.risk_tier,
        kyc_level=req.kyc_level,
    )
    vc, wallet_secret = credentials.issue_credential(
        bank_id=req.bank_id,
        bank_name=req.bank_name,
        holder_did=req.holder_did,
        fields=fields,
    )

    body_hash = hashlib_sha256(credentials.canonical_json(vc))

    record = Credential(
        id=vc["id"],
        issuer_bank_id=req.bank_id,
        issuer_did=vc["issuer"]["id"],
        holder_did=req.holder_did,
        issued_at=datetime.utcnow(),
        expires_at=datetime.fromisoformat(vc["expirationDate"].rstrip("Z")),
        status="ACTIVE",
        body_hash=body_hash,
    )
    db.add(record)
    db.commit()

    audit_hash = audit.append(
        db,
        action="ISSUE_VC",
        bank_id=req.bank_id,
        session_id=req.session_id,
        payload={
            "vc_id": vc["id"],
            "issuer_did": vc["issuer"]["id"],
            "holder_did": req.holder_did,
            "expires_at": vc["expirationDate"],
            "body_hash": body_hash,
        },
    )

    return IssueResponse(vc=vc, wallet_secret=wallet_secret, audit_entry_hash=audit_hash)


@app.get("/credentials/{vc_id}/status", response_model=CredentialStatus)
def credential_status(vc_id: str, db: DbSession = Depends(get_db)):
    rec = db.query(Credential).filter(Credential.id == vc_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Unknown credential id")
    return CredentialStatus(
        vc_id=rec.id,
        issuer_did=rec.issuer_did,
        holder_did=rec.holder_did,
        issued_at=rec.issued_at,
        expires_at=rec.expires_at,
        status=rec.status,
        revoked_at=rec.revoked_at,
        revoked_reason=rec.revoked_reason,
    )


@app.post("/credentials/revoke", response_model=RevokeResponse)
def revoke_credential(req: RevokeRequest, db: DbSession = Depends(get_db)):
    rec = db.query(Credential).filter(Credential.id == req.vc_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Unknown credential id")
    if rec.status == "REVOKED":
        return RevokeResponse(
            vc_id=rec.id, status=rec.status, revoked_at=rec.revoked_at, audit_entry_hash=""
        )
    rec.status = "REVOKED"
    rec.revoked_at = datetime.utcnow()
    rec.revoked_reason = req.reason or ("by_holder" if req.by_holder else "by_issuer")
    db.commit()

    audit_hash = audit.append(
        db,
        action="REVOKE_VC",
        bank_id=rec.issuer_bank_id,
        session_id=None,
        payload={
            "vc_id": rec.id,
            "by_holder": req.by_holder,
            "reason": rec.revoked_reason,
            "revoked_at": rec.revoked_at.isoformat(),
        },
    )
    return RevokeResponse(
        vc_id=rec.id, status=rec.status, revoked_at=rec.revoked_at, audit_entry_hash=audit_hash
    )


@app.get("/issuer/{bank_id}", response_model=IssuerKey)
def issuer_key(bank_id: str):
    did, pub = credentials.issuer_public_key(bank_id)
    return IssuerKey(bank_id=bank_id, did=did, public_key_b64=pub)


@app.post("/presentations/verify", response_model=PresentationVerifyResponse)
def verify_presentation(req: PresentationVerifyRequest, db: DbSession = Depends(get_db)):
    """Verifier Bank submits a wallet-built presentation for verification.

    Performs cryptographic checks (signature, commitments, expiry, nonce,
    verifier DID) PLUS a live revocation check against the mesh registry,
    PLUS anti-replay: the (vc_id, verifier_did, nonce) tuple must be fresh.
    """
    result = credentials.verify_presentation(
        req.presentation,
        expected_nonce=req.expected_nonce,
        expected_verifier_did=req.expected_verifier_did,
        required_predicates=req.required_predicates,
    )

    revocation_status = "UNKNOWN"
    vc_id = result.get("vc_id")
    if vc_id:
        rec = db.query(Credential).filter(Credential.id == vc_id).first()
        revocation_status = rec.status if rec else "UNKNOWN"
        if rec is None or rec.status != "ACTIVE":
            result["ok"] = False
            result["checks"]["revocation"] = False
        else:
            result["checks"]["revocation"] = True
    else:
        result["checks"]["revocation"] = False

    replay_ok = True
    if vc_id:
        existing = (
            db.query(UsedNonce)
            .filter(
                UsedNonce.vc_id == vc_id,
                UsedNonce.verifier_did == req.expected_verifier_did,
                UsedNonce.nonce == req.expected_nonce,
            )
            .first()
        )
        if existing:
            replay_ok = False
            result["ok"] = False
            result["checks"]["replay"] = False
        else:
            result["checks"]["replay"] = True

    if result["ok"]:
        db.add(
            UsedNonce(
                vc_id=vc_id,
                verifier_did=req.expected_verifier_did,
                nonce=req.expected_nonce,
            )
        )
        holder_did = req.presentation.get("holder", "")
        db.add(
            ConsentEvent(
                vc_id=vc_id,
                holder_did=holder_did,
                verifier_bank_id=req.verifier_bank_id,
                verifier_did=req.expected_verifier_did,
                disclosed_fields=",".join(result.get("disclosed_fields", [])),
                predicates=",".join(req.required_predicates),
                outcome="ACCEPTED",
            )
        )
        db.commit()

    audit_hash = audit.append(
        db,
        action="VERIFY_VC",
        bank_id=req.verifier_bank_id,
        session_id=None,
        payload={
            "vc_id": vc_id,
            "verifier_did": req.expected_verifier_did,
            "ok": result["ok"],
            "checks": result["checks"],
            "disclosed_fields": result.get("disclosed_fields", []),
        },
    )

    reason = None
    if not result["ok"]:
        failed = [k for k, v in result["checks"].items() if v is False]
        reason = "Failed checks: " + ", ".join(failed) if failed else "Verification failed"

    return PresentationVerifyResponse(
        ok=result["ok"],
        checks=result["checks"],
        vc_id=vc_id,
        issuer=result.get("issuer"),
        revocation_status=revocation_status,
        disclosed_fields=result.get("disclosed_fields", []),
        audit_entry_hash=audit_hash,
        reason=reason,
    )


@app.get("/credentials/{vc_id}/consent-history", response_model=List[ConsentEventSchema])
def consent_history(vc_id: str, db: DbSession = Depends(get_db)):
    rows = (
        db.query(ConsentEvent)
        .filter(ConsentEvent.vc_id == vc_id)
        .order_by(ConsentEvent.timestamp.desc())
        .limit(50)
        .all()
    )
    return [
        ConsentEventSchema(
            timestamp=r.timestamp,
            verifier_bank_id=r.verifier_bank_id,
            verifier_did=r.verifier_did,
            disclosed_fields=[f for f in (r.disclosed_fields or "").split(",") if f],
            predicates=[p for p in (r.predicates or "").split(",") if p],
            outcome=r.outcome,
        )
        for r in rows
    ]


@app.post("/admin/reset")
def admin_reset(db: DbSession = Depends(get_db)):
    """Wipe the mesh — used between demo runs only."""
    db.query(Signal).delete()
    db.query(MeshSession).delete()
    db.query(AuditEntry).delete()
    db.query(ConsentEvent).delete()
    db.query(UsedNonce).delete()
    db.query(Credential).delete()
    db.commit()
    return {"ok": True, "message": "Mesh wiped clean."}
