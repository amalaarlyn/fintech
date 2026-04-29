"""Tamper-evident SHA256 hash chain over every mesh action.

Each entry stores the SHA256 of (canonical record JSON + previous entry hash).
Modifying any historical entry breaks the chain at that point and is detected
by `verify_chain()`.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Dict, Optional

from sqlalchemy.orm import Session as DbSession

from .models import AuditEntry

GENESIS_HASH = "0" * 64


def _canonical(record: Dict) -> str:
    return json.dumps(record, sort_keys=True, default=str, separators=(",", ":"))


def _compute_hash(record: Dict, prev_hash: str) -> str:
    return hashlib.sha256((_canonical(record) + prev_hash).encode("utf-8")).hexdigest()


def _last_hash(db: DbSession) -> str:
    last = db.query(AuditEntry).order_by(AuditEntry.sequence.desc()).first()
    return last.entry_hash if last else GENESIS_HASH


def append(
    db: DbSession,
    *,
    action: str,
    bank_id: str,
    session_id: Optional[str],
    payload: Dict,
) -> str:
    """Append a tamper-evident audit entry. Returns the new entry_hash."""
    prev_hash = _last_hash(db)
    timestamp = datetime.utcnow()
    record = {
        "action": action,
        "bank_id": bank_id,
        "session_id": session_id,
        "payload": payload,
        "timestamp": timestamp.isoformat(),
        "prev_hash": prev_hash,
    }
    entry_hash = _compute_hash(record, prev_hash)

    entry = AuditEntry(
        timestamp=timestamp,
        action=action,
        session_id=session_id,
        bank_id=bank_id,
        payload=_canonical(payload),
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.commit()
    return entry_hash


def verify_chain(db: DbSession) -> Dict:
    """Walk the entire chain and verify every link."""
    entries = db.query(AuditEntry).order_by(AuditEntry.sequence.asc()).all()
    if not entries:
        return {
            "valid": True,
            "entries": 0,
            "latest_hash": GENESIS_HASH,
            "tampered_at": None,
            "message": "Chain is empty.",
        }

    expected_prev = GENESIS_HASH
    for e in entries:
        record = {
            "action": e.action,
            "bank_id": e.bank_id,
            "session_id": e.session_id,
            "payload": json.loads(e.payload),
            "timestamp": e.timestamp.isoformat(),
            "prev_hash": e.prev_hash,
        }
        expected_hash = _compute_hash(record, expected_prev)
        if e.prev_hash != expected_prev or e.entry_hash != expected_hash:
            return {
                "valid": False,
                "entries": len(entries),
                "latest_hash": entries[-1].entry_hash,
                "tampered_at": e.sequence,
                "message": f"Chain broken at sequence {e.sequence}.",
            }
        expected_prev = e.entry_hash

    return {
        "valid": True,
        "entries": len(entries),
        "latest_hash": entries[-1].entry_hash,
        "tampered_at": None,
        "message": f"Audit chain verified — {len(entries)} entries, zero tampering.",
    }
