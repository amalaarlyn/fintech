"""Cluster engine: maintains a graph linking sessions through shared signals.

Two sessions belong to the same cluster if they share *any* privacy-preserving
signal hash (device, ip_subnet, face_lsh, pan, ua). Clusters are derived on-the-fly
from the signal index — no separate edge table required.
"""
from __future__ import annotations

import hashlib
from typing import Dict, List, Set, Tuple

from sqlalchemy.orm import Session as DbSession

from .models import Session, Signal


def find_matching_sessions(
    db: DbSession,
    signal_pairs: List[Tuple[str, str]],
    *,
    exclude_session_id: str | None = None,
) -> Dict[str, Dict]:
    """For a list of (signal_type, signal_hash) pairs, return matching prior sessions.

    Result: { session_id: { "matched_signals": [types], "session": Session } }
    """
    if not signal_pairs:
        return {}

    matches: Dict[str, Dict] = {}
    for sig_type, sig_hash in signal_pairs:
        if not sig_hash:
            continue
        rows = (
            db.query(Signal, Session)
            .join(Session, Signal.session_id == Session.id)
            .filter(Signal.signal_type == sig_type, Signal.signal_hash == sig_hash)
            .all()
        )
        for sig, sess in rows:
            if exclude_session_id and sess.id == exclude_session_id:
                continue
            entry = matches.setdefault(
                sess.id,
                {"session": sess, "matched_signals": set()},
            )
            entry["matched_signals"].add(sig_type)

    for entry in matches.values():
        entry["matched_signals"] = sorted(entry["matched_signals"])
    return matches


def build_cluster_for_session(db: DbSession, session_id: str) -> Dict:
    """Walk the graph from one session through all shared signals.

    Returns nodes (sessions + signals) and edges (session—signal).
    """
    seen_sessions: Set[str] = set()
    seen_signals: Set[Tuple[str, str]] = set()
    edges: List[Tuple[str, Tuple[str, str], str]] = []
    queue: List[str] = [session_id]

    while queue:
        sid = queue.pop()
        if sid in seen_sessions:
            continue
        seen_sessions.add(sid)
        sigs = db.query(Signal).filter(Signal.session_id == sid).all()
        for sig in sigs:
            key = (sig.signal_type, sig.signal_hash)
            edges.append((sid, key, sig.signal_type))
            if key in seen_signals:
                continue
            seen_signals.add(key)
            other_rows = (
                db.query(Signal)
                .filter(Signal.signal_type == sig.signal_type)
                .filter(Signal.signal_hash == sig.signal_hash)
                .all()
            )
            for o in other_rows:
                if o.session_id not in seen_sessions:
                    queue.append(o.session_id)

    sessions = db.query(Session).filter(Session.id.in_(list(seen_sessions))).all()
    by_id = {s.id: s for s in sessions}

    nodes: List[Dict] = []
    for sid in seen_sessions:
        s = by_id.get(sid)
        if not s:
            continue
        nodes.append(
            {
                "id": f"S:{sid}",
                "type": "session",
                "label": f"{s.bank_name} • {s.decision}",
                "bank_id": s.bank_id,
                "risk_tier": s.risk_tier,
            }
        )
    for sig_type, sig_hash in seen_signals:
        nodes.append(
            {
                "id": f"X:{sig_type}:{sig_hash[:8]}",
                "type": "signal",
                "label": _signal_label(sig_type),
                "signal_type": sig_type,
            }
        )

    edge_dicts: List[Dict] = []
    for sid, (sig_type, sig_hash), via in edges:
        edge_dicts.append(
            {
                "source": f"S:{sid}",
                "target": f"X:{sig_type}:{sig_hash[:8]}",
                "via_signal_type": via,
            }
        )

    cluster_id = _cluster_id(seen_sessions)
    bank_ids = {by_id[sid].bank_id for sid in seen_sessions if sid in by_id}
    risk_score = _cluster_risk(by_id.values())
    return {
        "cluster_id": cluster_id,
        "nodes": nodes,
        "edges": edge_dicts,
        "risk_score": risk_score,
        "bank_count": len(bank_ids),
    }


def all_clusters(db: DbSession) -> List[Set[str]]:
    """Return every connected-component cluster as a set of session ids."""
    all_sessions = {s.id for s in db.query(Session).all()}
    seen: Set[str] = set()
    clusters: List[Set[str]] = []

    while all_sessions - seen:
        start = next(iter(all_sessions - seen))
        comp_data = build_cluster_for_session(db, start)
        comp_ids = {n["id"][2:] for n in comp_data["nodes"] if n["type"] == "session"}
        clusters.append(comp_ids)
        seen |= comp_ids
    return clusters


def _signal_label(sig_type: str) -> str:
    return {
        "device": "Device fingerprint",
        "ip_subnet": "IP /24 subnet",
        "face_lsh": "Face embedding (LSH)",
        "pan": "PAN hash",
        "ua": "User-agent",
    }.get(sig_type, sig_type)


def _cluster_id(session_ids: Set[str]) -> str:
    canonical = ",".join(sorted(session_ids))
    return "C:" + hashlib.sha256(canonical.encode()).hexdigest()[:12]


def _cluster_risk(sessions) -> int:
    sessions = list(sessions)
    if not sessions:
        return 0
    blocked = sum(1 for s in sessions if s.decision in ("BLOCKED", "REJECTED"))
    avg = sum(s.risk_score for s in sessions) / len(sessions)
    bank_diversity_penalty = min(20, 5 * len({s.bank_id for s in sessions}))
    return min(100, int(avg) + 10 * blocked + bank_diversity_penalty)
