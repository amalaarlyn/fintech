"""Risk engine: combines local ShieldKYC signals with mesh-level cluster signals."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .schemas import LocalShieldSignals, SignalBundle


def signal_pairs(signals: SignalBundle) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    if signals.device:
        pairs.append(("device", signals.device))
    if signals.ip_subnet:
        pairs.append(("ip_subnet", signals.ip_subnet))
    if signals.face_lsh:
        pairs.append(("face_lsh", signals.face_lsh))
    if signals.pan:
        pairs.append(("pan", signals.pan))
    if signals.ua:
        pairs.append(("ua", signals.ua))
    return pairs


def score_local(local: LocalShieldSignals) -> Tuple[int, List[str]]:
    """Score the session based on the bank's *local* ShieldKYC observations only."""
    score = 0
    reasons: List[str] = []

    if local.deepfake_score >= 0.85:
        score += 60
        reasons.append(f"Deepfake confidence {local.deepfake_score:.2f}")
    elif local.deepfake_score >= 0.5:
        score += 30
        reasons.append(f"Elevated deepfake score {local.deepfake_score:.2f}")

    if local.liveness_score < 0.4:
        score += 35
        reasons.append(f"Failed liveness ({local.liveness_score:.2f})")
    elif local.liveness_score < 0.7:
        score += 15
        reasons.append(f"Weak liveness ({local.liveness_score:.2f})")

    if local.virtual_camera_detected:
        score += 50
        reasons.append("Virtual camera / injection detected")

    if local.emulator_detected:
        score += 35
        reasons.append("Emulated browser environment")

    if local.headless_browser:
        score += 25
        reasons.append("Headless browser detected")

    for tag in local.attack_tags:
        if tag and tag not in reasons:
            reasons.append(tag)

    return min(score, 100), reasons


def score_with_mesh(
    local_score: int,
    local_reasons: List[str],
    matches: Dict,
) -> Tuple[int, List[str]]:
    """Combine local score with mesh-cluster matches from other banks."""
    score = local_score
    reasons = list(local_reasons)

    if not matches:
        return score, reasons

    other_banks = {m["session"].bank_id for m in matches.values()}
    bad_priors = sum(
        1 for m in matches.values() if m["session"].decision in ("BLOCKED", "REJECTED")
    )
    high_risk_priors = sum(
        1 for m in matches.values() if m["session"].risk_score >= 70
    )

    if bad_priors:
        bonus = min(60, 25 + 10 * bad_priors)
        score += bonus
        reasons.append(
            f"Cluster match: {bad_priors} prior fraud session(s) at "
            f"{len(other_banks)} bank(s)"
        )
    elif high_risk_priors:
        score += min(40, 15 + 8 * high_risk_priors)
        reasons.append(f"Cluster match with {high_risk_priors} high-risk session(s)")

    if len(other_banks) >= 2:
        score += 15
        reasons.append(f"Signature seen across {len(other_banks)} institutions")

    matched_signal_types = set()
    for m in matches.values():
        matched_signal_types.update(m["matched_signals"])
    if "face_lsh" in matched_signal_types:
        score += 15
        reasons.append("Same face embedding seen previously")
    if "device" in matched_signal_types and "pan" not in matched_signal_types:
        score += 10
        reasons.append("Same device, different identity")

    return min(score, 100), reasons


def tier_for(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def decision_for(tier: str) -> str:
    return {"CRITICAL": "BLOCK", "HIGH": "BLOCK", "MEDIUM": "REVIEW", "LOW": "CLEAR"}[tier]
