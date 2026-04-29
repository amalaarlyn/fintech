"""Smoke test: simulate the killer demo flow.

  1. Bank A reports a genuine clean session (Priya).
  2. Bank A reports a fraud session (Vikram, deepfake + virtual cam).
  3. Bank B precheck for the same fraudster (same device + face hash, new PAN).
     -> Mesh should return BLOCK with a CRITICAL match against Bank A's fraud session.
"""
from __future__ import annotations

import json
import sys

import urllib.request

BASE = "http://localhost:8000"


def post(path, payload):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def get(path):
    with urllib.request.urlopen(BASE + path) as resp:
        return json.loads(resp.read())


def main():
    post("/admin/reset", {})

    priya = {
        "bank_id": "trustbank",
        "bank_name": "TrustBank",
        "signals": {
            "device": "dev-priya-clean",
            "ip_subnet": "ip-clean-1",
            "face_lsh": "face-priya",
            "pan": "pan-priya",
            "ua": "ua-chrome-mac",
        },
        "local": {
            "deepfake_score": 0.04,
            "liveness_score": 0.96,
            "virtual_camera_detected": False,
            "emulator_detected": False,
            "headless_browser": False,
            "attack_tags": [],
        },
        "final_decision": "APPROVED",
    }
    r = post("/report", priya)
    assert r["risk_tier"] == "LOW", r
    print(f"[1] Priya at TrustBank: {r['risk_tier']} score={r['risk_score']}")

    vikram_a = {
        "bank_id": "trustbank",
        "bank_name": "TrustBank",
        "signals": {
            "device": "dev-vikram-evil",
            "ip_subnet": "ip-evil-9",
            "face_lsh": "face-vikram",
            "pan": "pan-vikram-1",
            "ua": "ua-headless-1",
        },
        "local": {
            "deepfake_score": 0.93,
            "liveness_score": 0.21,
            "virtual_camera_detected": True,
            "emulator_detected": False,
            "headless_browser": True,
            "attack_tags": ["DEEPFAKE", "VIRTUAL_CAMERA"],
        },
        "final_decision": "BLOCKED",
    }
    r = post("/report", vikram_a)
    assert r["risk_tier"] == "CRITICAL", r
    print(f"[2] Vikram at TrustBank: BLOCKED tier={r['risk_tier']} score={r['risk_score']}")
    bank_a_session = r["session_id"]

    vikram_b = {
        "bank_id": "finnext",
        "bank_name": "FinNext",
        "signals": {
            "device": "dev-vikram-evil",
            "ip_subnet": "ip-evil-9",
            "face_lsh": "face-vikram",
            "pan": "pan-vikram-2-different",
            "ua": "ua-headless-1",
        },
        "local": {
            "deepfake_score": 0.20,
            "liveness_score": 0.80,
            "virtual_camera_detected": False,
            "emulator_detected": False,
            "headless_browser": False,
            "attack_tags": [],
        },
    }
    r = post("/precheck", vikram_b)
    print(
        f"[3] Vikram precheck at FinNext: decision={r['decision']} "
        f"tier={r['risk_tier']} score={r['risk_score']} matches={len(r['matches'])}"
    )
    assert r["decision"] == "BLOCK", r
    assert len(r["matches"]) == 1
    m = r["matches"][0]
    assert m["bank_name"] == "TrustBank"
    assert "face_lsh" in m["matched_signals"]
    assert "device" in m["matched_signals"]
    print(f"    -> matched signals: {m['matched_signals']}")
    print(f"    -> reasons: {r['reasons']}")

    cluster = get(f"/cluster/{bank_a_session}")
    print(
        f"[4] Cluster size: {sum(1 for n in cluster['nodes'] if n['type']=='session')} "
        f"sessions, {sum(1 for n in cluster['nodes'] if n['type']=='signal')} signals, "
        f"banks={cluster['bank_count']}"
    )

    s = get("/stats")
    print(f"[5] Stats: {s}")

    v = get("/audit/verify")
    print(f"[6] Audit verify: valid={v['valid']} entries={v['entries']}")
    assert v["valid"] is True

    print("\n=== ALL SMOKE TESTS PASSED ===")


if __name__ == "__main__":
    main()
