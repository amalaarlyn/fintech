"""End-to-end wallet/credential test:

  1. Bank A reports a clean Priya KYC -> mesh APPROVED.
  2. Bank A issues a TrustID credential for Priya -> wallet receives signed VC + secrets.
  3. Bank B sends a presentation request: discloses {pan_verified, kyc_level};
     predicates: age >= 18, risk_tier != HIGH.
  4. Wallet builds a presentation with ONLY the requested fields disclosed.
  5. Bank B submits to /presentations/verify -> ok=true, all checks pass.
  6. Replay attempt -> rejected (replay check fails).
  7. Tamper attempt: mutate a disclosed value -> rejected (disclosures fail).
  8. Revoke credential -> next verification rejected (revocation fails).
"""
from __future__ import annotations

import copy
import json
import sys
import urllib.request
import urllib.error

BASE = "http://localhost:8000"


def post(path, payload):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def get(path):
    with urllib.request.urlopen(BASE + path) as resp:
        return json.loads(resp.read())


def main():
    post("/admin/reset", {})

    _, report = post(
        "/report",
        {
            "bank_id": "trustbank",
            "bank_name": "TrustBank",
            "signals": {"device": "d1", "ip_subnet": "ip1", "face_lsh": "f-priya", "pan": "p1", "ua": "u1"},
            "local": {
                "deepfake_score": 0.04,
                "liveness_score": 0.95,
                "virtual_camera_detected": False,
                "emulator_detected": False,
                "headless_browser": False,
                "attack_tags": [],
            },
            "final_decision": "APPROVED",
        },
    )
    print(f"[1] Mesh report (Priya at TrustBank): tier={report['risk_tier']}")
    assert report["risk_tier"] == "LOW"
    session_id = report["session_id"]

    holder_did = "did:key:priya-demo-pubkey-001"
    _, issued = post(
        "/credentials/issue",
        {
            "bank_id": "trustbank",
            "bank_name": "TrustBank",
            "holder_did": holder_did,
            "full_name": "Priya Sharma",
            "dob": "1991-04-12",
            "age": 34,
            "pan_verified": True,
            "aadhaar_verified": True,
            "biometric_bound": True,
            "risk_tier": "LOW",
            "kyc_level": "FULL",
            "session_id": session_id,
        },
    )
    vc = issued["vc"]
    wallet_secret = issued["wallet_secret"]
    print(f"[2] Credential issued: id={vc['id']} issuer={vc['issuer']['id']}")
    print(f"    Plaintext fields stored only in wallet: {sorted(wallet_secret['fields'].keys())}")
    print(f"    Body fields are commitments (no plaintext): {sorted(vc['credentialCommitments'].keys())}")

    assert "credentialCommitments" in vc
    vc_str = json.dumps(vc)
    assert "Priya Sharma" not in vc_str, "RAW NAME LEAKED INTO CREDENTIAL!"
    assert "1991-04-12" not in vc_str, "RAW DOB LEAKED INTO CREDENTIAL!"
    print("    GUARANTEE: no raw name/DOB plaintext anywhere in the credential body.")

    nonce = "demo-nonce-1234"
    verifier_did = "did:trustid:finnext"
    presentation = build_presentation_locally(
        vc=vc,
        wallet_secret=wallet_secret,
        disclose_fields=["pan_verified", "aadhaar_verified", "kyc_level", "risk_tier"],
        predicates=["age>=18", "risk_tier!=HIGH"],
        verifier_nonce=nonce,
        verifier_did=verifier_did,
    )
    print(f"[3] Wallet presentation built. disclosed_fields={list(presentation['disclosures'].keys())}")
    assert "name" not in presentation["disclosures"], "Name was leaked in presentation!"
    assert "dob" not in presentation["disclosures"], "DOB was leaked in presentation!"

    _, verify = post(
        "/presentations/verify",
        {
            "presentation": presentation,
            "expected_nonce": nonce,
            "expected_verifier_did": verifier_did,
            "verifier_bank_id": "finnext",
            "required_predicates": ["age>=18", "risk_tier!=HIGH"],
        },
    )
    print(f"[4] Verifier (FinNext) result: ok={verify['ok']} checks={verify['checks']}")
    assert verify["ok"] is True
    assert verify["revocation_status"] == "ACTIVE"

    _, replay = post(
        "/presentations/verify",
        {
            "presentation": presentation,
            "expected_nonce": nonce,
            "expected_verifier_did": verifier_did,
            "verifier_bank_id": "finnext",
            "required_predicates": ["age>=18", "risk_tier!=HIGH"],
        },
    )
    print(f"[5] Replay attempt: ok={replay['ok']} replay_check={replay['checks'].get('replay')}")
    assert replay["ok"] is False
    assert replay["checks"]["replay"] is False

    nonce2 = "demo-nonce-5678"
    p2 = build_presentation_locally(
        vc=vc,
        wallet_secret=wallet_secret,
        disclose_fields=["pan_verified", "kyc_level"],
        predicates=["age>=18"],
        verifier_nonce=nonce2,
        verifier_did=verifier_did,
    )
    p2["disclosures"]["kyc_level"]["value"] = "MINIMAL"
    _, tamper = post(
        "/presentations/verify",
        {
            "presentation": p2,
            "expected_nonce": nonce2,
            "expected_verifier_did": verifier_did,
            "verifier_bank_id": "finnext",
            "required_predicates": ["age>=18"],
        },
    )
    print(f"[6] Tampered disclosure: ok={tamper['ok']} disclosures_check={tamper['checks'].get('disclosures')}")
    assert tamper["ok"] is False
    assert tamper["checks"]["disclosures"] is False

    nonce3 = "demo-nonce-9999"
    p3 = build_presentation_locally(
        vc=vc,
        wallet_secret=wallet_secret,
        disclose_fields=["pan_verified", "kyc_level"],
        predicates=["age>=18"],
        verifier_nonce=nonce3,
        verifier_did=verifier_did,
    )
    post("/credentials/revoke", {"vc_id": vc["id"], "reason": "user-revoked", "by_holder": True})
    _, after_revoke = post(
        "/presentations/verify",
        {
            "presentation": p3,
            "expected_nonce": nonce3,
            "expected_verifier_did": verifier_did,
            "verifier_bank_id": "finnext",
            "required_predicates": ["age>=18"],
        },
    )
    print(f"[7] After revoke: ok={after_revoke['ok']} status={after_revoke['revocation_status']}")
    assert after_revoke["ok"] is False
    assert after_revoke["revocation_status"] == "REVOKED"

    print("\n=== WALLET / CREDENTIAL SMOKE TESTS PASSED ===")


def build_presentation_locally(*, vc, wallet_secret, disclose_fields, predicates, verifier_nonce, verifier_did):
    """Mirror what the browser wallet will do — wrapped here for test purposes."""
    fields_full = {f: v["value"] for f, v in wallet_secret["fields"].items()}

    def eval_pred(pred):
        p = pred.replace(" ", "")
        if "age>=" in p:
            n = int(p.split(">=")[1])
            return fields_full.get("age", -1) >= n
        if "age>" in p:
            n = int(p.split(">")[1])
            return fields_full.get("age", -1) > n
        if "==" in p:
            f, v = p.split("==", 1)
            return str(fields_full.get(f)) == v
        if "!=" in p:
            f, v = p.split("!=", 1)
            return str(fields_full.get(f)) != v
        return False

    return {
        "type": "VerifiablePresentation",
        "vc_id": vc["id"],
        "issuer": vc["issuer"],
        "issuanceDate": vc["issuanceDate"],
        "expirationDate": vc["expirationDate"],
        "holder": vc.get("holder"),
        "credentialCommitments": vc["credentialCommitments"],
        "disclosures": {
            f: {"value": wallet_secret["fields"][f]["value"], "salt": wallet_secret["fields"][f]["salt"]}
            for f in disclose_fields
            if f in wallet_secret["fields"]
        },
        "predicate_results": [{"predicate": p, "satisfied": eval_pred(p)} for p in predicates],
        "issuer_proof": vc["proof"],
        "verifier_nonce": verifier_nonce,
        "verifier_did": verifier_did,
    }


if __name__ == "__main__":
    main()
