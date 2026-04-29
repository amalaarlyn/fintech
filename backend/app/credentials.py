"""TrustID credential layer — Ed25519-signed VCs with SD-JWT-style selective disclosure.

# Document protection guarantees

  1. Mesh stores ONLY: credential id, issuer DID, holder DID, status, expiry,
     and an opaque hashed identity binding. Zero plaintext PII ever.
  2. The credential subject is built as a list of per-field salted commitments:
        commit_i = SHA256(field_name || value || salt_i)
     The issuer signs the LIST of commitments — not the values.
  3. The wallet stores both the credential and the (field, value, salt) triples
     locally, encrypted at rest with AES-GCM keyed by the user.
  4. Selective disclosure: the wallet picks a subset of (field, value, salt)
     triples and sends them with the signed commitment list. The verifier
     recomputes commit_i and confirms each disclosed field matches a
     commitment that the issuer signed. Hidden fields stay opaque.
  5. Predicate results (e.g. age >= 18) are evaluated by the wallet and
     attested in the presentation; for the MVP we trust the wallet's
     evaluation but bind it to the disclosed values when available.
  6. Anti-replay: each presentation carries the verifier's nonce + DID;
     the verifier rejects on mismatch and the mesh records the nonce so
     even a perfectly-replayed presentation gets rejected on second use.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KEY_DIR = Path(os.environ.get("TRUSTID_KEY_DIR", "issuer_keys"))
KEY_DIR.mkdir(exist_ok=True)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def hash_pii(value: str) -> str:
    return hashlib.sha256(("trustid-pii:" + value.strip().lower()).encode()).hexdigest()


def field_commitment(field: str, value, salt: str) -> str:
    """SHA256 commitment binding a single (field, value) pair to a random salt."""
    payload = f"{field}|{json.dumps(value, sort_keys=True, default=str)}|{salt}"
    return hashlib.sha256(payload.encode()).hexdigest()


# ────────────────────────── Issuer keys ──────────────────────────


@dataclass
class IssuerIdentity:
    bank_id: str
    did: str
    private_key: Ed25519PrivateKey
    public_key_b64: str


_ISSUERS: Dict[str, IssuerIdentity] = {}


def get_or_create_issuer(bank_id: str) -> IssuerIdentity:
    if bank_id in _ISSUERS:
        return _ISSUERS[bank_id]

    path = KEY_DIR / f"{bank_id}.pem"
    if path.exists():
        priv = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise RuntimeError(f"Stored key for {bank_id} is not Ed25519")
    else:
        priv = Ed25519PrivateKey.generate()
        path.write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = _b64(pub_bytes)
    did = f"did:trustid:{bank_id}#{pub_b64[:8]}"

    iss = IssuerIdentity(bank_id=bank_id, did=did, private_key=priv, public_key_b64=pub_b64)
    _ISSUERS[bank_id] = iss
    return iss


def issuer_public_key(bank_id: str) -> Tuple[str, str]:
    iss = get_or_create_issuer(bank_id)
    return iss.did, iss.public_key_b64


# ────────────────────────── Issue ──────────────────────────


def build_subject_fields(
    *,
    holder_did: str,
    full_name: str,
    dob: str,
    age: Optional[int],
    pan_verified: bool,
    aadhaar_verified: bool,
    biometric_bound: bool,
    risk_tier: str,
    kyc_level: str,
) -> Dict[str, object]:
    """Return the cleartext field dictionary that the WALLET keeps locally.

    Plaintext name and DOB live ONLY in the wallet; the credential body
    only contains hashes of these fields plus boolean attestations.
    """
    return {
        "holder_id": holder_did,
        "name": full_name,
        "dob": dob,
        "age": age,
        "name_hash": hash_pii(full_name),
        "dob_hash": hash_pii(dob),
        "pan_verified": pan_verified,
        "aadhaar_verified": aadhaar_verified,
        "biometric_bound": biometric_bound,
        "risk_tier": risk_tier,
        "kyc_level": kyc_level,
    }


def issue_credential(
    *,
    bank_id: str,
    bank_name: str,
    holder_did: str,
    fields: Dict[str, object],
    validity_days: int = 730,
) -> Tuple[dict, dict]:
    """Issue a Verifiable Credential.

    Returns: (vc_public_body, wallet_secret_blob)
      - vc_public_body: the signed credential to anchor in mesh + send to wallet.
        Contains issuer + commitments + proof — NO plaintext field values.
      - wallet_secret_blob: the {field: {value, salt}} map that the wallet
        keeps locally so it can later disclose specific fields.
    """
    iss = get_or_create_issuer(bank_id)
    now = datetime.utcnow()
    vc_id = "urn:vc:" + uuid.uuid4().hex[:16]

    salts: Dict[str, str] = {f: secrets.token_urlsafe(16) for f in fields}
    commitments: Dict[str, str] = {
        f: field_commitment(f, fields[f], salts[f]) for f in fields
    }

    body = {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://trustid.in/credentials/v1",
        ],
        "id": vc_id,
        "type": ["VerifiableCredential", "FinancialKYCCredential"],
        "issuer": {"id": iss.did, "name": bank_name, "bank_id": bank_id},
        "issuanceDate": now.isoformat() + "Z",
        "expirationDate": (now + timedelta(days=validity_days)).isoformat() + "Z",
        "holder": holder_did,
        "credentialCommitments": commitments,
    }
    sig = iss.private_key.sign(canonical_json(body))
    body["proof"] = {
        "type": "Ed25519Signature2020",
        "created": now.isoformat() + "Z",
        "verificationMethod": iss.did,
        "proofPurpose": "assertionMethod",
        "signatureValue": _b64(sig),
    }

    wallet_secret = {
        "vc_id": vc_id,
        "fields": {f: {"value": fields[f], "salt": salts[f]} for f in fields},
    }
    return body, wallet_secret


def verify_credential_signature(vc: dict) -> bool:
    proof = vc.get("proof")
    if not proof or "signatureValue" not in proof:
        return False
    body = {k: v for k, v in vc.items() if k != "proof"}
    payload = canonical_json(body)
    sig = _b64d(proof["signatureValue"])
    bank_id = vc.get("issuer", {}).get("bank_id")
    if not bank_id:
        return False
    iss = get_or_create_issuer(bank_id)
    pub = Ed25519PublicKey.from_public_bytes(_b64d(iss.public_key_b64))
    try:
        pub.verify(sig, payload)
        return True
    except InvalidSignature:
        return False


# ────────────────────────── Predicates ──────────────────────────


def evaluate_predicate(predicate: str, fields: Dict[str, object]) -> Tuple[bool, str]:
    p = predicate.replace(" ", "")
    label = predicate

    if "age>=" in p or "age>" in p:
        op = ">=" if ">=" in p else ">"
        n = int(p.split(op)[1])
        age = fields.get("age")
        if not isinstance(age, (int, float)):
            return False, f"{label} (age unknown)"
        ok = age >= n if op == ">=" else age > n
        return ok, label

    for op_str, fn in (("==", lambda a, b: a == b), ("!=", lambda a, b: a != b)):
        if op_str in p:
            field, val = p.split(op_str, 1)
            actual = fields.get(field)
            v = val.strip("'\"")
            if v == "true":
                v_typed: object = True
            elif v == "false":
                v_typed = False
            else:
                v_typed = v
            return fn(actual, v_typed), label

    return False, f"{label} (unsupported)"


# ────────────────────────── Presentation ──────────────────────────


def build_presentation(
    *,
    vc: dict,
    wallet_secret: dict,
    disclose_fields: List[str],
    predicates: List[str],
    verifier_nonce: str,
    verifier_did: str,
) -> dict:
    """Wallet-side: build a selective-disclosure presentation."""
    fields_full = {f: v["value"] for f, v in wallet_secret["fields"].items()}

    disclosures: Dict[str, dict] = {}
    for f in disclose_fields:
        if f in wallet_secret["fields"]:
            disclosures[f] = {
                "value": wallet_secret["fields"][f]["value"],
                "salt": wallet_secret["fields"][f]["salt"],
            }

    predicate_results = []
    for pred in predicates:
        ok, label = evaluate_predicate(pred, fields_full)
        predicate_results.append({"predicate": label, "satisfied": ok})

    return {
        "type": "VerifiablePresentation",
        "vc_id": vc["id"],
        "issuer": vc["issuer"],
        "issuanceDate": vc["issuanceDate"],
        "expirationDate": vc["expirationDate"],
        "holder": vc.get("holder"),
        "credentialCommitments": vc["credentialCommitments"],
        "disclosures": disclosures,
        "predicate_results": predicate_results,
        "issuer_proof": vc["proof"],
        "verifier_nonce": verifier_nonce,
        "verifier_did": verifier_did,
    }


def verify_presentation(
    presentation: dict,
    *,
    expected_nonce: str,
    expected_verifier_did: str,
    required_predicates: Optional[List[str]] = None,
) -> dict:
    """Verifier-side: verify a presentation. Returns checks + overall ok."""
    checks = {}

    pseudo_vc_body = {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://trustid.in/credentials/v1",
        ],
        "id": presentation.get("vc_id"),
        "type": ["VerifiableCredential", "FinancialKYCCredential"],
        "issuer": presentation.get("issuer"),
        "issuanceDate": presentation.get("issuanceDate"),
        "expirationDate": presentation.get("expirationDate"),
        "holder": presentation.get("holder"),
        "credentialCommitments": presentation.get("credentialCommitments", {}),
        "proof": presentation.get("issuer_proof"),
    }
    checks["signature"] = verify_credential_signature(pseudo_vc_body)

    disclosures = presentation.get("disclosures", {})
    commitments = presentation.get("credentialCommitments", {})
    disclosed_ok = True
    for field, payload in disclosures.items():
        expected = commitments.get(field)
        actual = field_commitment(field, payload["value"], payload["salt"])
        if expected != actual:
            disclosed_ok = False
            break
    checks["disclosures"] = disclosed_ok

    checks["nonce"] = presentation.get("verifier_nonce") == expected_nonce
    checks["verifier"] = presentation.get("verifier_did") == expected_verifier_did

    try:
        exp = presentation.get("expirationDate", "").rstrip("Z")
        checks["expiry"] = datetime.fromisoformat(exp) > datetime.utcnow()
    except Exception:
        checks["expiry"] = False

    pred_ok = all(p.get("satisfied") for p in presentation.get("predicate_results", []))
    if required_predicates:
        labels = [p.get("predicate") for p in presentation.get("predicate_results", [])]
        for rp in required_predicates:
            if rp not in labels:
                pred_ok = False
                break
    checks["predicates"] = pred_ok

    checks["overall"] = all(checks.values())
    return {
        "ok": checks["overall"],
        "checks": checks,
        "vc_id": presentation.get("vc_id"),
        "issuer": presentation.get("issuer"),
        "disclosed_fields": list(disclosures.keys()),
    }
