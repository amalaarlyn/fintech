# TrustID — Basic Workflow of Each System and Each Feature

Companion to `WORKFLOWS.md`. This file is the **short, skimmable** version:
the basic step-by-step workflow of every system component, then the basic
step-by-step workflow of every user-facing feature.

---

## PART A — Workflow of Each System

### System 1 — ShieldKYC SDK (browser library inside every bank)

```
1. Bank loads ShieldKYC SDK in its onboarding page.
2. SDK collects browser/device data (UA, screen, GPU, timezone, hardware).
3. SDK enumerates connected cameras → flags virtual cameras (OBS, Snap,
   ManyCam, XSplit, DroidCam, EpocCam, etc.).
4. SDK runs liveness + deepfake heuristics on selfie/video frames.
5. SDK hashes everything with salted SHA256 → produces a SignalBundle:
       device, ip_subnet, face_lsh, pan, ua  (all 64-char hashes).
6. SDK returns SignalBundle + LocalShieldSignals (deepfake_score,
   liveness_score, virtual_camera_detected, emulator_detected,
   headless_browser, attack_tags) to the bank's frontend.
7. Bank ships these to the KYC Mesh via /precheck (and later /report).
8. Raw values (UA strings, device IDs, IP, face embeddings, PAN) NEVER
   leave the browser.
```

### System 2 — KYC Mesh (central FastAPI service)

```
A. /precheck (bank asks "should we start KYC?")
     1. Receive SignalBundle + LocalShieldSignals.
     2. Look up each (signal_type, hash) in the signal index.
     3. Find any prior session at any bank sharing >= 1 hash.
     4. risk = local_score + cross_bank_score.
     5. tier = LOW / MEDIUM / HIGH / CRITICAL.
     6. decision = CLEAR / REVIEW / BLOCK.
     7. Append PRECHECK to audit chain.
     8. Return decision + matched sessions + reasons.

B. /report (bank reports final outcome)
     1. Persist Session row.
     2. Persist 5 Signal rows (one per hash type).
     3. Append REPORT to audit chain.
     4. Return session_id, cluster_id, audit_entry_hash.

C. /credentials/issue (Issuer Bank issues VC after PASSED KYC)
     1. Verify issuer key.
     2. Build per-field salted commitments.
     3. Sign credential with issuer Ed25519 key.
     4. Store credential record (id, issuer, holder, status, expiry, hash).
     5. Append ISSUE_VC audit entry.
     6. Return signed VC + wallet_secret to wallet.

D. /presentations/verify (Verifier Bank gets a wallet presentation)
     1. Verify Ed25519 signature.
     2. Recompute each disclosed field's commitment.
     3. Check verifier nonce, verifier DID, expiry, predicates.
     4. Check revocation status in registry.
     5. Check (vc_id, verifier_did, nonce) is fresh (anti-replay).
     6. Append VERIFY_VC audit entry + ConsentEvent.
     7. Return ok + per-check breakdown.

E. /audit/verify (anyone can audit the chain)
     1. Walk every entry; recompute SHA256(record + prev_hash).
     2. If any hash mismatches, return tampered_at=<sequence>.
     3. Else return valid=true.
```

### System 3 — TrustID Wallet (browser, encrypted local store)

```
1. After Issuer Bank KYC, wallet receives:
       (a) signed VC body (commitments only),
       (b) wallet_secret = { field: {value, salt} } map.
2. Wallet encrypts wallet_secret with AES-GCM (key from user passphrase /
   device key) and stores in IndexedDB.
3. Wallet shows credential card in local UI.
4. On Verifier Bank's Presentation Request:
     a. Decrypt wallet_secret in memory.
     b. Show multilingual consent listing what is being disclosed.
     c. On approval, build selective-disclosure presentation:
          - only requested fields + their salts,
          - predicate results signed in,
          - issuer signature attached,
          - verifier nonce + verifier DID attached.
     d. Send to verifier; clear plaintext from memory.
5. Wallet shows consent history per credential (who used it, when).
6. "Revoke" → /credentials/revoke → mesh REVOKED → next verifier rejects.
```

### System 4 — Issuer Bank (FIRST bank doing full KYC)

```
1. User opens Issuer Bank app/web.
2. ShieldKYC SDK loads; computes signal bundle in browser.
3. POST /precheck → mesh returns CLEAR.
4. Bank fetches Aadhaar/PAN via DigiLocker (or Aadhaar OTP).
5. Bank runs Video KYC: live capture + face match + ID image.
6. ShieldKYC re-evaluates with selfie present.
7. POST /report APPROVED → mesh logs + chains.
8. POST /credentials/issue → signs VC, returns to wallet.
9. Bank discards documents and selfie; only attestations survive.
10. User sees: "TrustID issued — reusable at any partner bank."
```

### System 5 — Verifier Bank (any LATER bank reusing the credential)

```
1. User opens Verifier Bank app, taps "Verify with TrustID".
2. Bank generates Presentation Request:
       { required_fields, predicates, nonce, verifier_did }.
3. Bank sends request to wallet (QR / deep link / web).
4. Wallet shows multilingual consent → user approves.
5. Wallet returns selective-disclosure presentation.
6. POST /presentations/verify → all 8 checks pass.
7. Account opened in <10 s. NO documents uploaded.
8. ConsentEvent appears in user's wallet history.
```

---

## PART B — Workflow of Each Feature

### Feature 1 — Strong Reusable KYC Credential (no document re-upload)

```
ISSUANCE (one time, at Issuer Bank)
  1. User does full KYC at Issuer Bank (Video KYC + Aadhaar OTP + PAN).
  2. ShieldKYC + KYC Mesh confirm session is fraud-free.
  3. Issuer Bank issues a Verifiable Credential:
       - body contains commitments only,
       - signed with issuer Ed25519 key,
       - hash anchored in mesh registry.
  4. Wallet stores plaintext + salts encrypted in IndexedDB.
  5. Documents (Aadhaar/PAN/selfie) are discarded.

REUSE (every later bank)
  6. Verifier Bank sends Presentation Request (fields + predicates + nonce).
  7. Wallet shows consent: "Bank B will see X, Y, Z. NOT name, DOB, Aadhaar,
     PAN."
  8. User approves → wallet builds selective-disclosure presentation.
  9. Verifier Bank verifies signature + commitments + nonce + expiry +
     predicates + revocation + replay → all pass.
  10. KYC accepted. No documents, no video, no OTP.

REVOCATION
  11. User taps Revoke → mesh marks REVOKED → every future verification
      fails until a new credential is issued.
```

### Feature 2 — Video-KYC Fraud Detection (ShieldKYC + Mesh)

```
PRE-CAPTURE
  1. SDK enumerates cameras → virtual camera detected? → BLOCK locally.
  2. SDK detects headless / emulator → BLOCK locally.
  3. SDK builds signal bundle.
  4. Bank → /precheck → mesh checks cross-bank cluster:
       - same face at another bank? → BLOCK
       - same device, different identity? → BLOCK
       - else → CLEAR.

CAPTURE
  5. Frame-level deepfake scoring every Nth frame (browser ONNX model).
  6. Passive liveness (blink + head pose) → score in [0,1].
  7. Active liveness challenge if borderline.
  8. Face match: live frame vs ID-photo embedding.

POST-CAPTURE
  9. Local ShieldKYC final score = combination of above.
  10. Bank → /report with decision + signals.
  11. Mesh persists session + signals; future banks see this signature.
  12. If APPROVED → trigger Feature 1 issuance.
```

### Feature 3 — Mesh Network Linkage (cross-institution fraud graph)

```
LINKAGE
  1. Bank A reports a session with hashes {device=H1, face=H2, pan=H3,...}.
  2. Mesh stores 5 signal rows pointing to that session.
  3. Five minutes later, Bank B starts KYC. Same fraudster, new name + PAN,
     but same device + same face.
  4. Bank B → /precheck with hashes {device=H1, face=H2, pan=H3'(NEW),...}.
  5. Mesh signal index returns: H1 matches Bank A session, H2 matches it.
  6. Risk engine adds: prior fraud + face match + device-with-new-PAN +
     cross-bank signature → tier = HIGH → BLOCK.
  7. Bank B refuses to start the camera.

VISUALIZATION
  8. Console queries /clusters/largest or /cluster/{session_id}.
  9. Walks the session ↔ signal graph (BFS).
  10. Renders force-directed SVG: session nodes (coloured by bank) +
      signal nodes (chips by type) + edges labelled by signal type.
  11. Operator clicks any session → sees all linked banks + audit entries.

AUDIT
  12. Every PRECHECK / REPORT / ISSUE_VC / VERIFY_VC / REVOKE_VC = one
      chain entry: entry_hash = SHA256(record + prev_hash).
  13. /audit/verify walks the chain; reports tampered_at=<seq> on first
      mismatch.
```

### Feature 4 — Inclusion (low-bandwidth + low-literacy + USSD/IVR)

```
CHANNEL SELECTION
  1. App detects bandwidth + screen size + language.
  2. Picks one of four channels:
        Full PWA  → live Video KYC
        Lite PWA  → 3 photos instead of video
        OTP-only  → Aadhaar OTP only, no biometric capture
        USSD/IVR  → dial *357# on feature phone, voice-guided

LOW-BANDWIDTH (Lite PWA)
  3. PWA shell loads (60 KB gzipped).
  4. UI re-renders in user's language (i18next, 12 Indian languages).
  5. User takes 3 compressed WebP photos: front, left, right.
  6. Connection drops → BackgroundSync queues submission to IndexedDB.
  7. On reconnect → photos uploaded → server-side ShieldKYC runs
     liveness + face match → /precheck and /report identical to full
     path.

LOW-LITERACY (voice-first PWA)
  8. Every screen = 1 icon + 1 short sentence + a [▶ Listen] button (TTS).
  9. Aadhaar / PAN entered by speech → IndicASR / Bhashini API → text.
  10. Consent screen = green ✅ (what bank sees) + red ❌ (what it does NOT
      see) + voice explanation.
  11. Confirmation = animation + voice, no text-heavy screens.
  12. Same /precheck, /report, /credentials/issue underneath.

FEATURE-PHONE (USSD + IVR)
  13. User dials *357#.
  14. Menu: 1) New KYC  2) Status  3) Revoke  4) Re-KYC.
  15. New KYC: enter 12-digit Aadhaar by DTMF → SMS OTP → enter by DTMF.
  16. Server-side ShieldKYC runs telephony heuristics: IMSI hash, SIM age,
      OTP latency, dial pattern.
  17. Risk engine reweights signals because face_lsh is unavailable.
  18. SMS: "TrustID ID: TX-487. Banks using: 0."
  19. "Revoke" lets user revoke any credential by digit; mesh REVOKED
      status propagates instantly.

WHATSAPP
  20. User sends "Hi" to TrustID's WhatsApp number.
  21. Bot walks user through Aadhaar OTP + selfie capture inside the chat.
  22. Server-side ShieldKYC + KYC Mesh + credential issuance run identically.
  23. Credential delivered as JSON / PDF in chat; backed up to wallet on
      first device install.
```

---

## How systems and features connect

```
                       ┌──────────────────────────────────┐
                       │   Feature 4: Inclusion adapters  │
                       │  (PWA/Lite/USSD/IVR/WhatsApp)    │
                       └────────────────┬─────────────────┘
                                        │
                                        ▼
       ┌─────────────────────┐    ┌──────────────────┐    ┌──────────────────────┐
       │ System 4: Issuer    │───►│ System 1:        │◄───│ System 5: Verifier   │
       │ Bank                │    │ ShieldKYC SDK    │    │ Bank                 │
       └────────┬────────────┘    │ (browser/server) │    └────────┬─────────────┘
                │                 └────────┬─────────┘             │
       /report  │                          │ /precheck             │ /presentations
       /issue   │                          ▼                       │ /verify
                ▼                 ┌────────────────┐                ▼
                ┌────────────────►│  System 2:     │◄───────────────┘
                │                 │  KYC MESH      │
                │                 │  (FastAPI)     │
                │                 │  • risk        │
                │                 │  • cluster     │
                │                 │  • registry    │
                │                 │  • audit chain │
                │                 └────────┬───────┘
                │                          │
                ▼                          ▼
         ┌─────────────────┐        ┌────────────────┐
         │ System 3:       │        │  Mesh Ops      │
         │ TrustID Wallet  │        │  Console       │
         │ (browser, AES)  │        │  (regulator)   │
         └─────────────────┘        └────────────────┘

  Feature 1 = System 4 + System 3 + System 5
  Feature 2 = System 1 + System 2
  Feature 3 = System 2 (cluster graph + audit chain)
  Feature 4 = Inclusion adapters → Systems 1+2+3+4+5 unchanged
```
