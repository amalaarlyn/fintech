# TrustID — System & Feature Workflows

> One sentence: every bank installs **ShieldKYC** (a drop-in browser SDK). ShieldKYC anonymously feeds the **KYC Mesh**. The mesh blocks fraudsters at the second bank they walk into, and lets a verified user reuse one strong credential across every regulated institution.

This document defines the system-wide workflow, plus a dedicated workflow for each of the four product capabilities:

1. **Strong reusable KYC credential** — verify once, use everywhere.
2. **Video-KYC fraud detection** — local ShieldKYC + cross-bank mesh.
3. **Mesh network linkage** — privacy-preserving fraud cluster discovery.
4. **Inclusion & accessibility** — low-bandwidth and low-literacy users.

---

## Actors

| Actor | Role |
|---|---|
| **User (Borrower)** | The individual being onboarded |
| **Issuer Bank** | The first regulated institution doing full KYC and issuing the reusable credential |
| **Verifier Bank** | A subsequent institution accepting the reusable credential |
| **ShieldKYC SDK** | Browser library running inside any bank's web app |
| **KYC Mesh** | Central privacy-preserving network service |
| **TrustID Wallet** | The user's encrypted credential store (browser IndexedDB / mobile) |
| **Voice/USSD Bridge** | Channel for low-bandwidth & low-literacy users |
| **Regulator** | RBI / DPDP regulator viewing aggregate signals |

---

## A. Basic System Workflow (end to end)

```
USER          BANK (Issuer)        SHIELDKYC SDK         KYC MESH         WALLET            VERIFIER BANK
 │                  │                    │                   │                │                    │
 │── visit ────────►│                    │                   │                │                    │
 │                  │── load SDK ───────►│                   │                │                    │
 │── permission ───►│                    │                   │                │                    │
 │                  │                    │── compute hashes ─►                │                    │
 │                  │                    │── local detect ───►                │                    │
 │                  │── /precheck ──────────────────────────►│                │                    │
 │                  │◄── decision + matches ─────────────────│                │                    │
 │                  │                                                          │                    │
 │   [if CLEAR]     │── proceed with Video KYC ─────────────►                  │                    │
 │── selfie ───────►│                    │── liveness ──────►                  │                    │
 │── Aadhaar OTP ──►│                    │                   │                  │                    │
 │                  │── /report ────────────────────────────►│                  │                    │
 │                  │                                       chain log + cluster                      │
 │                  │── issue VC ──────────────────────────────────────────────►                    │
 │◄── credential reference ──────────────────────────────────────────────────── wallet              │
 │                                                                                                  │
 │── visit Bank B ─────────────────────────────────────────────────────────────────────────────────►│
 │                                                                                                  │
 │── present credential ───────────────────────────────────────────────────── wallet ───── proof ──►│
 │                                                          mesh checks ◄───────────────────────────│
 │                                                          revocation                              │
 │                                                                                                  │
 │◄── KYC accepted in <10 seconds — no docs re-uploaded ────────────────────────────────────────────│
```

**Two halves of every onboarding:**
- **Verification half** (steps 1–6 above): does this person pass live, fraud-resistant KYC at the issuing bank?
- **Reuse half** (steps 7+): can they prove the result of that KYC at any future bank without re-doing the work?

The mesh sits underneath both halves: it catches fraudsters in the verification half *and* validates credentials in the reuse half.

---

## B. Feature 1 — Strong Identity Verification & Reusable KYC Credential ✅ implemented

**Goal:** Verify once at one institution; reuse the result at any other institution, with cryptographic proof and zero raw-PII exchange.

> **Document protection guarantees enforced by the implementation** (see `backend/app/credentials.py` and `backend/scripts/wallet_smoke.py`):
> 1. The credential body contains **only per-field salted SHA256 commitments** — never plaintext name, DOB, address, document images, or biometric data.
> 2. Each issuer bank holds its own **Ed25519 private key**. Every credential is signed; any verifier can verify origin from the issuer's public key (`GET /issuer/{bank_id}`).
> 3. **Plaintext field values + their salts live only inside the user's wallet**, encrypted at rest in the browser with AES-GCM keyed by the user's passphrase / device key.
> 4. **Selective disclosure**: the wallet sends only the fields the verifier asked for + the salts to recompute their commitments. Hidden fields stay opaque.
> 5. **Predicate proofs** (e.g. `age >= 18`, `risk_tier != HIGH`) are evaluated by the wallet and signed into the presentation — the verifier learns the boolean result without seeing the underlying value.
> 6. **Anti-replay**: every `(vc_id, verifier_did, nonce)` is recorded by the mesh; replay returns `ok=false` with `replay: false`.
> 7. **Live revocation**: every verification call also performs `GET /credentials/{vc_id}/status` against the mesh — revoked credentials are rejected immediately.
> 8. **Document re-upload is never required** for any subsequent bank: the verifier receives a cryptographic proof bundle, not files.

### B.1 First-time issuance (at Issuer Bank)

```
Step 1.  User visits Issuer Bank's onboarding page.
Step 2.  ShieldKYC SDK loads; computes signal bundle (B.5 below) and local fraud signals.
Step 3.  Bank calls Mesh `/precheck` with the bundle.
         ── If decision = BLOCK: bank refuses to start KYC. Session ends.
         ── If decision = REVIEW: bank routes to manual KYC queue.
         ── If decision = CLEAR: continue.
Step 4.  Bank requests Aadhaar OTP from UIDAI sandbox (or DigiLocker pull).
Step 5.  User completes Video KYC: passive liveness + face capture + ID upload.
Step 6.  ShieldKYC re-evaluates with selfie present (deepfake + liveness models).
Step 7.  Bank calls Mesh `/report` with final outcome (APPROVED / REJECTED / BLOCKED).
         Mesh appends to tamper-evident audit chain.
Step 8.  On APPROVED, Issuer Bank constructs a Verifiable Credential:
            {
              "id": "vc:<uuid>",
              "issuer": "did:web:trustbank.in",
              "issuanceDate": "<utc>",
              "expirationDate": "<+2y>",
              "credentialSubject": {
                "id": "did:key:<user-pubkey>",
                "kyc_level": "FULL",
                "pan_verified": true,
                "aadhaar_verified": true,
                "biometric_bound": true,
                "risk_tier": "LOW",
                "name_hash": "<sha256>",
                "dob_hash":  "<sha256>"
              }
            }
Step 9.  Issuer signs VC with Ed25519 (HSM-backed in production).
Step 10. Hash of credential is anchored in Mesh registry: { credential_hash, issuer_did, status: ACTIVE }.
Step 11. VC is encrypted to user's device public key and pushed to TrustID Wallet.
Step 12. User receives confirmation: "Your TrustID is ready — reusable at any partner bank."
```

### B.2 Reuse at a Verifier Bank

```
Step 1.  User opens Verifier Bank app → "Verify with TrustID".
Step 2.  Verifier sends a Presentation Request:
            {
              required: ["kyc_level", "pan_verified"],
              predicates: ["age >= 18", "risk_tier != HIGH"],
              verifier_nonce: "<random>",
              verifier_did: "did:web:finnext.in"
            }
Step 3.  Wallet shows consent UI (multilingual, voice-readable):
         "FinNext wants to verify: ✓ Age over 18  ✓ Full KYC done  ✓ PAN verified.
          They will NOT see your name, Aadhaar, or DOB.  Approve / Deny."
Step 4.  User approves → wallet generates:
            (a) Selective-disclosure VC presentation (only requested fields).
            (b) ZK proof for `age >= 18` (predicate, no DOB revealed).
Step 5.  Wallet POSTs proof bundle to Verifier; Verifier:
            (i) verifies VC signature against Issuer's DID document,
            (ii) calls Mesh `/credential/status` → must return ACTIVE,
            (iii) verifies ZK proof (or SD-JWT digest in MVP),
            (iv) checks `verifier_nonce` for anti-replay.
Step 6.  All checks pass → KYC accepted. Account opened in <10 s, no documents uploaded.
Step 7.  Mesh appends a CONSENT_USE entry to audit chain: { issuer_did, verifier_did, scope, ts }.
         User gets push: "FinNext used your TrustID at 4:32 PM. Tap to revoke."
```

### B.3 Revocation & re-KYC

- User can revoke any credential from the wallet at any time → Mesh marks `status: REVOKED` → next `/credential/status` call from any bank returns REVOKED.
- Issuer can revoke if fraud is later discovered (e.g., document found tampered after issuance).
- Re-KYC: when VC expires, the wallet auto-prompts a refresh flow that reuses biometric capture only — no document re-uploads if the prior data is still cryptographically valid.

### B.4 What the user sees (low-jargon flow)

```
1. "Verify your identity once."                             [issuer flow above]
2. "Done! Your TrustID is ready."
3. Days later, on Bank B:
   "Bank B wants to know: are you over 18 and fully verified?"
       Approve  /  Deny  /  Listen ▶︎  (audio in user's language)
4. "Bank B is satisfied. Account opened."
```

### B.5 Privacy-preserving signal bundle (computed in browser only)

| Field | What it is | How it's computed | What the mesh sees |
|---|---|---|---|
| `device` | Browser/device fingerprint | SHA256(salt + UA + screen + GPU + tz + lang + cores) | 64-char hex hash |
| `ip_subnet` | IP /24 subnet | SHA256(salt + first 3 octets) | 64-char hex hash |
| `face_lsh` | Locality-sensitive hash of face embedding | SHA256(salt + LSH(ArcFace embedding)) | 64-char hex hash |
| `pan` | Hashed PAN | SHA256(salt + PAN) | 64-char hex hash |
| `ua` | User-agent fingerprint | SHA256(salt + full UA) | 64-char hex hash |

The mesh **cannot reverse** these into the underlying values. Yet two sessions that share even one of these hashes are linked into the same fraud cluster.

---

## C. Feature 2 — Video-KYC Fraud Detection (ShieldKYC + Mesh)

**Goal:** Catch deepfake, injection, replay, and synthetic-identity attacks before they ever produce a credential — and stop the same fraudster on every other bank in the network.

### C.1 What ShieldKYC checks locally (browser-side, in <500 ms)

| Layer | Check | How |
|---|---|---|
| **Device layer** | Headless browser? | `navigator.webdriver`, plugin count, language list |
| | Emulator? | hardware concurrency, deviceMemory thresholds |
| | Virtual camera? | enumerate `videoinput` devices; flag OBS, ManyCam, Snap, XSplit, DroidCam, EpocCam |
| **Capture layer** | Liveness | passive blink/head-pose model (ONNX in browser); active challenge-response if borderline |
| | Deepfake | EfficientNet-B4 frame model (ONNX) every Nth frame; outputs 0–1 score |
| | Replay | compression-artifact heuristic + temporal consistency on N frames |
| **Identity layer** | Face match | local ArcFace embedding vs. ID-photo embedding (cosine similarity) |
| | Document tamper | ELA + edge-discontinuity check on uploaded ID image |

### C.2 End-to-end Video-KYC fraud workflow

```
T+0.0s  User clicks "Start Video KYC".
T+0.1s  ShieldKYC enumerates videoinput devices → finds "OBS Virtual Camera".
        attack_tags += "VIRTUAL_CAMERA"; virtual_camera_detected = true.
T+0.3s  ShieldKYC computes signal bundle (device, ip_subnet, face_lsh placeholder, pan, ua).
T+0.4s  Bank calls POST /precheck { signals, local }.
T+0.5s  Mesh:
          - look up each (signal_type, signal_hash) in signal index,
          - find any prior session sharing >=1 signal,
          - score local + mesh → 'CRITICAL', decision='BLOCK'.
T+0.6s  Bank receives BLOCK → does NOT start camera at all.
        User-facing message:
            "We could not start verification: virtual camera detected.
             Please disable OBS / Snap Camera and retry."
        Audit chain: PRECHECK entry recorded.

(--- alternative: legitimate user path ---)

T+0.0s  User clicks "Start Video KYC".
T+0.4s  /precheck → CLEAR.
T+1.0s  Camera opens; ShieldKYC samples frames every 200 ms.
        - Frame 5: deepfake_score = 0.04 (clean)
        - Frame 12: liveness blink confirmed (passive)
        - Frame 18: face matched to ID photo (cos 0.91)
T+8.0s  All checks pass → bank submits OTP step.
T+12s   Bank calls POST /report { signals, local: clean, decision: APPROVED }.
        Mesh persists session + signals; chains audit entry.
        Issuer Bank issues a TrustID credential to the user's wallet.
```

### C.3 Decision rules (executed by mesh `risk` engine)

```
local_score:
  +60  if deepfake_score >= 0.85
  +35  if liveness_score < 0.40
  +50  if virtual_camera_detected
  +35  if emulator_detected
  +25  if headless_browser

mesh_score (added to local_score):
  +25..+60  if any matched session was BLOCKED/REJECTED at another bank
  +15..+40  if matched session was high-risk
  +15       if signature seen across 2+ banks
  +15       if 'face_lsh' matched (same face, different identity)
  +10       if 'device' matched but 'pan' did not (device reuse, identity churn)

tier:
  LOW       <35
  MEDIUM    35–59  → REVIEW
  HIGH      60–79  → BLOCK
  CRITICAL  >=80   → BLOCK with cross-bank fraud alert
```

### C.4 What this stops (concretely)

| Attack | How ShieldKYC catches it | Mesh role |
|---|---|---|
| Pre-recorded deepfake injected via OBS | Virtual camera detection + frame deepfake model | Reports cluster to other banks |
| Real-time face-swap (FaceSwap/Avatarify) | Frame-level deepfake score + temporal inconsistency | Same |
| Replay attack (someone's old KYC video) | Liveness model + frequency-domain artifacts | Same |
| Synthetic identity (real PAN + fake face + reused device) | Face vs. ID match + device fingerprint | **Critical**: catches at second bank instantly |
| Identity recycler (fraudster who got rejected at Bank A, tries Bank B with new name) | Local checks may pass at Bank B | **Critical**: face_lsh + device hash flag the cluster, BLOCK |
| Bot-driven mass enrollment | Headless detection + behavioral biometrics | Mesh sees hundreds of `device` collisions and raises CRITICAL |

---

## D. Feature 3 — Mesh Network Linkage (Cross-Institution Fraud Graph)

**Goal:** Every bank shares fraud *signatures* (hashes) — never raw data — so a fraudster who hops between banks gets caught.

### D.1 What flows over the mesh

```
BANK ──(hashes only)──► MESH                MESH ──(decision + matches)──► BANK
{                                            {
  bank_id, bank_name,                          decision: 'BLOCK',
  signals: {                                   risk_score: 92,
    device:    "<sha256>",                     risk_tier: 'CRITICAL',
    ip_subnet: "<sha256>",                     matches: [
    face_lsh:  "<sha256>",                       { bank_name: "TrustBank",
    pan:       "<sha256>",                         minutes_ago: 4,
    ua:        "<sha256>"                          decision: "BLOCKED",
  },                                               matched_signals: ["device","face_lsh"]
  local: {                                       }
    deepfake_score, liveness_score,           ],
    virtual_camera_detected,                  reasons: [
    emulator_detected,                          "Cluster match: 1 prior fraud at 1 bank",
    headless_browser,                           "Same face seen previously",
    attack_tags: [...]                          "Same device, different identity"
  }                                           ]
}                                            }
```

The mesh **never** sees: real names, real Aadhaar numbers, real PANs, raw biometrics, raw IPs, raw device IDs.

### D.2 Linkage workflow (the heart of the demo)

```
Step 1.  Bank A reports a fraud session: signals = {device=H1, face_lsh=H2, pan=H3, ...}.
         Mesh persists session_id=S1 with all 5 signal rows.

Step 2.  Five minutes later, Bank B starts a new onboarding.
         Same fraudster, NEW name, NEW PAN. ShieldKYC computes:
            { device: H1,  face_lsh: H2,  pan: H3' (different!),  ip_subnet: H4', ua: H5 }

Step 3.  Bank B calls /precheck. Mesh queries signal index:
            'device' index → H1 → matches session S1 (Bank A, 5 min ago, BLOCKED)
            'face_lsh' index → H2 → matches session S1
            'ua' index → H5 → matches session S1
            ('pan', 'ip_subnet' do NOT match — fraudster changed those)

Step 4.  Mesh aggregates the matches. Risk engine:
            local score: 0 (no virtual camera this time, deepfake score low)
            mesh score:
                +25 prior fraud at 1 bank
                +15 face_lsh matched
                +10 device matched, pan did not
                +15 cross-bank signature
            Total: 65 → HIGH → BLOCK.

Step 5.  Mesh response:
            { decision: 'BLOCK', risk_tier: 'HIGH',
              matches: [ { bank_name: 'TrustBank', minutes_ago: 5,
                           matched_signals: ['device','face_lsh','ua'] } ],
              reasons: [
                "Same face seen at TrustBank 5 minutes ago — was BLOCKED",
                "Same device, different identity (likely identity recycler)",
                "Signature seen across 2 institutions"
              ] }

Step 6.  Bank B's UI shows a single user-friendly message:
            "Verification cannot proceed at this time."
         Behind the scenes the audit chain records:
            PRECHECK { bank=finnext, decision=BLOCK, match_count=1, ts=... }
         Bank's fraud-ops dashboard sees the full reason set.
```

### D.3 Cluster discovery (visualization workflow)

```
Step 1.  Mesh walks the signal graph from any session:
            session S1 ─── shares device H1 ───► session S2
            session S2 ─── shares face   H2 ───► session S3
            session S1 ─── shares ua     H5 ───► session S3
Step 2.  Cluster engine returns:
            nodes: 3 sessions + 5 signals = 8 nodes
            edges: 9 session-to-signal edges
Step 3.  Frontend renders a force-directed SVG graph:
            - Session nodes coloured by bank, sized by risk_score
            - Signal nodes shown as small chips with their type
            - Edges labelled by signal type
Step 4.  Regulator clicks any session → sees full cluster + list of involved banks.
```

### D.4 Audit-chain workflow (tamper-evidence)

Every PRECHECK and REPORT call appends an entry:

```
record       = canonical_json({ action, bank_id, session_id, payload, timestamp, prev_hash })
entry_hash   = SHA256(record + prev_hash)
chain        = [ ... entry_n−1, entry_n, entry_n+1 ... ]
```

Verification (`GET /audit/verify`) walks every entry, recomputes its hash from the record + previous hash, and reports the first sequence number where the chain breaks. **Live demo move:** `UPDATE audit_log SET payload=… WHERE sequence=2;` then click "Verify Chain" → red banner: *"Chain broken at sequence 2."*

---

## E. Feature 4 — Inclusion: Low-Bandwidth & Low-Literacy Accessibility

**Goal:** Every Indian — feature-phone farmer in Bihar, Tamil-speaking shopkeeper in Madurai, low-literacy senior in rural Bengal — can complete KYC and reuse it across banks with the same dignity and security as a metro user.

### E.1 Channel matrix

| User profile | Channel | What they do | What ShieldKYC + Mesh do underneath |
|---|---|---|---|
| Smartphone, fast 4G | Full PWA | Standard Video KYC | Full ShieldKYC scan in browser |
| Smartphone, slow 2G/EDGE | Lite PWA | Photo + Aadhaar OTP only (no live video) | ShieldKYC server-side liveness on uploaded photo + frame samples |
| Smartphone, intermittent | Offline PWA | Capture, store, sync on reconnect | Signals queued; submitted on reconnect |
| Feature phone | USSD `*357#` + IVR call | Voice prompts, DTMF responses | Aadhaar OTP only; trust comes from UIDAI |
| WhatsApp-only user | TrustChat bot | KYC inside a chat thread | Server-side selfie + liveness via Cloud API |

### E.2 Low-bandwidth workflow (slow / intermittent)

```
Step 1.  User opens trustid.in on a low-end Android browser.
Step 2.  PWA service worker serves the cached app shell (40 KB gzipped).
Step 3.  User selects language → UI re-renders in Hindi/Tamil/Bengali (i18next).
Step 4.  Instead of full Video KYC, user is offered:
           Option 1 — "Take 3 photos: front, left turn, right turn"  (active liveness, ~150 KB total)
           Option 2 — "Aadhaar OTP only (offline-safe)"               (no video at all)
Step 5.  Each photo is compressed client-side to WebP @ 60% quality before upload.
Step 6.  If connection drops mid-flow:
           - All form data + photo blobs persist in IndexedDB
           - Service worker BackgroundSync queues the submission
           - On reconnect: bank's /report call fires automatically
Step 7.  ShieldKYC SDK still computes the privacy-preserving signal bundle from photos
         (face_lsh derived from server-side ArcFace embedding instead of client model
         to keep client weight tiny).
Step 8.  Mesh /precheck and /report flows are identical — same fraud protection.
Step 9.  Credential is issued; small SMS sent: "Aapka TrustID taiyar hai. Status ke liye *357# dial karein."
```

**Bandwidth budget:**

| Channel | App download | Per-session traffic |
|---|---|---|
| Full PWA | 220 KB gzipped | 4–8 MB (live video frames) |
| Lite PWA | 60 KB gzipped | 200–400 KB (3 photos) |
| OTP-only PWA | 40 KB gzipped | 8 KB (form + OTP only) |
| USSD/IVR | n/a | 4 KB SMS, 30 s voice |

### E.3 Low-literacy workflow

```
Step 1.  Voice greeting in user's language plays automatically:
            "Namaste. Hum aapka KYC karenge. Sun kar haan/na boliye."
Step 2.  Every screen has:
           - one large icon (face / phone / lock)
           - one short sentence (10 words max, fixed-length)
           - a [▶ Listen] button reading the full instruction aloud
           - a [👋 Help] button connecting to a live agent over IVR
Step 3.  Inputs are voice-first:
           - Aadhaar number: spoken digits captured by IndicASR (Bhashini API)
           - PAN entry: spoken letter-by-letter, visual confirmation
           - Selfie: voice prompt "Camera mein dekhiye, palak jhapakaiye"
Step 4.  Consent screens use icon + voice + colour:
           ✅ green + "Bank dekhega: Aap 18+ hain" + audio
           ❌ red + "Bank NAHIN dekhega: aapka naam, Aadhaar"
           User taps  ✅ Approve  /  ❌ Refuse
Step 5.  Confirmation: voice + animation, no text-heavy screens.
Step 6.  Status anytime via dial *357#:
            IVR: "Aapka TrustID hai sakriy.  Apke bank ne istemal kiya 3 ghante pehle."
```

### E.4 USSD & IVR workflow (feature phone)

```
1. User dials *357#.
2. Menu (in their carrier's language):
       1. New KYC
       2. Check status
       3. Revoke a bank
       4. Re-KYC
3. "New KYC" sub-flow:
       a. Enter Aadhaar number (12 digits via DTMF).
       b. Enter PAN (10 chars via key-mapped DTMF or call-back IVR).
       c. UIDAI OTP arrives via SMS; user enters via DTMF.
       d. ShieldKYC runs server-side fraud heuristics on:
             phone IMSI, SIM age, call origin, OTP latency, prior dial history.
       e. Bank /report submitted.
       f. Confirmation SMS: "TrustID ID: TX-487. Bank uses: nil."
4. "Check status" reads aloud (TTS) the active credential & last 3 access events.
5. "Revoke" lets user tap a digit → mesh marks credential REVOKED → next bank
   /credential/status call fails immediately. SMS confirmation sent.
```

### E.5 Mesh role for low-resource users

The mesh is **identical** for low-bandwidth and full users — same `/precheck`, same `/report`, same audit chain. Two adjustments:

- **Server-side ShieldKYC mode:** when client cannot run ONNX, the bank uploads frames to its own ShieldKYC server which runs the same models and produces the same `LocalShieldSignals`. Mesh never knows the difference.
- **Channel-aware risk weights:** USSD/IVR sessions cannot produce `face_lsh` — risk engine compensates by weighting `device` (IMSI hash), `pan`, and Aadhaar-OTP-success more heavily. Documented as `risk.channel_profile = "USSD"`.

### E.6 What the user feels

| Profile | Time to issued credential | Time to reuse at another bank |
|---|---|---|
| Smartphone metro user | 60–90 s | <10 s |
| Smartphone, slow data | 2–3 min (lite path) | <10 s |
| Feature phone, IVR | 90–120 s (voice) | <30 s (SMS confirm) |
| Low-literacy, voice-only | 2 min | <30 s (voice consent) |

Same trust guarantees, same fraud protection, same regulatory audit trail in every channel.

---

## F. End-to-end demo script (4 minutes, ties everything together)

```
Min 0:00–0:30  Open / (TrustID home). Tagline: "Verify once. Reuse everywhere.
              Every bank installs ShieldKYC. ShieldKYC feeds the Mesh.
              The mesh blocks fraudsters at the second bank they walk into."

Min 0:30–1:30  /bank-a (TrustBank). Click persona "Priya Sharma".
              Watch ShieldKYC panel light up: device hash, IP hash, face hash, PAN hash.
              Live signal panel: deepfake 0.04 ✓, liveness 0.96 ✓, virtual cam ✗ ✓.
              Click "Run KYC" → /precheck CLEAR → camera opens → /report APPROVED.
              "TrustID credential issued."

Min 1:30–2:15  Same /bank-a. Click persona "Vikram (deepfake)".
              ShieldKYC panel: virtual camera = OBS, deepfake_score = 0.93,
              attack_tags = [DEEPFAKE, VIRTUAL_CAMERA].
              /precheck → BLOCK → camera never opens.
              "Mesh now has Vikram's signature."

Min 2:15–3:15  /bank-b (FinNext). Click persona "Vikram (new identity)".
              Brand-new bank. Brand-new name. Brand-new PAN.
              ShieldKYC panel looks "normal" locally (no virtual cam this time).
              Click "Run KYC" → /precheck → BLOCK with reasons:
                "Same face seen at TrustBank 5 min ago — was BLOCKED"
                "Same device, different identity"
                "Signature seen across 2 institutions"
              No video ever opens. "This is the moment."

Min 3:15–4:00  /mesh (Mesh Ops Console).
              - Stat cards: 3 sessions, 1 cluster, 2 banks involved.
              - Force-directed graph: 3 session nodes, 5 signal nodes,
                Bank A's BLOCKED session and Bank B's PRECHECK linked through
                shared device + face hashes.
              - Audit chain: 5 entries, all green ✓.
              - Click "Tamper test" → mesh DB row mutated → click "Verify chain"
                → red banner: "Chain broken at sequence 2."
              - "Trust isn't a promise. It's verifiable."
```
