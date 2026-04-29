# TrustID — KYC Mesh + ShieldKYC SDK

> **One-line story:** Every bank installs ShieldKYC. ShieldKYC anonymously feeds the KYC Mesh. The mesh blocks fraudsters at the second bank they walk into.

A 24-hour hackathon implementation of a privacy-preserving cross-institution fraud network for Video KYC, with a drop-in browser SDK that any bank can embed.

## What this is

Two products in one repo:

1. **ShieldKYC** — a drop-in browser SDK for any bank's Video KYC flow. Detects deepfakes (heuristic for MVP), injection attacks (virtual cameras), and emulated browsers. Computes a privacy-preserving session signature (hashed device + IP + face embedding) and reports it to the mesh.
2. **KYC Mesh** — a central service every bank queries. On `precheck`, the mesh returns whether this session matches a fraud cluster reported by *any other bank in the network*. On `report`, the mesh updates the cluster graph and audit log.

## Repo layout

```
backend/         FastAPI service hosting both ShieldKYC ingestion and the Mesh
frontend/        Vite + React app with three personas:
                   /bank-a   →  TrustBank (Bank A) onboarding
                   /bank-b   →  FinNext (Bank B) onboarding
                   /mesh     →  Mesh Ops Console (regulator/network view)
docs/            Architecture diagrams and demo script
```

## Demo flow (4 minutes)

1. **Genuine onboarding.** Open Bank A → Priya completes KYC → CLEAR.
2. **Fraud attempt at Bank A.** Vikram uses deepfake + virtual camera → ShieldKYC flags locally → mesh records the cluster.
3. **Same fraudster at Bank B.** Vikram opens FinNext with a new name and PAN → mesh `precheck` returns `MATCH (Bank A, 4 minutes ago, risk 98)` → session blocked before any video.
4. **Mesh Ops Console.** Live force-directed cluster graph shows the link. Audit chain verifies green.

## Run locally

```bash
# Backend
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

# Frontend (separate terminal)
cd frontend
npm install
npm run dev
# Open http://localhost:5173
```
