/**
 * /bank-a — TrustBank onboarding.
 *
 * Runs the full Video KYC feature end-to-end:
 *
 *   1. User picks a persona (clean, fraud, or risk).
 *   2. We compute the privacy-preserving signal bundle locally.
 *   3. We call /precheck. If BLOCK, we never open the camera.
 *   4. Else, <VideoKycCapture /> drives the engine: liveness prompts,
 *      scores update live, virtual-camera/headless detection abort
 *      automatically.
 *   5. We call /report with APPROVED/BLOCKED + signals.
 *   6. On APPROVED, we /credentials/issue and store the signed VC in the
 *      browser wallet.
 *
 * Every state of the flow is reflected in the right-hand ShieldKYC panel
 * so the demo audience can SEE the engine reasoning in real time.
 */

import { useMemo, useState } from 'react';
import VideoKycCapture from '../components/VideoKycCapture';
import { precheckBeforeCapture, reportAndIssue } from '../lib/bankClient';
import { PERSONAS, personaById } from '../lib/personas';
import type { Persona } from '../lib/personas';
import { runShieldScan } from '../lib/shieldkyc';
import type { LocalShieldSignals, PrecheckResponse, SignalBundle } from '../lib/api';
import type { LiveScores, VideoKycResult } from '../lib/videoKyc';

const BANK = { id: 'trustbank', name: 'TrustBank', color: 'var(--bank-a)' };
type Phase = 'PICK' | 'PRECHECK' | 'CAPTURE' | 'REPORTING' | 'DONE';

export default function BankAPage() {
  const [persona, setPersona] = useState<Persona>(PERSONAS[0]);
  const [phase, setPhase] = useState<Phase>('PICK');
  const [precheck, setPrecheck] = useState<PrecheckResponse | null>(null);
  const [precheckSignals, setPrecheckSignals] = useState<{
    signals: SignalBundle;
    local: LocalShieldSignals;
  } | null>(null);
  const [liveScores, setLiveScores] = useState<LiveScores | null>(null);
  const [reportResult, setReportResult] = useState<{
    decision: string;
    risk_tier: string;
    risk_score: number;
    session_id: string;
    vcId?: string;
    audit_entry_hash: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const startKyc = async () => {
    setError(null);
    setReportResult(null);
    try {
      setPhase('PRECHECK');

      const { signals, local } = await runShieldScan({
        faceId: persona.faceId,
        pan: persona.pan,
        forcedAttacks: persona.forcedAttacks,
      });
      setPrecheckSignals({ signals, local });

      const result = await precheckBeforeCapture({
        bankId: BANK.id,
        bankName: BANK.name,
        signals,
        local,
      });
      setPrecheck(result);

      if (result.decision === 'BLOCK') {
        const { report } = await reportAndIssue({
          bankId: BANK.id,
          bankName: BANK.name,
          signals,
          local,
          finalDecision: 'BLOCKED',
        });
        setReportResult({
          decision: report.decision,
          risk_tier: report.risk_tier,
          risk_score: report.risk_score,
          session_id: report.session_id,
          audit_entry_hash: report.audit_entry_hash,
        });
        setPhase('DONE');
        return;
      }

      setPhase('CAPTURE');
    } catch (e: any) {
      setError(e?.message ?? String(e));
      setPhase('PICK');
    }
  };

  const onCaptureComplete = async (res: VideoKycResult) => {
    if (!precheckSignals) return;
    setPhase('REPORTING');
    const finalDecision: 'APPROVED' | 'BLOCKED' = res.passed ? 'APPROVED' : 'BLOCKED';
    const merged: LocalShieldSignals = {
      ...precheckSignals.local,
      deepfake_score: res.local.deepfake_score,
      liveness_score: res.local.liveness_score,
      virtual_camera_detected: res.local.virtual_camera_detected,
      attack_tags: Array.from(new Set([...precheckSignals.local.attack_tags, ...res.local.attack_tags])),
    };
    const issueArgs =
      finalDecision === 'APPROVED'
        ? {
            bankId: BANK.id,
            bankName: BANK.name,
            fullName: persona.name,
            dob: '1991-04-12',
            age: 34,
            riskTier: precheck?.risk_tier ?? 'LOW',
          }
        : undefined;
    const { report, vcId } = await reportAndIssue(
      {
        bankId: BANK.id,
        bankName: BANK.name,
        signals: { ...precheckSignals.signals, ...res.signals },
        local: merged,
        finalDecision,
      },
      issueArgs,
    );
    setReportResult({
      decision: report.decision,
      risk_tier: report.risk_tier,
      risk_score: report.risk_score,
      session_id: report.session_id,
      vcId,
      audit_entry_hash: report.audit_entry_hash,
    });
    setPhase('DONE');
  };

  const reset = () => {
    setPhase('PICK');
    setPrecheck(null);
    setPrecheckSignals(null);
    setLiveScores(null);
    setReportResult(null);
    setError(null);
  };

  const banner = useMemo(() => {
    if (!reportResult) return null;
    const tier = reportResult.risk_tier;
    const cls = tier === 'LOW' ? 'clear' : tier === 'MEDIUM' ? 'review' : 'block';
    const icon = tier === 'LOW' ? '✅' : tier === 'MEDIUM' ? '⚠️' : '⛔';
    return (
      <div className={`decision-banner ${cls}`}>
        <div className="icon">{icon}</div>
        <div>
          <h2>
            {reportResult.decision} • {tier}
          </h2>
          <div className="meta">
            risk score {reportResult.risk_score} • session{' '}
            <code>{reportResult.session_id.slice(0, 8)}…</code>
            {reportResult.vcId && (
              <>
                {' • '}credential <code>{reportResult.vcId.slice(0, 24)}…</code> issued to wallet
              </>
            )}
          </div>
        </div>
      </div>
    );
  }, [reportResult]);

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>{BANK.name} — Onboarding</h1>
          <div className="sub">Live Video KYC. ShieldKYC runs in your browser. KYC Mesh sees only hashes.</div>
        </div>
        <span className="bank-badge bank-a">● Issuer Bank · {BANK.id}</span>
      </div>

      <div className="grid-2">
        <div>
          <div className="card">
            <h3>1. Choose a demo persona</h3>
            <div className="persona-row">
              {PERSONAS.filter((p) => p.id !== 'vikram-b').map((p) => (
                <button
                  key={p.id}
                  className={`persona-btn ${p.id === persona.id ? 'active' : ''}`}
                  onClick={() => setPersona(p)}
                  disabled={phase !== 'PICK'}
                >
                  <div className="name">
                    {p.name}
                    <span className={`tag tag-${p.tag}`}>{p.tag}</span>
                  </div>
                  <div className="meta">{p.meta}</div>
                </button>
              ))}
            </div>
            <div style={{ marginTop: 14, color: 'var(--fg-dim)', fontSize: 12 }}>{persona.storyHint}</div>
            <div style={{ marginTop: 14, display: 'flex', gap: 8 }}>
              <button className="btn btn-primary" onClick={startKyc} disabled={phase !== 'PICK'}>
                Start Video KYC
              </button>
              <button className="btn btn-ghost" onClick={reset} disabled={phase === 'PICK'}>
                Reset
              </button>
            </div>
          </div>

          <div className="card" style={{ marginTop: 16 }}>
            <h3>2. Live capture</h3>
            {phase === 'PICK' && <div style={{ color: 'var(--fg-muted)' }}>Pick a persona and start the flow.</div>}
            {phase === 'PRECHECK' && (
              <div style={{ color: 'var(--fg-dim)' }}>
                Computing privacy-preserving signal bundle and asking the mesh whether to proceed…
              </div>
            )}
            {phase === 'CAPTURE' && precheck?.decision !== 'BLOCK' && (
              <VideoKycCapture
                faceId={persona.faceId}
                pan={persona.pan}
                forcedAttacks={persona.forcedAttacks}
                onComplete={onCaptureComplete}
                onScores={setLiveScores}
                bankColor={BANK.color}
              />
            )}
            {phase === 'REPORTING' && (
              <div style={{ color: 'var(--fg-dim)' }}>Reporting outcome to mesh and issuing credential…</div>
            )}
            {phase === 'DONE' && banner}
            {error && (
              <div className="decision-banner block" style={{ marginTop: 12 }}>
                <div className="icon">⛔</div>
                <div>
                  <h2>Error</h2>
                  <div className="meta">{error}</div>
                </div>
              </div>
            )}
          </div>
        </div>

        <ShieldStatusPanel
          phase={phase}
          precheck={precheck}
          signals={precheckSignals?.signals ?? null}
          local={precheckSignals?.local ?? null}
          liveScores={liveScores}
        />
      </div>
    </div>
  );
}

function ShieldStatusPanel({
  phase,
  precheck,
  signals,
  local,
  liveScores,
}: {
  phase: Phase;
  precheck: PrecheckResponse | null;
  signals: SignalBundle | null;
  local: LocalShieldSignals | null;
  liveScores: LiveScores | null;
}) {
  return (
    <div>
      <div className="shield-panel">
        <h4>● ShieldKYC SDK</h4>
        <div className="signal-row">
          <span className="label">Status</span>
          <span className="val">{phase === 'PICK' ? 'idle' : phase.toLowerCase()}</span>
        </div>
        <div className="signal-row">
          <span className="label">Virtual camera</span>
          <span className={`val ${local?.virtual_camera_detected ? 'bad' : 'good'}`}>
            {local?.virtual_camera_detected ? 'DETECTED' : 'clean'}
          </span>
        </div>
        <div className="signal-row">
          <span className="label">Headless browser</span>
          <span className={`val ${local?.headless_browser ? 'bad' : 'good'}`}>
            {local?.headless_browser ? 'DETECTED' : 'no'}
          </span>
        </div>
        <div className="signal-row">
          <span className="label">Emulator</span>
          <span className={`val ${local?.emulator_detected ? 'bad' : 'good'}`}>
            {local?.emulator_detected ? 'suspect' : 'no'}
          </span>
        </div>
        <div className="signal-row">
          <span className="label">Deepfake score</span>
          <span className={`val ${(liveScores?.deepfake_score ?? 0) > 0.5 ? 'bad' : 'good'}`}>
            {(liveScores?.deepfake_score ?? local?.deepfake_score ?? 0).toFixed(2)}
          </span>
        </div>
        <div className="signal-row">
          <span className="label">Liveness score</span>
          <span className={`val ${(liveScores?.liveness_score ?? 1) < 0.5 ? 'bad' : 'good'}`}>
            {(liveScores?.liveness_score ?? local?.liveness_score ?? 0).toFixed(2)}
          </span>
        </div>
        <div className="signal-row">
          <span className="label">Attack tags</span>
          <span className={`val ${local?.attack_tags?.length ? 'bad' : 'good'}`}>
            {local?.attack_tags?.length ? local.attack_tags.join(', ') : 'none'}
          </span>
        </div>
      </div>

      <div className="card">
        <h3>Privacy-preserving signal bundle</h3>
        <div style={{ fontSize: 11, color: 'var(--fg-muted)', marginBottom: 10 }}>
          Mesh sees only these salted SHA256 hashes. Raw values never leave your browser.
        </div>
        <SignalRow label="device" value={signals?.device} />
        <SignalRow label="ip_subnet" value={signals?.ip_subnet} />
        <SignalRow label="face_lsh" value={signals?.face_lsh} />
        <SignalRow label="pan" value={signals?.pan} />
        <SignalRow label="ua" value={signals?.ua} />
      </div>

      {precheck && (
        <div className="card" style={{ marginTop: 16 }}>
          <h3>Mesh /precheck response</h3>
          <div style={{ marginBottom: 10 }}>
            <span className={`tier tier-${precheck.risk_tier}`} style={{ marginRight: 8 }}>
              {precheck.risk_tier}
            </span>
            decision: <strong>{precheck.decision}</strong> · score {precheck.risk_score}
          </div>
          {precheck.matches.length > 0 && (
            <>
              <div style={{ fontSize: 11, color: 'var(--fg-muted)', marginBottom: 6 }}>cross-bank matches</div>
              {precheck.matches.map((m, i) => (
                <div key={i} className="match-card">
                  <div className="head">
                    <span className="bank">
                      {m.bank_name} • {m.decision}
                    </span>
                    <span className="when">{m.minutes_ago} min ago</span>
                  </div>
                  <div className="signals">
                    {m.matched_signals.map((s) => (
                      <span key={s}>{s}</span>
                    ))}
                  </div>
                </div>
              ))}
            </>
          )}
          {precheck.reasons.length > 0 && (
            <ul className="reasons-list">
              {precheck.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

function SignalRow({ label, value }: { label: string; value?: string }) {
  return (
    <div className="signal-row">
      <span className="label">{label}</span>
      <span className="val">{value ? `${value.slice(0, 18)}…` : '—'}</span>
    </div>
  );
}

void personaById;
