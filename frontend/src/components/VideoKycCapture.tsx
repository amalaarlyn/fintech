/**
 * <VideoKycCapture />
 *
 * Renders the live webcam stage, drives the VideoKycEngine, and emits a
 * single VideoKycResult once capture is complete.
 *
 * The component:
 *   - shows a video frame with an animated scanline,
 *   - shows the current liveness prompt + per-prompt checkmarks,
 *   - shows live ShieldKYC scores (deepfake, liveness, motion) updating
 *     while the scan runs,
 *   - aborts immediately if a virtual camera or headless browser is
 *     detected, surfacing a clear, user-readable error,
 *   - never sends frames to the network.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { PROMPT_TEXT, VideoKycEngine } from '../lib/videoKyc';
import type {
  LivenessPrompt,
  LiveScores,
  VideoKycEvent,
  VideoKycResult,
} from '../lib/videoKyc';
import type { LocalShieldSignals } from '../lib/api';

interface Props {
  faceId?: string;
  pan?: string;
  forcedAttacks?: Partial<LocalShieldSignals>;
  durationMs?: number;
  bankColor?: string;
  onComplete: (result: VideoKycResult) => void;
  onAborted?: (reason: string) => void;
  onScores?: (scores: LiveScores) => void;
  onEvent?: (event: VideoKycEvent) => void;
}

export default function VideoKycCapture(props: Props) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const engineRef = useRef<VideoKycEngine | null>(null);
  const [scores, setScores] = useState<LiveScores | null>(null);
  const [prompt, setPrompt] = useState<LivenessPrompt>('CENTER');
  const [promptIndex, setPromptIndex] = useState(0);
  const [promptTotal, setPromptTotal] = useState(4);
  const [status, setStatus] = useState<'INIT' | 'CAPTURING' | 'DONE' | 'ABORTED'>('INIT');
  const [abortReason, setAbortReason] = useState<string | null>(null);

  const totalDuration = props.durationMs ?? 11000;

  useEffect(() => {
    let cancelled = false;
    if (!videoRef.current || !canvasRef.current) return;

    const engine = new VideoKycEngine(videoRef.current, canvasRef.current, {
      faceId: props.faceId,
      pan: props.pan,
      forcedAttacks: props.forcedAttacks,
      onTick: (s) => {
        if (cancelled) return;
        setScores(s);
        props.onScores?.(s);
      },
      onEvent: (ev) => {
        if (cancelled) return;
        props.onEvent?.(ev);
        if (ev.type === 'CAMERA_READY') setStatus('CAPTURING');
        if (ev.type === 'PROMPT') {
          setPrompt(ev.prompt);
          setPromptIndex(ev.index);
          setPromptTotal(ev.total);
        }
        if (ev.type === 'ABORTED') {
          setStatus('ABORTED');
          setAbortReason(ev.reason);
          props.onAborted?.(ev.reason);
        }
      },
    });
    engineRef.current = engine;

    engine.start();

    const finishTimer = window.setTimeout(async () => {
      if (cancelled) return;
      const result = await engine.finalize();
      setStatus('DONE');
      props.onComplete(result);
      engine.stop();
    }, totalDuration);

    return () => {
      cancelled = true;
      window.clearTimeout(finishTimer);
      engine.stop();
    };
  }, []);

  const promptList = useMemo<LivenessPrompt[]>(() => ['CENTER', 'BLINK', 'TURN_LEFT', 'TURN_RIGHT'], []);
  const accent = props.bankColor ?? 'var(--blue)';

  return (
    <div className="vkyc">
      <div className="vkyc-stage">
        <video ref={videoRef} muted playsInline autoPlay />
        <canvas ref={canvasRef} style={{ display: 'none' }} />
        <div className="vkyc-scan" style={{ background: `linear-gradient(90deg, transparent, ${accent}, transparent)` }} />
        {status === 'INIT' && <div className="vkyc-overlay">Requesting camera permission…</div>}
        {status === 'ABORTED' && (
          <div className="vkyc-overlay vkyc-overlay-bad">
            <div className="big">Verification aborted</div>
            <div className="small">{abortReason}</div>
          </div>
        )}
        {status === 'CAPTURING' && (
          <div className="vkyc-prompt">
            <div className="prompt-text">{PROMPT_TEXT[prompt]}</div>
            <div className="prompt-progress">
              {Array.from({ length: promptTotal }).map((_, i) => (
                <span key={i} className={`pip ${i < promptIndex ? 'done' : i === promptIndex ? 'active' : ''}`} />
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="vkyc-meters">
        <Meter label="Liveness" value={scores?.liveness_score ?? 0} good />
        <Meter label="Motion" value={scores?.motion_score ?? 0} />
        <Meter label="Deepfake" value={scores?.deepfake_score ?? 0} bad />
      </div>

      <div className="vkyc-prompts">
        {promptList.map((p) => (
          <div key={p} className={`vkyc-prompt-row ${scores?.prompt_passed[p] ? 'ok' : ''}`}>
            <span className="dot-mini" />
            <span className="label">{PROMPT_TEXT[p]}</span>
            <span className="check">{scores?.prompt_passed[p] ? '✓' : ''}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function Meter({ label, value, good, bad }: { label: string; value: number; good?: boolean; bad?: boolean }) {
  const pct = Math.round(value * 100);
  let color = 'var(--blue)';
  if (good) color = pct > 60 ? 'var(--green)' : pct > 30 ? 'var(--yellow)' : 'var(--red)';
  if (bad) color = pct < 30 ? 'var(--green)' : pct < 60 ? 'var(--yellow)' : 'var(--red)';
  return (
    <div className="vkyc-meter">
      <div className="row">
        <span className="lbl">{label}</span>
        <span className="val">{pct}</span>
      </div>
      <div className="bar">
        <div className="fill" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}
