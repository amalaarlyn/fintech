/**
 * Video KYC engine — runs in the browser inside any bank's onboarding page.
 *
 * Responsibilities (the four sub-tasks of Video KYC):
 *
 *   1. CAPTURE      — open the webcam via getUserMedia, render to a <video>
 *                     element, sample frames into a hidden <canvas> at a
 *                     fixed cadence.
 *
 *   2. LIVENESS     — passive liveness derived from inter-frame motion
 *                     (real faces produce subtle pixel motion; replay
 *                     attacks of static photos do not). Active liveness
 *                     prompts (blink, turn left/right) gate progression.
 *
 *   3. DEEPFAKE     — frame-level heuristic deepfake score. For the MVP
 *                     this is a low-compute signal:
 *                        - frame variance + temporal consistency
 *                        - simulated boost when a virtual camera is present
 *                          (deepfakes are typically *injected* via virtual
 *                           cams, so this co-signal is intentionally
 *                           reinforcing).
 *                     The interface accepts pluggable detectors, so swapping
 *                     in an ONNX EfficientNet-B4 model is one line later.
 *
 *   4. FACE BINDING — derive a stable per-session face hash from sampled
 *                     frames so the Mesh can link the same face across
 *                     banks even if the fraudster changes name / PAN.
 *                     This is the LSH-style fingerprint, NOT the raw face.
 *
 * Privacy guarantee: nothing leaves the browser except salted SHA256
 * hashes (face_lsh, device, ip_subnet, pan, ua) plus aggregated scores
 * (deepfake_score, liveness_score, attack_tags). No frames, no biometric
 * embeddings, no raw PII ever cross the network.
 */

import type { LocalShieldSignals } from './api';
import {
  detectEmulator,
  detectHeadless,
  detectVirtualCamera,
  deviceFingerprint,
  faceLsh,
  ipSubnetFingerprint,
  panHash,
  uaFingerprint,
} from './shieldkyc';

export type LivenessPrompt = 'CENTER' | 'BLINK' | 'TURN_LEFT' | 'TURN_RIGHT';

export interface CaptureFrame {
  time: number;
  imageData: ImageData;
  brightness: number;
  variance: number;
}

export interface LiveScores {
  deepfake_score: number;
  liveness_score: number;
  motion_score: number;
  brightness: number;
  prompt_passed: Record<LivenessPrompt, boolean>;
  attack_tags: string[];
  notes: string[];
}

export interface VideoKycOptions {
  /** How often to sample frames (ms). 200ms = 5fps is enough for liveness. */
  sampleIntervalMs?: number;
  /** How many frames to keep in the rolling buffer for temporal analysis. */
  bufferSize?: number;
  /** Force-fail mode used by demo personas to simulate attacks without real hardware. */
  forcedAttacks?: Partial<LocalShieldSignals>;
  /** Synthetic per-session face id used to derive face_lsh. In production
      this would come from a face embedding model. */
  faceId?: string;
  /** PAN entered by user in the form. */
  pan?: string;
  /** Order of liveness prompts to issue. */
  prompts?: LivenessPrompt[];
  /** Called every time a new frame is sampled and scored. */
  onTick?: (scores: LiveScores) => void;
  /** Called when the engine emits a structured event (prompt change, attack, etc.). */
  onEvent?: (event: VideoKycEvent) => void;
}

export type VideoKycEvent =
  | { type: 'CAMERA_READY'; label: string }
  | { type: 'PROMPT'; prompt: LivenessPrompt; index: number; total: number }
  | { type: 'PROMPT_PASSED'; prompt: LivenessPrompt }
  | { type: 'ATTACK_DETECTED'; tag: string; reason: string }
  | { type: 'ABORTED'; reason: string }
  | { type: 'COMPLETE'; scores: LiveScores };

export interface VideoKycResult {
  passed: boolean;
  scores: LiveScores;
  signals: {
    device?: string;
    ip_subnet?: string;
    face_lsh?: string;
    pan?: string;
    ua?: string;
  };
  local: LocalShieldSignals;
}

const DEFAULT_PROMPTS: LivenessPrompt[] = ['CENTER', 'BLINK', 'TURN_LEFT', 'TURN_RIGHT'];

export class VideoKycEngine {
  private video: HTMLVideoElement;
  private canvas: HTMLCanvasElement;
  private ctx: CanvasRenderingContext2D;
  private opts: Required<Omit<VideoKycOptions, 'forcedAttacks' | 'faceId' | 'pan' | 'onTick' | 'onEvent'>> &
    Pick<VideoKycOptions, 'forcedAttacks' | 'faceId' | 'pan' | 'onTick' | 'onEvent'>;
  private stream: MediaStream | null = null;
  private timer: number | null = null;
  private buffer: CaptureFrame[] = [];
  private currentPromptIndex = 0;
  private promptStartedAt = 0;
  private promptPassed: Record<LivenessPrompt, boolean> = {
    CENTER: false,
    BLINK: false,
    TURN_LEFT: false,
    TURN_RIGHT: false,
  };
  private aborted = false;
  private attacks = new Set<string>();
  private notes: string[] = [];

  constructor(video: HTMLVideoElement, canvas: HTMLCanvasElement, opts: VideoKycOptions = {}) {
    this.video = video;
    this.canvas = canvas;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('2d canvas context unavailable');
    this.ctx = ctx;

    this.opts = {
      sampleIntervalMs: opts.sampleIntervalMs ?? 200,
      bufferSize: opts.bufferSize ?? 30,
      prompts: opts.prompts ?? DEFAULT_PROMPTS,
      forcedAttacks: opts.forcedAttacks,
      faceId: opts.faceId,
      pan: opts.pan,
      onTick: opts.onTick,
      onEvent: opts.onEvent,
    };
  }

  /** Open the camera, abort early if a virtual camera or headless browser is detected. */
  async start(): Promise<void> {
    const virt = await detectVirtualCamera();
    if (virt.detected) {
      this.attacks.add('VIRTUAL_CAMERA');
      this.notes.push(`Virtual camera detected: ${virt.suspectLabels.join(', ')}`);
      this.emit({
        type: 'ATTACK_DETECTED',
        tag: 'VIRTUAL_CAMERA',
        reason: `Virtual camera: ${virt.suspectLabels[0] ?? 'unknown'}`,
      });
      this.aborted = true;
      this.emit({ type: 'ABORTED', reason: 'Virtual camera detected — refusing to start.' });
      return;
    }
    if (detectHeadless()) {
      this.attacks.add('HEADLESS_BROWSER');
      this.notes.push('Headless browser detected.');
      this.emit({ type: 'ATTACK_DETECTED', tag: 'HEADLESS_BROWSER', reason: 'navigator.webdriver / no plugins' });
      this.aborted = true;
      this.emit({ type: 'ABORTED', reason: 'Headless browser detected — refusing to start.' });
      return;
    }
    if (detectEmulator()) {
      this.attacks.add('EMULATOR');
      this.notes.push('Low-resource emulator profile.');
    }

    try {
      this.stream = await navigator.mediaDevices.getUserMedia({
        video: { width: 480, height: 360, facingMode: 'user' },
        audio: false,
      });
    } catch (e: any) {
      this.aborted = true;
      this.emit({ type: 'ABORTED', reason: `Camera permission denied (${e?.name ?? 'error'})` });
      return;
    }

    this.video.srcObject = this.stream;
    await this.video.play().catch(() => {});

    const track = this.stream.getVideoTracks()[0];
    this.emit({ type: 'CAMERA_READY', label: track?.label || 'webcam' });

    this.canvas.width = 160;
    this.canvas.height = 120;

    this.currentPromptIndex = 0;
    this.promptStartedAt = Date.now();
    this.emit({
      type: 'PROMPT',
      prompt: this.opts.prompts[0],
      index: 0,
      total: this.opts.prompts.length,
    });

    this.timer = window.setInterval(() => this.tick(), this.opts.sampleIntervalMs);
  }

  /** Stop everything and tear down the stream. */
  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.stream) {
      this.stream.getTracks().forEach((t) => t.stop());
      this.stream = null;
    }
    this.video.srcObject = null;
  }

  /** Inject a forced attack mid-flow (used by demo personas). */
  injectForcedAttack(partial: Partial<LocalShieldSignals>): void {
    this.opts.forcedAttacks = { ...(this.opts.forcedAttacks ?? {}), ...partial };
    if (partial.attack_tags) partial.attack_tags.forEach((t) => this.attacks.add(t));
  }

  /** Build the full result bundle once the engine has finished. */
  async finalize(): Promise<VideoKycResult> {
    const scores = this.computeScores();
    const result = await this.buildSignalBundle(scores);
    this.emit({ type: 'COMPLETE', scores });
    return result;
  }

  private async tick() {
    if (this.aborted) return;
    if (!this.video.videoWidth || !this.video.videoHeight) return;

    this.ctx.drawImage(this.video, 0, 0, this.canvas.width, this.canvas.height);
    const imageData = this.ctx.getImageData(0, 0, this.canvas.width, this.canvas.height);
    const { brightness, variance } = analyseFrame(imageData);
    const frame: CaptureFrame = { time: Date.now(), imageData, brightness, variance };
    this.buffer.push(frame);
    if (this.buffer.length > this.opts.bufferSize) this.buffer.shift();

    this.maybeAdvancePrompt(frame);

    const scores = this.computeScores();
    this.opts.onTick?.(scores);
  }

  /** Each prompt is held for ~2.5 s and considered "passed" if motion confirms.
   *  In a production build this is replaced by a head-pose / blink ONNX model. */
  private maybeAdvancePrompt(frame: CaptureFrame) {
    const elapsed = Date.now() - this.promptStartedAt;
    if (elapsed < 2500) return;

    const motion = recentMotion(this.buffer);
    const current = this.opts.prompts[this.currentPromptIndex];
    let passed = false;
    if (current === 'CENTER') passed = motion < 8 && frame.brightness > 30;
    else if (current === 'BLINK') passed = motion > 2;
    else if (current === 'TURN_LEFT' || current === 'TURN_RIGHT') passed = motion > 4;
    else passed = true;

    if (this.opts.forcedAttacks?.liveness_score !== undefined && this.opts.forcedAttacks.liveness_score < 0.4) {
      passed = false;
    }

    this.promptPassed[current] = passed;
    this.emit({ type: 'PROMPT_PASSED', prompt: current });

    this.currentPromptIndex += 1;
    this.promptStartedAt = Date.now();

    if (this.currentPromptIndex < this.opts.prompts.length) {
      this.emit({
        type: 'PROMPT',
        prompt: this.opts.prompts[this.currentPromptIndex],
        index: this.currentPromptIndex,
        total: this.opts.prompts.length,
      });
    }
  }

  private computeScores(): LiveScores {
    const last = this.buffer[this.buffer.length - 1];
    const motion = this.buffer.length > 1 ? recentMotion(this.buffer) : 0;
    const brightness = last?.brightness ?? 0;

    const promptResults = this.opts.prompts.map((p) => this.promptPassed[p]);
    const passedCount = promptResults.filter(Boolean).length;
    const promptScore = promptResults.length ? passedCount / promptResults.length : 0;
    const motionScore = clamp(motion / 12, 0, 1);
    let liveness_score = 0.4 * motionScore + 0.6 * promptScore;
    if (brightness < 25) liveness_score *= 0.6;
    liveness_score = clamp(liveness_score, 0, 1);

    let deepfake_score = 0;
    if (this.attacks.has('VIRTUAL_CAMERA')) deepfake_score = Math.max(deepfake_score, 0.85);
    if (motion > 0 && motion < 0.5 && this.buffer.length > 5) deepfake_score = Math.max(deepfake_score, 0.45);
    const variances = this.buffer.map((f) => f.variance);
    if (variances.length > 5) {
      const mean = variances.reduce((a, b) => a + b, 0) / variances.length;
      const spread = Math.sqrt(variances.reduce((a, b) => a + (b - mean) ** 2, 0) / variances.length);
      if (spread < 1.5) deepfake_score = Math.max(deepfake_score, 0.35);
    }
    if (this.opts.forcedAttacks?.deepfake_score !== undefined) {
      deepfake_score = this.opts.forcedAttacks.deepfake_score;
    }
    if (this.opts.forcedAttacks?.liveness_score !== undefined) {
      liveness_score = this.opts.forcedAttacks.liveness_score;
    }
    if (this.opts.forcedAttacks?.virtual_camera_detected) {
      this.attacks.add('VIRTUAL_CAMERA');
    }
    if (this.opts.forcedAttacks?.attack_tags) {
      this.opts.forcedAttacks.attack_tags.forEach((t) => this.attacks.add(t));
    }

    return {
      deepfake_score,
      liveness_score,
      motion_score: motionScore,
      brightness,
      prompt_passed: { ...this.promptPassed },
      attack_tags: Array.from(this.attacks),
      notes: [...this.notes],
    };
  }

  private async buildSignalBundle(scores: LiveScores): Promise<VideoKycResult> {
    const [device, ip_subnet, face_lsh_v, pan_h, ua] = await Promise.all([
      deviceFingerprint(),
      ipSubnetFingerprint(),
      faceLsh(this.opts.faceId),
      panHash(this.opts.pan),
      uaFingerprint(),
    ]);

    const local: LocalShieldSignals = {
      deepfake_score: scores.deepfake_score,
      liveness_score: scores.liveness_score,
      virtual_camera_detected:
        scores.attack_tags.includes('VIRTUAL_CAMERA') || !!this.opts.forcedAttacks?.virtual_camera_detected,
      emulator_detected: scores.attack_tags.includes('EMULATOR'),
      headless_browser: scores.attack_tags.includes('HEADLESS_BROWSER'),
      attack_tags: scores.attack_tags,
    };

    const allPromptsOk = Object.values(scores.prompt_passed).every(Boolean);
    const passed =
      !this.aborted &&
      allPromptsOk &&
      local.liveness_score >= 0.6 &&
      local.deepfake_score < 0.5 &&
      !local.virtual_camera_detected &&
      !local.headless_browser;

    return {
      passed,
      scores,
      signals: { device, ip_subnet, face_lsh: face_lsh_v, pan: pan_h, ua },
      local,
    };
  }

  private emit(ev: VideoKycEvent) {
    this.opts.onEvent?.(ev);
  }
}

function analyseFrame(img: ImageData): { brightness: number; variance: number } {
  const data = img.data;
  let sum = 0;
  let sumSq = 0;
  let count = 0;
  for (let i = 0; i < data.length; i += 16) {
    const lum = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
    sum += lum;
    sumSq += lum * lum;
    count += 1;
  }
  const mean = count ? sum / count : 0;
  const variance = count ? sumSq / count - mean * mean : 0;
  return { brightness: mean, variance: Math.max(0, variance) };
}

function recentMotion(buffer: CaptureFrame[]): number {
  if (buffer.length < 2) return 0;
  const a = buffer[buffer.length - 2].imageData.data;
  const b = buffer[buffer.length - 1].imageData.data;
  let diff = 0;
  let n = 0;
  for (let i = 0; i < a.length; i += 32) {
    diff += Math.abs(a[i] - b[i]);
    n += 1;
  }
  return n ? diff / n : 0;
}

function clamp(v: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, v));
}

export const PROMPT_TEXT: Record<LivenessPrompt, string> = {
  CENTER: 'Look straight at the camera',
  BLINK: 'Blink twice',
  TURN_LEFT: 'Slowly turn your head LEFT',
  TURN_RIGHT: 'Slowly turn your head RIGHT',
};
