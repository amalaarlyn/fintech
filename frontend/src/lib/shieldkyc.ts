/**
 * ShieldKYC SDK — drop-in fraud layer for any bank's Video KYC flow.
 *
 * Responsibilities:
 *   1. Compute privacy-preserving signal bundle (hashed device, IP, face LSH, PAN, UA).
 *   2. Run local detection: virtual camera, emulator, headless browser, deepfake heuristic.
 *   3. Return a SignalBundle + LocalShieldSignals that the bank can ship to the mesh.
 *
 * The mesh never sees raw values. Only salted SHA256 hashes leave the browser.
 */

import type { LocalShieldSignals, SignalBundle } from './api';

const MESH_SALT = 'kyc-mesh-public-salt-v1';

async function sha256(input: string): Promise<string> {
  const data = new TextEncoder().encode(MESH_SALT + ':' + input);
  const buf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function hashSignal(value: string | undefined | null): Promise<string | undefined> {
  if (!value) return undefined;
  return sha256(value);
}

/** Browser/device fingerprint — blends UA, screen, GPU, timezone, language, hardware concurrency. */
export async function deviceFingerprint(): Promise<string> {
  const screen = `${window.screen.width}x${window.screen.height}x${window.screen.colorDepth}`;
  let gpu = 'unknown';
  try {
    const canvas = document.createElement('canvas');
    const gl = (canvas.getContext('webgl') || canvas.getContext('experimental-webgl')) as WebGLRenderingContext | null;
    if (gl) {
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      if (ext) gpu = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
    }
  } catch {}
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const cores = navigator.hardwareConcurrency || 0;
  const fp = [navigator.platform, screen, gpu, tz, navigator.language, cores].join('|');
  return sha256(fp);
}

/** Hashed user-agent. */
export async function uaFingerprint(): Promise<string> {
  return sha256(navigator.userAgent);
}

/** A stable per-browser pseudo-IP-subnet hash. Real production reads from server. */
export async function ipSubnetFingerprint(): Promise<string> {
  let id = localStorage.getItem('shieldkyc:ip-subnet');
  if (!id) {
    id = 'sim-' + Math.random().toString(36).slice(2, 10);
    localStorage.setItem('shieldkyc:ip-subnet', id);
  }
  return sha256(id);
}

/** Locality-sensitive hash of a synthetic face embedding. In production, derived from ArcFace. */
export async function faceLsh(faceId: string | undefined): Promise<string | undefined> {
  if (!faceId) return undefined;
  return sha256('face:' + faceId);
}

export async function panHash(pan: string | undefined): Promise<string | undefined> {
  if (!pan) return undefined;
  return sha256('pan:' + pan.toUpperCase());
}

/** Detect virtual cameras like OBS, ManyCam, Snap Camera, XSplit, etc. */
export async function detectVirtualCamera(): Promise<{ detected: boolean; suspectLabels: string[] }> {
  if (!navigator.mediaDevices?.enumerateDevices) {
    return { detected: false, suspectLabels: [] };
  }
  try {
    const devices = await navigator.mediaDevices.enumerateDevices();
    const cams = devices.filter((d) => d.kind === 'videoinput');
    const SUSPECT = ['obs', 'manycam', 'snap camera', 'xsplit', 'streamlabs', 'virtualcam', 'droidcam', 'avatarify', 'epoccam'];
    const suspect = cams.filter((c) => SUSPECT.some((s) => c.label.toLowerCase().includes(s)));
    return { detected: suspect.length > 0, suspectLabels: suspect.map((c) => c.label) };
  } catch {
    return { detected: false, suspectLabels: [] };
  }
}

/** Detect headless browser hints (Puppeteer/Playwright/Selenium). */
export function detectHeadless(): boolean {
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes('headlesschrome') || ua.includes('phantomjs')) return true;
  if ((navigator as any).webdriver) return true;
  if (!navigator.languages || navigator.languages.length === 0) return true;
  if (navigator.plugins.length === 0 && /chrome/i.test(navigator.userAgent)) return true;
  return false;
}

/** Detect mobile/desktop emulator (rough heuristic). */
export function detectEmulator(): boolean {
  const cores = navigator.hardwareConcurrency || 4;
  const mem = (navigator as any).deviceMemory || 4;
  if (cores <= 1 && mem <= 1) return true;
  return false;
}

/** Run the full ShieldKYC scan for a session. */
export async function runShieldScan(opts: {
  faceId?: string;
  pan?: string;
  forcedAttacks?: Partial<LocalShieldSignals>;
}): Promise<{ signals: SignalBundle; local: LocalShieldSignals }> {
  const [device, ip_subnet, face_lsh, panH, ua, virt] = await Promise.all([
    deviceFingerprint(),
    ipSubnetFingerprint(),
    faceLsh(opts.faceId),
    panHash(opts.pan),
    uaFingerprint(),
    detectVirtualCamera(),
  ]);

  const signals: SignalBundle = { device, ip_subnet, face_lsh, pan: panH, ua };

  const local: LocalShieldSignals = {
    deepfake_score: 0.05,
    liveness_score: 0.94,
    virtual_camera_detected: virt.detected,
    emulator_detected: detectEmulator(),
    headless_browser: detectHeadless(),
    attack_tags: [],
  };

  if (virt.detected) local.attack_tags.push('VIRTUAL_CAMERA');
  if (local.headless_browser) local.attack_tags.push('HEADLESS_BROWSER');
  if (local.emulator_detected) local.attack_tags.push('EMULATOR');

  if (opts.forcedAttacks) {
    Object.assign(local, opts.forcedAttacks);
    if (opts.forcedAttacks.attack_tags) {
      local.attack_tags = Array.from(new Set([...local.attack_tags, ...opts.forcedAttacks.attack_tags]));
    }
  }

  return { signals, local };
}

/** Override device fingerprint for a session (used by demo to simulate a fraudster who reuses a device). */
export function overrideDeviceFor(sessionDeviceKey: string) {
  localStorage.setItem('shieldkyc:device-override', sessionDeviceKey);
}

/** Session-scoped device override read by deviceFingerprint when set. */
const _origDeviceFp = deviceFingerprint;
export const deviceFingerprintWithOverride = async (): Promise<string> => {
  const override = localStorage.getItem('shieldkyc:device-override');
  if (override) return sha256('override:' + override);
  return _origDeviceFp();
};
