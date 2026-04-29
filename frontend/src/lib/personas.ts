import type { LocalShieldSignals } from './api';

export interface Persona {
  id: string;
  name: string;
  meta: string;
  pan: string;
  faceId: string;
  deviceKey: string;
  ipKey: string;
  uaKey: string;
  forcedAttacks?: Partial<LocalShieldSignals>;
  tag: 'clean' | 'fraud' | 'risk';
  storyHint: string;
}

export const PERSONAS: Persona[] = [
  {
    id: 'priya',
    name: 'Priya Sharma',
    meta: '34 • Bengaluru • genuine applicant',
    pan: 'ABCPS1234D',
    faceId: 'face-priya-genuine',
    deviceKey: 'macbook-priya',
    ipKey: 'home-priya-ka',
    uaKey: 'chrome-mac-1',
    tag: 'clean',
    storyHint: 'Standard onboarding — should pass cleanly.',
  },
  {
    id: 'rahul',
    name: 'Rahul Mehta',
    meta: '42 • Mumbai • genuine applicant',
    pan: 'EFGPM5678H',
    faceId: 'face-rahul-genuine',
    deviceKey: 'iphone-rahul',
    ipKey: 'home-rahul-mh',
    uaKey: 'safari-ios-1',
    tag: 'clean',
    storyHint: 'Second genuine applicant, different device + face.',
  },
  {
    id: 'vikram-a',
    name: 'Vikram (deepfake)',
    meta: 'Fraudster • deepfake video + virtual camera',
    pan: 'XXFPV0001K',
    faceId: 'face-vikram-attacker',
    deviceKey: 'attacker-rig-7',
    ipKey: 'attacker-vpn-9',
    uaKey: 'attacker-chrome-1',
    forcedAttacks: {
      deepfake_score: 0.93,
      liveness_score: 0.18,
      virtual_camera_detected: true,
      attack_tags: ['DEEPFAKE', 'VIRTUAL_CAMERA'],
    },
    tag: 'fraud',
    storyHint: 'Deepfake injection via OBS Virtual Camera. ShieldKYC blocks locally.',
  },
  {
    id: 'vikram-b',
    name: 'Vikram (new identity)',
    meta: 'Same fraudster — new name, new PAN',
    pan: 'XXSPV0002M',
    faceId: 'face-vikram-attacker',
    deviceKey: 'attacker-rig-7',
    ipKey: 'attacker-vpn-9',
    uaKey: 'attacker-chrome-1',
    tag: 'fraud',
    storyHint: 'Tries Bank B with a fake new identity. The mesh recognizes the device + face from Bank A.',
  },
  {
    id: 'lakshmi',
    name: 'Lakshmi Iyer',
    meta: '51 • Chennai • near-threshold case',
    pan: 'GHIPL9012N',
    faceId: 'face-lakshmi-genuine',
    deviceKey: 'lenovo-lakshmi',
    ipKey: 'home-lakshmi-tn',
    uaKey: 'firefox-win-1',
    forcedAttacks: { liveness_score: 0.55, deepfake_score: 0.32 },
    tag: 'risk',
    storyHint: 'Borderline liveness — flagged for review, not blocked.',
  },
];

export const personaById = (id: string) => PERSONAS.find((p) => p.id === id);
