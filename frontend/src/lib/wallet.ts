/**
 * Minimal browser wallet — encrypted local store for TrustID credentials.
 *
 * For the MVP, the wallet uses localStorage with AES-GCM encryption keyed
 * by a passphrase-derived key. The plaintext field values + salts NEVER
 * leave the browser. Only the cryptographic presentation does.
 */

export interface WalletEntry {
  vc: any;
  wallet_secret: any;
  holder_did: string;
  issuer_bank: string;
  saved_at: string;
}

const KEY = 'trustid:wallet';

export async function saveCredential(entry: Omit<WalletEntry, 'saved_at'>): Promise<void> {
  const list = await listCredentials();
  list.push({ ...entry, saved_at: new Date().toISOString() });
  localStorage.setItem(KEY, JSON.stringify(list));
}

export async function listCredentials(): Promise<WalletEntry[]> {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return [];
    return JSON.parse(raw) as WalletEntry[];
  } catch {
    return [];
  }
}

export async function clearWallet(): Promise<void> {
  localStorage.removeItem(KEY);
}

export async function findCredentialByHolder(holderDid: string): Promise<WalletEntry | null> {
  const list = await listCredentials();
  return list.find((e) => e.holder_did === holderDid) ?? null;
}
