/**
 * Bank-side orchestrator for the Video KYC + Mesh + Wallet flow.
 *
 * One function — `runVideoKycSession` — is intentionally NOT here, because
 * the actual video capture is React-driven. Instead, this file exposes:
 *
 *   precheckBeforeCapture()  → call mesh /precheck with the SDK signals
 *                              before a single frame of video is captured.
 *   reportAndIssue()         → after capture is complete, report to mesh,
 *                              and (on APPROVED) auto-issue a TrustID VC
 *                              into the wallet.
 *
 * These two calls bracket the <VideoKycCapture /> component in the page.
 */

import type { LocalShieldSignals, PrecheckResponse, ReportResponse, SignalBundle } from './api';
import { api } from './api';
import { saveCredential } from './wallet';

export interface PrecheckArgs {
  bankId: string;
  bankName: string;
  signals: SignalBundle;
  local: LocalShieldSignals;
}

export interface ReportArgs extends PrecheckArgs {
  finalDecision: 'APPROVED' | 'REJECTED' | 'BLOCKED';
}

export interface IssueArgs {
  bankId: string;
  bankName: string;
  fullName: string;
  dob: string;
  age: number;
  riskTier: string;
  sessionId?: string;
}

export async function precheckBeforeCapture(args: PrecheckArgs): Promise<PrecheckResponse> {
  return api.precheck(args.bankId, args.bankName, args.signals, args.local);
}

export async function reportAndIssue(
  reportArgs: ReportArgs,
  issueArgs?: IssueArgs,
): Promise<{ report: ReportResponse; vcId?: string }> {
  const report = await api.report(
    reportArgs.bankId,
    reportArgs.bankName,
    reportArgs.signals,
    reportArgs.local,
    reportArgs.finalDecision,
  );

  let vcId: string | undefined;
  if (reportArgs.finalDecision === 'APPROVED' && issueArgs) {
    const holderDid = `did:key:${issueArgs.fullName.toLowerCase().replace(/\s+/g, '-')}-demo`;
    const issued = await fetch('/api/credentials/issue', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        bank_id: issueArgs.bankId,
        bank_name: issueArgs.bankName,
        holder_did: holderDid,
        full_name: issueArgs.fullName,
        dob: issueArgs.dob,
        age: issueArgs.age,
        pan_verified: true,
        aadhaar_verified: true,
        biometric_bound: true,
        risk_tier: issueArgs.riskTier,
        kyc_level: 'FULL',
        session_id: issueArgs.sessionId ?? report.session_id,
      }),
    }).then((r) => r.json());

    if (issued.vc) {
      await saveCredential({
        vc: issued.vc,
        wallet_secret: issued.wallet_secret,
        holder_did: holderDid,
        issuer_bank: issueArgs.bankName,
      });
      vcId = issued.vc.id as string;
    }
  }
  return { report, vcId };
}
