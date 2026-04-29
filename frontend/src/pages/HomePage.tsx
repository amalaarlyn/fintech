import { Link } from 'react-router-dom';

export default function HomePage() {
  return (
    <div className="page">
      <div className="home-hero">
        <h1>
          Verify once. <span className="accent">Reuse everywhere.</span>
        </h1>
        <p>
          Every bank installs <strong>ShieldKYC</strong>. ShieldKYC anonymously feeds the{' '}
          <strong>KYC Mesh</strong>. The mesh blocks fraudsters at the second bank they walk into — and lets
          honest users carry one strong, document-free credential to every regulated institution.
        </p>
      </div>

      <div className="home-grid">
        <Link to="/bank-a" className="home-card">
          <div className="role-tag">Issuer Bank</div>
          <h3>TrustBank</h3>
          <p>Run a fresh Video KYC. ShieldKYC catches deepfake / virtual-camera attacks live; the mesh records the session and a TrustID credential is auto-issued to your wallet.</p>
          <div className="arrow">Open onboarding →</div>
        </Link>
        <Link to="/bank-b" className="home-card">
          <div className="role-tag">Verifier Bank</div>
          <h3>FinNext</h3>
          <p>Either run your own Video KYC (and watch the mesh block a known fraudster), or simply present a TrustID credential — no documents re-uploaded.</p>
          <div className="arrow">Open onboarding →</div>
        </Link>
        <Link to="/mesh" className="home-card">
          <div className="role-tag">Regulator / Network</div>
          <h3>Mesh Ops Console</h3>
          <p>See every bank's sessions, fraud cluster graph, and the SHA256 audit chain. One click to verify the chain end-to-end; tamper a row and watch it break.</p>
          <div className="arrow">Open console →</div>
        </Link>
      </div>

      <div className="steps">
        <h2>How the demo flows</h2>
        <div className="step-row">
          <div className="num">1</div>
          <div className="text"><strong>TrustBank →</strong> Priya completes Video KYC. ShieldKYC scores live; session is APPROVED; a TrustID credential is issued into her wallet (no plaintext name or DOB stored on the credential).</div>
        </div>
        <div className="step-row">
          <div className="num">2</div>
          <div className="text"><strong>TrustBank →</strong> Vikram (deepfake persona) tries the same flow. Virtual camera is detected before the camera even opens; mesh records the fraud signature.</div>
        </div>
        <div className="step-row">
          <div className="num">3</div>
          <div className="text"><strong>FinNext →</strong> Vikram returns with a brand-new name and PAN. The mesh recognises the device + face hashes from TrustBank and BLOCKs before any video starts.</div>
        </div>
        <div className="step-row">
          <div className="num">4</div>
          <div className="text"><strong>FinNext →</strong> Priya opens the same app and chooses "Verify with TrustID". One consent screen, one cryptographic presentation, no documents — onboarded in &lt;10 seconds.</div>
        </div>
      </div>
    </div>
  );
}
