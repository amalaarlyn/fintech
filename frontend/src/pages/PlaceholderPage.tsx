import { Link } from 'react-router-dom';

export default function PlaceholderPage({ title, blurb }: { title: string; blurb: string }) {
  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>{title}</h1>
          <div className="sub">{blurb}</div>
        </div>
      </div>
      <div className="card">
        <p style={{ color: 'var(--fg-dim)' }}>
          This page is not yet implemented in the frontend. The <code>/bank-a</code> page is live with the full
          Video KYC feature. Continue there to see the engine, ShieldKYC SDK, and KYC Mesh in action.
        </p>
        <Link to="/bank-a" className="btn btn-primary" style={{ marginTop: 12 }}>
          Open TrustBank →
        </Link>
      </div>
    </div>
  );
}
