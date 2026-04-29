import { NavLink, Route, Routes } from 'react-router-dom';
import HomePage from './pages/HomePage';
import BankAPage from './pages/BankAPage';
import PlaceholderPage from './pages/PlaceholderPage';
import { api } from './lib/api';
import { clearWallet } from './lib/wallet';

export default function App() {
  const reset = async () => {
    if (!window.confirm('Wipe mesh database and local wallet?')) return;
    await api.reset();
    await clearWallet();
    window.location.reload();
  };

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          🛡️ TrustID <span className="accent">· KYC Mesh</span>
        </div>
        <nav>
          <NavLink to="/" end className={({ isActive }) => (isActive ? 'active' : '')}>
            Home
          </NavLink>
          <NavLink to="/bank-a" className={({ isActive }) => (isActive ? 'active' : '')}>
            TrustBank
          </NavLink>
          <NavLink to="/bank-b" className={({ isActive }) => (isActive ? 'active' : '')}>
            FinNext
          </NavLink>
          <NavLink to="/wallet" className={({ isActive }) => (isActive ? 'active' : '')}>
            Wallet
          </NavLink>
          <NavLink to="/mesh" className={({ isActive }) => (isActive ? 'active' : '')}>
            Mesh Console
          </NavLink>
        </nav>
        <button className="reset" onClick={reset}>
          Reset demo
        </button>
      </header>

      <Routes>
        <Route path="/" element={<HomePage />} />
        <Route path="/bank-a" element={<BankAPage />} />
        <Route
          path="/bank-b"
          element={
            <PlaceholderPage
              title="FinNext — Onboarding"
              blurb="Verifier bank that either runs its own Video KYC or accepts a TrustID credential. Coming next."
            />
          }
        />
        <Route
          path="/wallet"
          element={
            <PlaceholderPage
              title="TrustID Wallet"
              blurb="View your credentials, see consent history, revoke anytime. Coming next."
            />
          }
        />
        <Route
          path="/mesh"
          element={
            <PlaceholderPage
              title="Mesh Ops Console"
              blurb="Live cluster graph, sessions feed, audit chain verifier. Coming next."
            />
          }
        />
      </Routes>
    </div>
  );
}
