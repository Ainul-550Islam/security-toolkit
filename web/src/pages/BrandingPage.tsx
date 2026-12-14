import { useState } from "react";

export function BrandingPage() {
  const [displayName, setDisplayName] = useState("Security Assessment Report");
  const [primaryColor, setPrimaryColor] = useState("#1E293B");

  return (
    <section className="page-shell">
      <header className="page-header">
        <h1>White-Label Branding</h1>
        <p>Configure tenant report header, colors, and validated PNG/JPEG logo.</p>
      </header>
      <div className="card">
        <label>
          Display Name
          <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={120} />
        </label>
        <label>
          Primary Color
          <input value={primaryColor} onChange={(e) => setPrimaryColor(e.target.value)} maxLength={7} />
        </label>
      </div>
    </section>
  );
}
