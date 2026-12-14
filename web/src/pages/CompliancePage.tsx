import { useState } from "react";

export function CompliancePage() {
  const [framework, setFramework] = useState("nist_csf_2_0");

  return (
    <section className="page-shell">
      <div className="banner-warning" role="alert">
        Evidence mapping only — not a certification.
      </div>
      <header className="page-header">
        <h1>Compliance Evidence Mapping</h1>
        <select value={framework} onChange={(e) => setFramework(e.target.value)}>
          <option value="nist_csf_2_0">NIST CSF 2.0</option>
          <option value="cis_controls_v8">CIS Controls v8</option>
          <option value="soc2_tsc">SOC 2 TSC</option>
          <option value="iso27001_2022_annex_a">ISO/IEC 27001:2022 Annex A</option>
          <option value="owasp">OWASP Top 10</option>
        </select>
      </header>
    </section>
  );
}
