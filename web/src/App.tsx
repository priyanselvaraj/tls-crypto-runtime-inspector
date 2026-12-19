import { useEffect, useState } from "react";
import { Globe, Lock, Server, ShieldAlert, ShieldCheck } from "lucide-react";
import { tlsApi } from "./api";
import type { TlsInspection } from "./types";

const SAMPLE_LEGACY_K8S = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy-payment-ingress
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.1 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ciphers: "TLS_RSA_WITH_AES_128_CBC_SHA"
spec:
  tls:
    - hosts:
        - pay.example.com
      secretName: pay-tls-secret`;

const SAMPLE_PQC_K8S = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pqc-edge-ingress
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "X25519MLKEM768"
spec:
  tls:
    - hosts:
        - edge.example.com
      secretName: pqc-edge-cert`;

export function App() {
  const [envName, setEnvName] = useState("production");
  const [host, setHost] = useState("github.com");
  const [port, setPort] = useState(443);
  const [yamlContent, setYamlContent] = useState(SAMPLE_LEGACY_K8S);
  const [inspections, setInspections] = useState<TlsInspection[]>([]);
  const [active, setActive] = useState<TlsInspection | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    tlsApi
      .listInspections()
      .then((list) => {
        setInspections(list);
        if (list.length > 0) setActive(list[0]);
      })
      .catch(() => {
        /* wait for first probe */
      });
  }, []);

  async function handleProbe(targetHost = host, targetPort = port) {
    setBusy(true);
    setError(null);
    try {
      const result = await tlsApi.probe(targetHost, targetPort, envName);
      setActive(result);
      setInspections((prev) => [result, ...prev.filter((i) => i.id !== result.id)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "TLS probe failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleInspectK8s() {
    setBusy(true);
    setError(null);
    try {
      const result = await tlsApi.inspectK8s(yamlContent, envName);
      setActive(result);
      setInspections((prev) => [result, ...prev.filter((i) => i.id !== result.id)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "K8s YAML inspection failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Lock size={20} />
          </div>
          <div>
            <h1>TLS &amp; Crypto Runtime Inspector</h1>
            <p>Live Endpoint Handshake, X.509 &amp; Kubernetes Ingress PQC Auditor</p>
          </div>
        </div>
        <select
          className="control-select"
          value={envName}
          onChange={(e) => setEnvName(e.target.value)}
        >
          <option value="production">production</option>
          <option value="staging">staging</option>
          <option value="dev">dev</option>
        </select>
      </header>

      {error && <div className="banner-error">{error}</div>}

      <div className="grid-2">
        <div className="card">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
            <Globe size={18} color="#38bdf8" />
            <h3 style={{ margin: 0 }}>Live TLS &amp; Certificate Probe</h3>
          </div>
          <div className="row">
            <input
              className="control-input"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="Hostname (e.g. github.com)"
            />
            <input
              className="control-input"
              type="number"
              style={{ width: 92, flex: "none" }}
              value={port}
              onChange={(e) => setPort(Number(e.target.value) || 443)}
            />
            <button className="btn btn-primary" disabled={busy} onClick={() => void handleProbe()}>
              Probe TLS
            </button>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {["github.com", "cloudflare.com", "expired.badssl.com"].map((preset) => (
              <button
                key={preset}
                className="btn"
                disabled={busy}
                onClick={() => {
                  setHost(preset);
                  setPort(443);
                  void handleProbe(preset, 443);
                }}
              >
                {preset}
              </button>
            ))}
          </div>
        </div>

        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Server size={18} color="#818cf8" />
              <h3 style={{ margin: 0 }}>Kubernetes Ingress YAML Inspector</h3>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="btn" onClick={() => setYamlContent(SAMPLE_LEGACY_K8S)}>
                Legacy
              </button>
              <button className="btn" onClick={() => setYamlContent(SAMPLE_PQC_K8S)}>
                PQC-Ready
              </button>
            </div>
          </div>
          <textarea
            className="control-input k8s-textarea"
            value={yamlContent}
            onChange={(e) => setYamlContent(e.target.value)}
          />
          <div style={{ marginTop: 10, display: "flex", justifyContent: "flex-end" }}>
            <button className="btn btn-primary" disabled={busy} onClick={() => void handleInspectK8s()}>
              Inspect K8s YAML
            </button>
          </div>
        </div>
      </div>

      {active && (
        <div className="card" style={{ marginBottom: 20 }}>
          <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
            <div>
              <div className="card-label">Inspection Result ({active.environmentName})</div>
              <h2 style={{ margin: 0 }}>
                {active.target}
                {active.port && active.sourceType === "LIVE_ENDPOINT" ? `:${active.port}` : ""}
              </h2>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span className={`badge sev-${active.riskLevel}`}>{active.riskLevel}</span>
              <span className="badge badge-pqc">Score: {active.quantumReadinessScore.toFixed(0)} / 100</span>
              {active.pqcHybridNegotiated ? (
                <span className="badge badge-ok">
                  <ShieldCheck size={12} /> PQC Hybrid Ready
                </span>
              ) : (
                <span className="badge sev-HIGH">
                  <ShieldAlert size={12} /> Classical Key Exchange
                </span>
              )}
            </div>
          </div>

          <div className="kpi-grid">
            <div className="card" style={{ background: "var(--panel-2)" }}>
              <div className="card-label">Protocol &amp; Cipher</div>
              <strong>{active.tlsVersion ?? "N/A"}</strong>
              <div style={{ color: "var(--muted)", fontSize: "0.8rem" }}>{active.cipherSuite ?? "N/A"}</div>
            </div>
            <div className="card" style={{ background: "var(--panel-2)" }}>
              <div className="card-label">Key Exchange</div>
              <strong>{active.keyExchange ?? "N/A"}</strong>
            </div>
            <div className="card" style={{ background: "var(--panel-2)" }}>
              <div className="card-label">Certificate Public Key</div>
              <strong>
                {active.certKeyAlgorithm
                  ? `${active.certKeyAlgorithm}${active.certKeyBits ? `-${active.certKeyBits}` : ""}`
                  : "Manifest / N/A"}
              </strong>
              <div style={{ color: "var(--muted)", fontSize: "0.78rem" }}>
                {active.daysUntilExpiry != null ? `Expires in ${active.daysUntilExpiry} day(s)` : active.certSubject ?? ""}
              </div>
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Recommendation</th>
                </tr>
              </thead>
              <tbody>
                {active.findings.map((f, idx) => (
                  <tr key={`${f.ruleId}-${idx}`}>
                    <td><code>{f.ruleId}</code></td>
                    <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                    <td>
                      <strong>{f.title}</strong>
                      <div style={{ color: "var(--muted)", fontSize: "0.82rem" }}>{f.detail}</div>
                    </td>
                    <td style={{ color: "#bae6fd", fontSize: "0.84rem" }}>{f.recommendation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {inspections.length > 0 && (
        <div className="card">
          <div className="card-label">Inspection History ({inspections.length})</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Environment</th>
                  <th>Source</th>
                  <th>Target</th>
                  <th>Protocol</th>
                  <th>Score</th>
                  <th>Risk</th>
                </tr>
              </thead>
              <tbody>
                {inspections.map((item) => (
                  <tr
                    key={item.id}
                    className={active?.id === item.id ? "selected-row" : ""}
                    onClick={() => setActive(item)}
                  >
                    <td>{item.environmentName}</td>
                    <td>{item.sourceType}</td>
                    <td><strong>{item.target}</strong></td>
                    <td>{item.tlsVersion ?? "-"}</td>
                    <td>{item.quantumReadinessScore.toFixed(0)} / 100</td>
                    <td><span className={`badge sev-${item.riskLevel}`}>{item.riskLevel}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
