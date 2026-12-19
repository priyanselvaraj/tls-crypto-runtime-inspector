use anyhow::Context;
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
#[allow(dead_code)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TlsFinding {
    rule_id: &'static str,
    severity: Severity,
    title: &'static str,
    detail: String,
    recommendation: &'static str,
}

#[derive(Debug, Parser)]
#[command(
    name = "tls-inspect",
    version,
    about = "TLS & Crypto Runtime Inspector — check live TLS endpoints and Kubernetes Ingress YAML for PQC readiness"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Probe a live TLS endpoint via the runtime inspector API
    Probe {
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long, default_value = "production")]
        env: String,
        #[arg(long, default_value = "http://127.0.0.1:8081")]
        api_url: String,
    },
    /// Inspect a Kubernetes Ingress / Gateway YAML manifest
    K8s {
        file: PathBuf,
        #[arg(long, default_value = "production")]
        env: String,
        #[arg(long)]
        api_url: Option<String>,
    },
}

fn inspect_k8s_yaml_local(yaml: &str) -> Vec<TlsFinding> {
    let upper = yaml.to_uppercase();
    let mut findings = Vec::new();

    if upper.contains("TLSV1.0")
        || upper.contains("TLSV1.1")
        || upper.contains("SSLV3")
        || upper.contains("TLSV1 ")
    {
        findings.push(TlsFinding {
            rule_id: "K8S-TLS-001",
            severity: Severity::Critical,
            title: "Deprecated TLS 1.0 / 1.1 enabled in Kubernetes manifest",
            detail: "Manifest configures legacy TLSv1.0/1.1 or SSLv3 protocols.".to_string(),
            recommendation: "Enforce TLSv1.3 minimum on the Ingress/Gateway annotations.",
        });
    }

    if upper.contains("RC4")
        || upper.contains("3DES")
        || upper.contains("RSA_WITH_")
        || upper.contains("MD5")
    {
        findings.push(TlsFinding {
            rule_id: "K8S-TLS-003",
            severity: Severity::Critical,
            title: "Weak or static-RSA cipher suite configured",
            detail: "Manifest lists RC4, 3DES, MD5, or static RSA cipher suites.".to_string(),
            recommendation: "Use TLS 1.3 AEAD suites and hybrid X25519MLKEM768.",
        });
    }

    if !upper.contains("TLS:") {
        findings.push(TlsFinding {
            rule_id: "K8S-TLS-005",
            severity: Severity::Critical,
            title: "Missing spec.tls section",
            detail: "No TLS certificate block detected in Kubernetes manifest.".to_string(),
            recommendation: "Configure spec.tls with cert-manager and TLS 1.3.",
        });
    }

    if !upper.contains("MLKEM") && !upper.contains("KYBER") {
        findings.push(TlsFinding {
            rule_id: "K8S-TLS-006",
            severity: Severity::High,
            title: "No PQC hybrid key exchange configured",
            detail: "Manifest does not configure X25519MLKEM768 / ML-KEM hybrid groups.".to_string(),
            recommendation: "Add X25519MLKEM768 (NIST FIPS 203) to TLS curve/group settings.",
        });
    }

    findings
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Probe { host, port, env, api_url } => {
            let endpoint = format!("{}/api/v1/tls/probe", api_url.trim_end_matches('/'));
            let resp = ureq::post(&endpoint)
                .send_json(json!({
                    "host": host,
                    "port": port,
                    "environmentName": env,
                }))
                .with_context(|| format!("Failed to probe TLS via {endpoint}"))?;
            let body: serde_json::Value = resp.into_json()?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            Ok(())
        }
        Commands::K8s { file, env, api_url } => {
            let yaml = fs::read_to_string(&file)
                .with_context(|| format!("Failed to read {}", file.display()))?;
            if let Some(base_url) = api_url {
                let endpoint = format!("{}/api/v1/tls/inspect-k8s", base_url.trim_end_matches('/'));
                let resp = ureq::post(&endpoint)
                    .send_json(json!({
                        "yamlContent": yaml,
                        "name": file.file_name().and_then(|n| n.to_str()).unwrap_or("ingress.yaml"),
                        "environmentName": env,
                    }))
                    .with_context(|| format!("Failed to inspect K8s manifest via {endpoint}"))?;
                let body: serde_json::Value = resp.into_json()?;
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                let findings = inspect_k8s_yaml_local(&yaml);
                println!("{}", serde_json::to_string_pretty(&findings)?);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_legacy_ingress_tls() {
        let yaml = r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.1 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ciphers: "TLS_RSA_WITH_AES_128_CBC_SHA"
spec:
  tls:
    - hosts: [app.example.com]
      secretName: tls-cert
"#;
        let findings = inspect_k8s_yaml_local(yaml);
        assert!(findings.iter().any(|f| f.rule_id == "K8S-TLS-001"));
        assert!(findings.iter().any(|f| f.rule_id == "K8S-TLS-003"));
        assert!(findings.iter().any(|f| f.rule_id == "K8S-TLS-006"));
    }

    #[test]
    fn passes_pqc_ready_ingress() {
        let yaml = r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pqc-edge
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "X25519MLKEM768"
spec:
  tls:
    - hosts: [edge.example.com]
      secretName: edge-cert
"#;
        assert!(inspect_k8s_yaml_local(yaml).is_empty());
    }
}
