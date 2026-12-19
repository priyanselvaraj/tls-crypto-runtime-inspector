# TLS & Crypto Runtime Inspector (`tls-inspect`)

Runtime security inspector that probes live TLS endpoints, X.509 certificates, and Kubernetes `Ingress` / `Gateway` manifests to detect legacy TLS 1.0/1.1 protocols, static RSA ciphers, expiring certificates, and missing post-quantum hybrid key exchange (`X25519MLKEM768` / NIST FIPS 203).

## Architecture

| Component | Stack | Role |
|---|---|---|
| [`api/`](./api) | Java 21, Spring Boot 3.4, Spring Data JPA, Flyway, MySQL | Live `SSLSocket` + X.509 probe engine, Kubernetes YAML parser, MySQL persistence |
| [`cli/`](./cli) | Rust, `clap`, `ureq`, `serde_json` | CLI (`tls-inspect probe`, `tls-inspect k8s`) for CI/CD and terminal audits |
| [`web/`](./web) | TypeScript, React 18, Vite | Interactive TLS & Kubernetes readiness dashboard |
| [`db/`](./db) | MySQL 8+, Flyway | Relational inspection history ([`V1__init_tls_schema.sql`](./db/migrations/V1__init_tls_schema.sql)) |

## Quickstart

### 1. MySQL Database
```sql
CREATE DATABASE IF NOT EXISTS tls_inspector;
CREATE USER IF NOT EXISTS 'tls_inspector'@'localhost' IDENTIFIED BY 'tls_inspector';
GRANT ALL PRIVILEGES ON tls_inspector.* TO 'tls_inspector'@'localhost';
FLUSH PRIVILEGES;
```
*(Or run `docker compose up -d` for MySQL + API.)*

### 2. Spring Boot API (`:8081`)
```powershell
cd api
mvn test
mvn spring-boot:run
```

### 3. TypeScript Web UI (`:5174`)
```powershell
cd web
npm install
npm run dev
```
Open `http://127.0.0.1:5174`.

### 4. Rust CLI (`cli/`)
```bash
cd cli
cargo test
cargo run -- k8s ./tests/fixtures/ingress_tls.yaml
cargo run -- probe github.com --port 443 --api-url http://127.0.0.1:8081
```

## API Endpoints
- `POST /api/v1/tls/probe` — Probe live `host:port` TLS handshake & X.509 certificate
- `POST /api/v1/tls/inspect-k8s` — Inspect Kubernetes Ingress/Gateway YAML for TLS & PQC readiness
- `GET /api/v1/tls/inspections` — List recent runtime inspections
