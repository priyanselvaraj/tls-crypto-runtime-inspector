# TLS Crypto Runtime Inspector

A full-stack runtime security inspector that probes live TLS endpoints, evaluates X.509 certificates, and audits Kubernetes `Ingress` / `Gateway` YAML manifests for classical cryptographic weaknesses and Post-Quantum Cryptography (PQC) readiness.

[![Java 21](https://img.shields.io/badge/Java-21-007396?logo=openjdk&logoColor=white)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot 3.4.1](https://img.shields.io/badge/Spring%20Boot-3.4.1-6DB33F?logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Rust 2021](https://img.shields.io/badge/Rust-2021-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![TypeScript 5.6](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![React 18](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![MySQL 8.4](https://img.shields.io/badge/MySQL-8.4-4479A1?logo=mysql&logoColor=white)](https://www.mysql.com/)
[![CI](https://github.com/priyanselvaraj/tls-crypto-runtime-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/priyanselvaraj/tls-crypto-runtime-inspector/actions/workflows/ci.yml)

**Repository:** https://github.com/priyanselvaraj/tls-crypto-runtime-inspector

---

## Table of Contents

- [Project Overview](#project-overview)
- [Problem Statement](#problem-statement)
- [Key Features](#key-features)
- [Technical Architecture](#technical-architecture)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Installation and Setup](#installation-and-setup)
- [Usage Guide](#usage-guide)
- [TLS and Cryptography Concepts](#tls-and-cryptography-concepts)
- [Testing and Validation](#testing-and-validation)
- [Security Considerations](#security-considerations)
- [Screenshots and Demonstrations](#screenshots-and-demonstrations)
- [Limitations](#limitations)
- [Future Enhancements](#future-enhancements)
- [Contributing](#contributing)
- [License](#license)
- [Author](#author)

---

## Project Overview

**TLS Crypto Runtime Inspector** (`tls-inspect`) inspects the cryptographic posture of deployed network endpoints and Kubernetes ingress configurations at runtime. It complements static source-code analysis by checking the actual TLS protocols, cipher suites, key exchange mechanisms, and X.509 certificates exposed in staging and production environments.

### Intended Users and Use Cases

- **Security and Platform Engineers**: Verify that public APIs and ingress controllers enforce TLS 1.3, valid certificates, and forward-secret or hybrid PQC key exchange.
- **DevSecOps Teams**: Validate Kubernetes `Ingress` manifests in CI/CD pipelines before deployment and persist audit history across environments (`production`, `staging`, `dev`).
- **Post-Quantum Migration Planning**: Inventory endpoints using classical RSA/ECDHE key exchange and RSA/ECDSA certificates ahead of NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) transitions.

---

## Problem Statement

Static code analysis alone cannot verify cryptographic security in production because TLS termination typically happens outside application code—at reverse proxies, cloud load balancers, and Kubernetes ingress controllers. Teams regularly encounter:

1. **Legacy protocol drift**: Endpoints still accepting deprecated `TLSv1` or `TLSv1.1` handshakes due to default ingress or load-balancer settings.
2. **Weak or static key exchange**: Cipher suites such as `TLS_RSA_WITH_*` that lack forward secrecy, alongside classical `ECDHE` exchanges exposed to Harvest-Now-Decrypt-Later (HNDL) threats.
3. **Certificate lifecycle blind spots**: Expired, untrusted, or undersized (`RSA < 2048`-bit) certificates slipping into staging or edge routes.
4. **Unvalidated Kubernetes TLS manifests**: Ingress definitions omitting `spec.tls`, `secretName`, TLS 1.3, or hybrid `X25519MLKEM768` curve annotations.

---

## Key Features

- **Live TLS Handshake & Legacy Protocol Probing (`POST /api/v1/tls/probe`)**
  - Connects to any `host:port` over TCP with SNI (`SNIHostName`) and a 5-second timeout.
  - Captures negotiated TLS version, cipher suite, and inferred key exchange.
  - Performs a secondary handshake attempt restricted to `TLSv1` and `TLSv1.1` (2.5-second timeout) to detect legacy protocol acceptance (`TLS-001`).
- **X.509 Certificate Analysis**
  - Extracts leaf certificate `Subject`, `Issuer`, public key algorithm (`RSA`, `EC`, etc.), key bit length (`RSAPublicKey` modulus / `ECPublicKey` curve order), `notAfter` timestamp, and days until expiry.
  - Validates chain trust via the JVM default `TrustManagerFactory` while still capturing certificate metadata on untrusted or expired chains (`TLS-006`).
- **Kubernetes Ingress & Gateway YAML Auditing (`POST /api/v1/tls/inspect-k8s`)**
  - Parses single- and multi-document YAML safely using SnakeYAML `SafeConstructor`.
  - Inspects `metadata.annotations` (`ssl-protocols`, `tls-min-version`, `minProtocolVersion`, `ssl-ciphers`, `ssl-ecdh-curve`, `cipher-suites`) and `spec.tls` entries (`K8S-TLS-001` through `K8S-TLS-006`).
- **Deterministic Readiness Scoring & MySQL Persistence**
  - Computes a `0–100` `quantumReadinessScore` (`CRITICAL: -30`, `HIGH: -15`, `MEDIUM: -8`, `LOW: -2`) and overall `riskLevel`.
  - Persists inspection snapshots and serialized findings to MySQL (`tls_inspections`) via Spring Data JPA and Flyway migrations.
- **Rust CLI (`tls-inspect`)**
  - `tls-inspect probe`: Triggers remote endpoint probes through the Spring Boot API.
  - `tls-inspect k8s`: Evaluates Kubernetes YAML locally offline or persists results remotely via `--api-url`.
- **Interactive TypeScript + React Dashboard (`web/`)**
  - Environment selector (`production`, `staging`, `dev`), quick-probe host presets (`github.com`, `cloudflare.com`, `expired.badssl.com`), Kubernetes YAML editor with Legacy vs. PQC-Ready samples, and historical inspection viewer.

---

## Technical Architecture

The system separates inspection orchestration, persistence, CLI automation, and visualization into four focused modules:

| Component | Path | Responsibility |
|---|---|---|
| **Spring Boot API** | [`api/`](./api) | Executes live `SSLSocket` probes and SnakeYAML Kubernetes checks, calculates scores, and persists history in MySQL |
| **MySQL + Flyway** | [`db/`](./db) | Stores historical inspections, certificate metadata, scores, and JSON-serialized findings |
| **Rust CLI** | [`cli/`](./cli) | Provides terminal & CI/CD commands (`probe`, `k8s`) with offline YAML policy checking |
| **Web Dashboard** | [`web/`](./web) | React/TypeScript SPA served by Vite (proxying `/api` requests to `:8081`) |

### System Architecture Diagram

```mermaid
flowchart LR
    User["Engineer / CI Pipeline"] --> Web["TypeScript React UI (:5174)"]
    User --> Cli["Rust CLI (tls-inspect)"]
    Web -->|"/api/v1/tls/*"| Api["Spring Boot API (:8081)"]
    Cli -->|"HTTP JSON (ureq)"| Api
    Cli -->|"Local YAML check"| LocalK8s["Offline K8s TLS Rules"]
    Api -->|"SSLSocket + SNI"| Target["Target TLS Endpoint (:443)"]
    Api -->|"SafeConstructor"| YamlParser["Kubernetes YAML Evaluator"]
    Api -->|"Spring Data JPA + Flyway"| Db[("MySQL 8.4 (tls_inspector)")]
```

### Runtime Inspection Workflow

```mermaid
sequenceDiagram
    participant Client as Web UI / CLI
    participant API as TlsController (:8081)
    participant Svc as TlsInspectorService
    participant Host as Remote Host (:443)
    participant DB as MySQL (tls_inspections)

    Client->>API: POST /api/v1/tls/probe {host, port, environmentName}
    API->>Svc: probeEndpoint(req)
    Svc->>Host: TLS handshake (SNI + inspecting X509TrustManager)
    Host-->>Svc: Protocol, cipher suite, X.509 cert chain
    Svc->>Host: Secondary handshake (TLSv1, TLSv1.1 only)
    Host-->>Svc: Accepted or rejected
    Svc->>Svc: Evaluate TLS-001..TLS-006 & compute score (0-100)
    Svc->>DB: Save TlsInspectionEntity
    DB-->>Svc: Persisted record
    Svc-->>Client: TlsInspectionResponse (score, riskLevel, findings)
```

---

## Technology Stack

| Layer | Technologies & Versions (Verified) |
|---|---|
| **Backend API** | Java 21, Spring Boot `3.4.1` (`spring-boot-starter-web`, `spring-boot-starter-data-jpa`, `spring-boot-starter-validation`), SnakeYAML (via Spring Boot), Flyway (`flyway-core`, `flyway-mysql`), Maven |
| **Database** | MySQL `8.4` (`mysql-connector-j`), Flyway SQL migrations |
| **CLI** | Rust (2021 edition), `clap` `4.5`, `serde` `1.0`, `serde_json` `1.0`, `ureq` `2.10`, `anyhow` `1.0` |
| **Frontend** | TypeScript `5.6.3`, React `18.3.1`, `react-dom` `18.3.1`, `lucide-react` `0.468.0`, Vite `6.0.5` |
| **Testing** | JUnit 5, Spring Boot Test (`@SpringBootTest`, `MockMvc`), H2 (`com.h2database:h2` in `MODE=MySQL`), Rust `cargo test`, TypeScript compiler (`tsc -b`) |
| **Containers & CI** | Docker Compose (`mysql:8.4`, `maven:3.9-eclipse-temurin-21`), GitHub Actions ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) |

---

## Project Structure

```text
tls-crypto-runtime-inspector/
├── .github/
│   └── workflows/
│       └── ci.yml                             # CI jobs for Rust CLI, Spring Boot API, and TypeScript UI
├── .gitignore
├── README.md
├── docker-compose.yml                         # MySQL 8.4 + Spring Boot API stack
├── db/
│   └── migrations/
│       └── V1__init_tls_schema.sql            # Flyway table definition for tls_inspections
├── api/
│   ├── pom.xml                                # Maven build & Spring Boot 3.4.1 dependencies
│   └── src/
│       ├── main/
│       │   ├── java/com/tlsinspector/api/
│       │   │   ├── TlsInspectorApplication.java
│       │   │   ├── config/WebConfig.java      # CORS configuration for :5173 and :5174
│       │   │   ├── controller/TlsController.java
│       │   │   ├── dto/TlsDtos.java           # Request/response records
│       │   │   ├── model/
│       │   │   │   ├── Severity.java
│       │   │   │   ├── TlsInspectionEntity.java
│       │   │   │   └── TlsSourceType.java
│       │   │   ├── repository/TlsInspectionRepository.java
│       │   │   └── service/TlsInspectorService.java
│       │   └── resources/application.yml      # Port :8081, MySQL & Flyway configuration
│       └── test/
│           ├── java/com/tlsinspector/api/
│           │   ├── controller/TlsControllerIntegrationTest.java
│           │   └── service/TlsInspectorServiceTest.java
│           └── resources/application-test.yml # H2 in-memory MySQL-mode test profile
├── cli/
│   ├── Cargo.toml                             # tls-inspect binary crate
│   ├── src/main.rs                            # CLI entrypoint & local K8s YAML rules
│   └── tests/fixtures/ingress_tls.yaml        # Sample legacy Ingress manifest
└── web/
    ├── index.html
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts                         # Dev server on :5174 with /api proxy to :8081
    └── src/
        ├── App.tsx                            # Probe form, K8s editor, results & history UI
        ├── api.ts                             # Typed fetch wrapper
        ├── main.tsx
        ├── styles.css
        ├── types.ts
        └── vite-env.d.ts
```

---

## Installation and Setup

### Prerequisites

- **Docker Desktop** (optional, for containerized MySQL + API)
- **Java 21 (JDK)** and **Apache Maven 3.9+**
- **MySQL 8+** (if running without Docker)
- **Node.js 20+** and **npm**
- **Rust toolchain (`cargo` / `rustc`)** (for building `cli/`)

### 1. Clone the Repository

```bash
git clone https://github.com/priyanselvaraj/tls-crypto-runtime-inspector.git
cd tls-crypto-runtime-inspector
```

### 2. Environment Variables

The Spring Boot API ([`api/src/main/resources/application.yml`](./api/src/main/resources/application.yml)) and Web UI ([`web/src/api.ts`](./web/src/api.ts)) support the following environment variables:

| Variable | Default | Description |
|---|---|---|
| `SERVER_PORT` | `8081` | HTTP port for the Spring Boot API |
| `DB_URL` | `jdbc:mysql://localhost:3306/tls_inspector?createDatabaseIfNotExist=true&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC` | MySQL JDBC connection string |
| `DB_USER` | `tls_inspector` | MySQL username |
| `DB_PASSWORD` | `tls_inspector` | MySQL password |
| `FLYWAY_LOCATIONS` | `filesystem:../db/migrations` | Flyway SQL migrations directory |
| `VITE_API_BASE_URL` | `""` (uses Vite `/api` proxy) | Optional explicit API base URL for production builds |

### 3. Start Database and Backend API

#### Option A: Docker Compose (MySQL + API)

```bash
docker compose up -d
```

#### Option B: Local MySQL + Maven

Create the MySQL database and user once:

```sql
CREATE DATABASE IF NOT EXISTS tls_inspector;
CREATE USER IF NOT EXISTS 'tls_inspector'@'localhost' IDENTIFIED BY 'tls_inspector';
GRANT ALL PRIVILEGES ON tls_inspector.* TO 'tls_inspector'@'localhost';
FLUSH PRIVILEGES;
```

Run the Spring Boot API (Flyway automatically applies [`V1__init_tls_schema.sql`](./db/migrations/V1__init_tls_schema.sql)):

```bash
cd api
mvn spring-boot:run
```

### 4. Install, Build, and Run the Web UI

```bash
cd web
npm install
npm run build   # Type-checks with tsc -b and bundles with Vite
npm run dev     # Starts dev server on http://127.0.0.1:5174
```

### 5. Build and Run the Rust CLI

```bash
cd cli
cargo build
```

---

## Usage Guide

### 1. Web Dashboard

Open `http://127.0.0.1:5174` in your browser while `api/` is running on port `8081`:
- Select an environment (`production`, `staging`, `dev`).
- Enter any hostname and port (or click `github.com`, `cloudflare.com`, `expired.badssl.com`) and click **Probe TLS**.
- Paste a Kubernetes `Ingress` / `Gateway` YAML manifest (or toggle between **Legacy** and **PQC-Ready** samples) and click **Inspect K8s YAML**.

### 2. REST API (`http://127.0.0.1:8081`)

#### Probe a Live Endpoint

```bash
curl -X POST http://127.0.0.1:8081/api/v1/tls/probe \
  -H "Content-Type: application/json" \
  -d '{"host":"github.com","port":443,"environmentName":"production"}'
```

#### Inspect a Kubernetes Ingress YAML

```bash
curl -X POST http://127.0.0.1:8081/api/v1/tls/inspect-k8s \
  -H "Content-Type: application/json" \
  -d '{
    "environmentName": "staging",
    "name": "legacy-payment-ingress",
    "yamlContent": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: legacy-payment-ingress\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1.1 TLSv1.2\"\n    nginx.ingress.kubernetes.io/ssl-ciphers: \"TLS_RSA_WITH_AES_128_CBC_SHA\"\nspec:\n  tls:\n    - hosts: [pay.example.com]\n      secretName: pay-tls-secret\n"
  }'
```

#### List Inspection History

```bash
curl "http://127.0.0.1:8081/api/v1/tls/inspections?environmentName=production"
```

### 3. Rust CLI (`tls-inspect`)

```bash
cd cli

# Inspect Kubernetes Ingress YAML locally (offline)
cargo run -- k8s ./tests/fixtures/ingress_tls.yaml

# Inspect Kubernetes YAML and persist via Spring Boot API
cargo run -- k8s ./tests/fixtures/ingress_tls.yaml --env staging --api-url http://127.0.0.1:8081

# Probe a live TLS endpoint via Spring Boot API
cargo run -- probe github.com --port 443 --env production --api-url http://127.0.0.1:8081
```

---

## TLS and Cryptography Concepts

| Concept | What the Inspector Evaluates |
|---|---|
| **Protocol Versions** | Flags `TLSv1` / `TLSv1.1` (`TLS-001`, `CRITICAL`) and warns when `TLSv1.2` is negotiated instead of `TLSv1.3` (`TLS-002`, `MEDIUM`). TLS 1.3 is required by modern hybrid PQC key agreement deployments. |
| **Cipher Suites & Key Exchange** | Flags static `TLS_RSA_*` suites (`TLS-003`, `CRITICAL`) that lack forward secrecy, and distinguishes classical `ECDHE` / `DHE` (`TLS-004`, `HIGH`) from hybrid post-quantum `X25519MLKEM768` (`NIST FIPS 203`). |
| **X.509 Certificates** | Checks leaf public key algorithms (`RSA`, `EC`, `ECDSA`, `EDDSA`), flags undersized `RSA < 2048`-bit keys (`TLS-005`, `CRITICAL`), flags classical asymmetric certificate keys on the path to `FIPS 204` (`ML-DSA`), and reports untrusted, expired, or soon-to-expire (`<= 30` days) certificates (`TLS-006`). |
| **Runtime Security Inspection** | Evaluates deployed TLS terminators and Kubernetes `Ingress` rules where configuration drift can silently reintroduce weak protocols or ciphers even when application source code is clean. |

### Rule Catalog

| Rule ID | Severity | Scope | Condition |
|---|---|---|---|
| `TLS-001` | `CRITICAL` | Live Endpoint | Server accepts `TLSv1` or `TLSv1.1` handshake |
| `TLS-002` | `MEDIUM` | Live Endpoint | Server negotiates `TLSv1.2` instead of `TLSv1.3` |
| `TLS-003` | `CRITICAL` | Live Endpoint | Static RSA cipher suite (`TLS_RSA_*` / `*_RSA_WITH_*`) |
| `TLS-004` | `HIGH` | Live Endpoint | Classical non-PQC key exchange (HNDL exposure) |
| `TLS-005` | `CRITICAL` / `HIGH` | Live Endpoint | `RSA < 2048` bits (`CRITICAL`) or classical `RSA`/`EC`/`ECDSA`/`EDDSA` leaf key (`HIGH`) |
| `TLS-006` | `CRITICAL` / `MEDIUM` | Live Endpoint | Untrusted or expired cert (`CRITICAL`), or expires in `<= 30` days (`MEDIUM`) |
| `K8S-TLS-001` | `CRITICAL` | Kubernetes YAML | `TLSv1.0`, `TLSv1.1`, or `SSLv3` in ingress annotations |
| `K8S-TLS-002` | `MEDIUM` | Kubernetes YAML | `ssl-protocols` / `tls-min-version` omits `TLSv1.3` |
| `K8S-TLS-003` | `CRITICAL` | Kubernetes YAML | `RC4`, `3DES`, `MD5`, or `RSA_WITH_` in cipher annotations |
| `K8S-TLS-004` | `HIGH` | Kubernetes YAML | `spec.tls` entry missing `secretName` |
| `K8S-TLS-005` | `CRITICAL` | Kubernetes YAML | Manifest omits `spec.tls` entirely |
| `K8S-TLS-006` | `HIGH` | Kubernetes YAML | No `MLKEM` / `Kyber` hybrid group configured |

---

## Testing and Validation

### Test Suites

1. **Spring Boot API (`api/`)**
   - [`TlsInspectorServiceTest.java`](./api/src/test/java/com/tlsinspector/api/service/TlsInspectorServiceTest.java): Unit tests verifying `TLS-001`/`TLS-003`/`TLS-005`/`TLS-006` scoring logic and SnakeYAML evaluation of legacy Kubernetes `Ingress` annotations (`K8S-TLS-001`, `K8S-TLS-003`, `K8S-TLS-006`).
   - [`TlsControllerIntegrationTest.java`](./api/src/test/java/com/tlsinspector/api/controller/TlsControllerIntegrationTest.java): `@SpringBootTest` + `MockMvc` test against H2 (`MODE=MySQL`) validating `POST /api/v1/tls/inspect-k8s` (`100.0` score for a `TLSv1.3` + `X25519MLKEM768` manifest) and `GET /api/v1/tls/inspections`.
   - Command:
     ```bash
     cd api
     mvn test
     ```
2. **TypeScript Web UI (`web/`)**
   - Runs strict TypeScript compilation (`tsc -b`) and Vite production bundling (`vite build`).
   - Command:
     ```bash
     cd web
     npm run build
     ```
3. **Rust CLI (`cli/`)**
   - Unit tests in [`cli/src/main.rs`](./cli/src/main.rs) validate `inspect_k8s_yaml_local` against both legacy (`TLSv1.1`, `TLS_RSA_*`) and PQC-ready (`TLSv1.3`, `X25519MLKEM768`) Ingress YAML fixtures.
   - Command:
     ```bash
     cd cli
     cargo test
     ```

### Execution Status in This Workspace

- **Backend (`api/`)**: Executed `mvn test -o` — 3 tests run (`TlsControllerIntegrationTest`: 1, `TlsInspectorServiceTest`: 2), 0 failures, `BUILD SUCCESS`.
- **Frontend (`web/`)**: Executed `npm install` and `npm run build` (`tsc -b && vite build`) — compiled cleanly into `web/dist/`.
- **Rust CLI (`cli/`)**: Configured in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) (`ubuntu-latest`); not executed locally on Windows because host Application Control blocks Cargo build-script binaries (`os error 4551`) and outbound `crates.io` registry updates hit proxy TLS verification (`SEC_E_UNTRUSTED_ROOT`).

---

## Security Considerations

- **Inspection Only (Not Active Protection)**: This tool observes TLS handshakes, certificates, and YAML manifests and reports findings. It does not terminate TLS traffic, block exploits, rotate certificates, or mutate cluster state.
- **Certificate Trust Handling**: [`TlsInspectorService`](./api/src/main/java/com/tlsinspector/api/service/TlsInspectorService.java) wraps the JVM default `X509TrustManager` solely during diagnostic probes so expired or self-signed certificates can still be inspected and flagged as `TLS-006` (`CRITICAL`) instead of aborting before certificate metadata is read. This pattern is strictly scoped to read-only scanning and is not used for authenticated client connections.
- **YAML Deserialization Safety**: Kubernetes manifest parsing uses SnakeYAML `SafeConstructor` with `LoaderOptions` to prevent arbitrary Java object instantiation.
- **CORS Scope**: [`WebConfig.java`](./api/src/main/java/com/tlsinspector/api/config/WebConfig.java) restricts `/api/**` CORS access to local Vite origins (`localhost`/`127.0.0.1` on ports `5173` and `5174`).
- **Input Validation**: Hostnames are stripped of schemes/paths and ports are validated (`1–65535`); however, no authentication or SSRF allowlist is implemented yet—do not expose `/api/v1/tls/probe` publicly without network controls or authentication.

---

## Screenshots and Demonstrations

> *No screenshot files are currently committed in this repository. Add captured screenshots under a `docs/screenshots/` directory and link them below.*

- **Live TLS Endpoint Probe** (`docs/screenshots/live-tls-probe.png` — *placeholder*): Shows negotiated protocol, cipher suite, certificate key size/expiry, quantum-readiness score, and `TLS-*` findings.
- **Kubernetes Ingress Inspector** (`docs/screenshots/k8s-yaml-inspector.png` — *placeholder*): Shows YAML validation for Legacy vs. PQC-Ready Ingress manifests.
- **Inspection History Table** (`docs/screenshots/inspection-history.png` — *placeholder*): Lists persisted MySQL inspections filtered by environment.

---

## Limitations

1. **Java 21 `SSLSocket` PQC Negotiation**: Standard OpenJDK 21 `SSLSocket` handshakes do not advertise `X25519MLKEM768` out of the box, so live Java probes against external servers currently infer `ECDHE` and report `pqcHybridNegotiated: false` unless a ML-KEM/Kyber cipher or group string is present.
2. **Single-Cipher Handshake Check**: `probeEndpoint` inspects the default negotiated cipher suite and performs one secondary check for `TLSv1`/`TLSv1.1`, rather than enumerating every cipher suite supported by a target server.
3. **Offline CLI YAML Rules**: `tls-inspect k8s` without `--api-url` uses uppercase string matching in [`cli/src/main.rs`](./cli/src/main.rs) rather than full YAML AST parsing (full SnakeYAML parsing runs in the Spring Boot API).
4. **No Authentication / SSRF Controls**: The REST API does not enforce user authentication or block probing internal network addresses (`127.0.0.1`, RFC 1918 ranges).
5. **No Live Endpoint Integration Test**: Automated tests verify `TlsInspectorService` scoring, SnakeYAML rules, and MockMvc controller persistence without making outbound internet calls.

---

## Future Enhancements

- Integrate a PQC-capable TLS client (e.g., JDK 24+ ML-KEM support, Bouncy Castle, or `rustls` with `X25519MLKEM768`) to verify true runtime ML-KEM negotiation.
- Add full cipher-suite enumeration per protocol version (`TLSv1.2`, `TLSv1.3`).
- Add SSRF IP-range guards, rate limiting, and JWT/OAuth2 authentication on `/api/v1/tls/**`.
- Support SARIF output from `tls-inspect` and scheduled periodic endpoint scans with certificate-expiry alerting.

---

## Contributing

Contributions are welcome:

1. Fork the repository and create a feature branch from `main`.
2. Keep changes focused and ensure existing test suites pass (`mvn test` in `api/`, `npm run build` in `web/`, `cargo test` in `cli/`).
3. Update documentation when adding rules, configuration variables, or API endpoints.
4. Open a pull request describing the motivation, changes, and verification steps.

---

## License

No `LICENSE` file is currently included in this repository. All rights remain with the repository author until an explicit open-source license is added.

---

## Author

**Priyan Selvaraj**  
GitHub: https://github.com/priyanselvaraj
