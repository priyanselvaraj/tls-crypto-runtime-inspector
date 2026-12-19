-- V1__init_tls_schema.sql
-- MySQL 8+ schema for TLS & Crypto Runtime Inspector

CREATE TABLE IF NOT EXISTS tls_inspections (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    environment_name VARCHAR(120) NOT NULL DEFAULT 'production',
    source_type ENUM('LIVE_ENDPOINT', 'K8S_MANIFEST') NOT NULL,
    target VARCHAR(512) NOT NULL,
    port INT NULL,
    tls_version VARCHAR(32) NULL,
    cipher_suite VARCHAR(128) NULL,
    key_exchange VARCHAR(128) NULL,
    pqc_hybrid_negotiated BOOLEAN NOT NULL DEFAULT FALSE,
    cert_subject VARCHAR(512) NULL,
    cert_issuer VARCHAR(512) NULL,
    cert_key_algorithm VARCHAR(64) NULL,
    cert_key_bits INT NULL,
    cert_expires_at TIMESTAMP NULL,
    days_until_expiry INT NULL,
    quantum_readiness_score DECIMAL(5,2) NOT NULL,
    risk_level ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') NOT NULL,
    findings_json TEXT NOT NULL,
    inspected_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_tls_inspections_time (inspected_at DESC),
    INDEX idx_tls_inspections_env (environment_name, inspected_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
