package com.tlsinspector.api.model;

import jakarta.persistence.*;
import java.math.BigDecimal;
import java.time.Instant;

@Entity
@Table(name = "tls_inspections")
public class TlsInspectionEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "environment_name", nullable = false, length = 120)
    private String environmentName = "production";

    @Enumerated(EnumType.STRING)
    @Column(name = "source_type", nullable = false, length = 24)
    private TlsSourceType sourceType;

    @Column(nullable = false, length = 512)
    private String target;

    private Integer port;

    @Column(name = "tls_version", length = 32)
    private String tlsVersion;

    @Column(name = "cipher_suite", length = 128)
    private String cipherSuite;

    @Column(name = "key_exchange", length = 128)
    private String keyExchange;

    @Column(name = "pqc_hybrid_negotiated", nullable = false)
    private boolean pqcHybridNegotiated;

    @Column(name = "cert_subject", length = 512)
    private String certSubject;

    @Column(name = "cert_issuer", length = 512)
    private String certIssuer;

    @Column(name = "cert_key_algorithm", length = 64)
    private String certKeyAlgorithm;

    @Column(name = "cert_key_bits")
    private Integer certKeyBits;

    @Column(name = "cert_expires_at")
    private Instant certExpiresAt;

    @Column(name = "days_until_expiry")
    private Integer daysUntilExpiry;

    @Column(name = "quantum_readiness_score", nullable = false, precision = 5, scale = 2)
    private BigDecimal quantumReadinessScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", nullable = false, length = 16)
    private Severity riskLevel;

    @Column(name = "findings_json", nullable = false, columnDefinition = "TEXT")
    private String findingsJson;

    @Column(name = "inspected_at", nullable = false, updatable = false)
    private Instant inspectedAt = Instant.now();

    public Long getId() { return id; }
    public String getEnvironmentName() { return environmentName; }
    public void setEnvironmentName(String environmentName) { this.environmentName = environmentName; }
    public TlsSourceType getSourceType() { return sourceType; }
    public void setSourceType(TlsSourceType sourceType) { this.sourceType = sourceType; }
    public String getTarget() { return target; }
    public void setTarget(String target) { this.target = target; }
    public Integer getPort() { return port; }
    public void setPort(Integer port) { this.port = port; }
    public String getTlsVersion() { return tlsVersion; }
    public void setTlsVersion(String tlsVersion) { this.tlsVersion = tlsVersion; }
    public String getCipherSuite() { return cipherSuite; }
    public void setCipherSuite(String cipherSuite) { this.cipherSuite = cipherSuite; }
    public String getKeyExchange() { return keyExchange; }
    public void setKeyExchange(String keyExchange) { this.keyExchange = keyExchange; }
    public boolean isPqcHybridNegotiated() { return pqcHybridNegotiated; }
    public void setPqcHybridNegotiated(boolean pqcHybridNegotiated) { this.pqcHybridNegotiated = pqcHybridNegotiated; }
    public String getCertSubject() { return certSubject; }
    public void setCertSubject(String certSubject) { this.certSubject = certSubject; }
    public String getCertIssuer() { return certIssuer; }
    public void setCertIssuer(String certIssuer) { this.certIssuer = certIssuer; }
    public String getCertKeyAlgorithm() { return certKeyAlgorithm; }
    public void setCertKeyAlgorithm(String certKeyAlgorithm) { this.certKeyAlgorithm = certKeyAlgorithm; }
    public Integer getCertKeyBits() { return certKeyBits; }
    public void setCertKeyBits(Integer certKeyBits) { this.certKeyBits = certKeyBits; }
    public Instant getCertExpiresAt() { return certExpiresAt; }
    public void setCertExpiresAt(Instant certExpiresAt) { this.certExpiresAt = certExpiresAt; }
    public Integer getDaysUntilExpiry() { return daysUntilExpiry; }
    public void setDaysUntilExpiry(Integer daysUntilExpiry) { this.daysUntilExpiry = daysUntilExpiry; }
    public BigDecimal getQuantumReadinessScore() { return quantumReadinessScore; }
    public void setQuantumReadinessScore(BigDecimal quantumReadinessScore) { this.quantumReadinessScore = quantumReadinessScore; }
    public Severity getRiskLevel() { return riskLevel; }
    public void setRiskLevel(Severity riskLevel) { this.riskLevel = riskLevel; }
    public String getFindingsJson() { return findingsJson; }
    public void setFindingsJson(String findingsJson) { this.findingsJson = findingsJson; }
    public Instant getInspectedAt() { return inspectedAt; }
}
