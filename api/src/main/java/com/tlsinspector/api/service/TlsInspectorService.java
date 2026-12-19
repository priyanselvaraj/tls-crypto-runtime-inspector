package com.tlsinspector.api.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tlsinspector.api.dto.TlsDtos.K8sTlsInspectRequest;
import com.tlsinspector.api.dto.TlsDtos.TlsFindingItem;
import com.tlsinspector.api.dto.TlsDtos.TlsInspectionResponse;
import com.tlsinspector.api.dto.TlsDtos.TlsProbeRequest;
import com.tlsinspector.api.model.Severity;
import com.tlsinspector.api.model.TlsInspectionEntity;
import com.tlsinspector.api.model.TlsSourceType;
import com.tlsinspector.api.repository.TlsInspectionRepository;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.InetSocketAddress;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

@Service
public class TlsInspectorService {

    private static final int TIMEOUT_MS = 5000;

    private final TlsInspectionRepository repository;
    private final ObjectMapper objectMapper;

    public TlsInspectorService(TlsInspectionRepository repository, ObjectMapper objectMapper) {
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public TlsInspectionResponse probeEndpoint(TlsProbeRequest req) {
        String host = sanitizeHost(req.host());
        int port = req.port() != null ? req.port() : 443;
        if (port < 1 || port > 65535) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Port must be between 1 and 65535");
        }
        String envName = normalizeEnv(req.environmentName());

        ProbeSnapshot snapshot = executeTlsHandshake(host, port);
        boolean legacyTlsAccepted = supportsLegacyProtocols(host, port);

        List<TlsFindingItem> findings = evaluateEndpointFindings(snapshot, legacyTlsAccepted);
        double score = computeScore(findings);
        Severity overallRisk = highestSeverity(findings);

        TlsInspectionEntity entity = new TlsInspectionEntity();
        entity.setEnvironmentName(envName);
        entity.setSourceType(TlsSourceType.LIVE_ENDPOINT);
        entity.setTarget(host);
        entity.setPort(port);
        entity.setTlsVersion(snapshot.tlsVersion());
        entity.setCipherSuite(snapshot.cipherSuite());
        entity.setKeyExchange(snapshot.keyExchange());
        entity.setPqcHybridNegotiated(snapshot.pqcHybridNegotiated());
        entity.setCertSubject(snapshot.certSubject());
        entity.setCertIssuer(snapshot.certIssuer());
        entity.setCertKeyAlgorithm(snapshot.certKeyAlgorithm());
        entity.setCertKeyBits(snapshot.certKeyBits());
        entity.setCertExpiresAt(snapshot.certExpiresAt());
        entity.setDaysUntilExpiry(snapshot.daysUntilExpiry());
        entity.setQuantumReadinessScore(BigDecimal.valueOf(score).setScale(2, RoundingMode.HALF_UP));
        entity.setRiskLevel(overallRisk);
        entity.setFindingsJson(serializeFindings(findings));

        return toResponse(repository.save(entity), findings);
    }

    @Transactional
    public TlsInspectionResponse inspectK8sManifest(K8sTlsInspectRequest req) {
        String envName = normalizeEnv(req.environmentName());
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));

        List<Map<String, Object>> docs = new ArrayList<>();
        try {
            for (Object obj : yaml.loadAll(req.yamlContent())) {
                if (obj instanceof Map<?, ?> rawMap) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> doc = (Map<String, Object>) rawMap;
                    docs.add(doc);
                }
            }
        } catch (Exception ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid YAML manifest: " + ex.getMessage(), ex);
        }

        if (docs.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "No Kubernetes YAML object found");
        }

        K8sEvaluation eval = evaluateK8sDocuments(docs, req.name());
        double score = computeScore(eval.findings());
        Severity risk = highestSeverity(eval.findings());

        TlsInspectionEntity entity = new TlsInspectionEntity();
        entity.setEnvironmentName(envName);
        entity.setSourceType(TlsSourceType.K8S_MANIFEST);
        entity.setTarget(eval.targetName());
        entity.setPort(443);
        entity.setTlsVersion(eval.declaredProtocols());
        entity.setCipherSuite(eval.declaredCiphers());
        entity.setKeyExchange(eval.pqcHybridConfigured() ? "X25519MLKEM768 (Configured)" : "Classical ECDHE/RSA");
        entity.setPqcHybridNegotiated(eval.pqcHybridConfigured());
        entity.setQuantumReadinessScore(BigDecimal.valueOf(score).setScale(2, RoundingMode.HALF_UP));
        entity.setRiskLevel(risk);
        entity.setFindingsJson(serializeFindings(eval.findings()));

        return toResponse(repository.save(entity), eval.findings());
    }

    @Transactional(readOnly = true)
    public List<TlsInspectionResponse> listInspections(String environmentName) {
        List<TlsInspectionEntity> list = (environmentName != null && !environmentName.isBlank())
                ? repository.findByEnvironmentNameOrderByInspectedAtDesc(environmentName.trim())
                : repository.findTop25ByOrderByInspectedAtDesc();
        return list.stream().map(e -> toResponse(e, deserializeFindings(e.getFindingsJson()))).toList();
    }

    public static List<TlsFindingItem> evaluateEndpointFindings(ProbeSnapshot snap, boolean legacyTlsAccepted) {
        List<TlsFindingItem> findings = new ArrayList<>();

        if (legacyTlsAccepted || "TLSv1".equalsIgnoreCase(snap.tlsVersion()) || "TLSv1.1".equalsIgnoreCase(snap.tlsVersion())) {
            findings.add(new TlsFindingItem(
                    "TLS-001",
                    Severity.CRITICAL,
                    "Deprecated TLS 1.0 / 1.1 supported",
                    "Server accepted a legacy TLS 1.0 or 1.1 handshake (negotiated: " + snap.tlsVersion() + ").",
                    "Disable TLS 1.0 and 1.1 at the ingress/load-balancer and enforce TLS 1.3 minimum."));
        } else if ("TLSv1.2".equalsIgnoreCase(snap.tlsVersion())) {
            findings.add(new TlsFindingItem(
                    "TLS-002",
                    Severity.MEDIUM,
                    "TLS 1.2 negotiated instead of TLS 1.3",
                    "Endpoint negotiated " + snap.tlsVersion() + " with " + snap.cipherSuite() + ".",
                    "Enable TLS 1.3 (required for NIST ML-KEM hybrid key exchange X25519MLKEM768)."));
        }

        String upperCipher = snap.cipherSuite() != null ? snap.cipherSuite().toUpperCase(Locale.ROOT) : "";
        if (upperCipher.startsWith("TLS_RSA_") || upperCipher.contains("_RSA_WITH_")) {
            findings.add(new TlsFindingItem(
                    "TLS-003",
                    Severity.CRITICAL,
                    "Static RSA key exchange lacks forward secrecy",
                    "Cipher suite " + snap.cipherSuite() + " uses classical RSA key transport.",
                    "Remove static RSA cipher suites and upgrade to TLS 1.3 with X25519MLKEM768."));
        } else if (!snap.pqcHybridNegotiated()) {
            findings.add(new TlsFindingItem(
                    "TLS-004",
                    Severity.HIGH,
                    "Classical non-PQC key exchange (HNDL exposure)",
                    "Key exchange (" + snap.keyExchange() + ") is vulnerable to Harvest-Now-Decrypt-Later via Shor's algorithm.",
                    "Enable hybrid post-quantum key agreement (X25519MLKEM768 / FIPS 203 ML-KEM-768) on the TLS terminator."));
        }

        if (snap.certKeyAlgorithm() != null) {
            String algo = snap.certKeyAlgorithm().toUpperCase(Locale.ROOT);
            int bits = snap.certKeyBits() != null ? snap.certKeyBits() : 0;
            if ("RSA".equals(algo) && bits > 0 && bits < 2048) {
                findings.add(new TlsFindingItem(
                        "TLS-005",
                        Severity.CRITICAL,
                        "Weak RSA certificate key (< 2048 bits)",
                        "Leaf certificate uses RSA-" + bits + ", broken classically and quantumly.",
                        "Rotate immediately to >= 2048-bit / ECDSA P-256 and plan migration to FIPS 204 ML-DSA certificates."));
            } else if ("RSA".equals(algo) || "EC".equals(algo) || "ECDSA".equals(algo) || "EDDSA".equals(algo)) {
                findings.add(new TlsFindingItem(
                        "TLS-005",
                        Severity.HIGH,
                        "Quantum-vulnerable certificate signature key (" + algo + (bits > 0 ? "-" + bits : "") + ")",
                        "Leaf certificate public key uses classical " + algo + ", which Shor's algorithm can forge on a CRQC.",
                        "Prepare PKI automation (cert-manager / ACME) for NIST FIPS 204 ML-DSA-65 or composite X.509 certificates."));
            }
        }

        if (!snap.certTrusted() || (snap.daysUntilExpiry() != null && snap.daysUntilExpiry() < 0)) {
            findings.add(new TlsFindingItem(
                    "TLS-006",
                    Severity.CRITICAL,
                    "Untrusted or expired TLS certificate",
                    snap.trustError() != null ? snap.trustError() : "Certificate expired (" + snap.daysUntilExpiry() + " days).",
                    "Renew and install a valid certificate chain signed by a trusted CA."));
        } else if (snap.daysUntilExpiry() != null && snap.daysUntilExpiry() <= 30) {
            findings.add(new TlsFindingItem(
                    "TLS-006",
                    Severity.MEDIUM,
                    "Certificate expires within 30 days",
                    "Certificate expires in " + snap.daysUntilExpiry() + " day(s).",
                    "Automate certificate renewal before expiration."));
        }

        if (findings.isEmpty()) {
            findings.add(new TlsFindingItem(
                    "TLS-OK",
                    Severity.LOW,
                    "Strong TLS 1.3 + PQC hybrid posture",
                    "Endpoint negotiated TLS 1.3 with hybrid post-quantum key exchange and a valid certificate.",
                    "Continue monitoring certificate lifetimes and FIPS 204 certificate adoption."));
        }

        return findings;
    }

    public static K8sEvaluation evaluateK8sDocuments(List<Map<String, Object>> docs, String fallbackName) {
        List<TlsFindingItem> findings = new ArrayList<>();
        String targetName = (fallbackName != null && !fallbackName.isBlank()) ? fallbackName.trim() : "k8s-ingress";
        String declaredProtocols = "unspecified";
        String declaredCiphers = "unspecified";
        boolean pqcHybrid = false;
        boolean hasAnyTlsSection = false;

        for (Map<String, Object> doc : docs) {
            Object kindObj = doc.get("kind");
            String kind = kindObj != null ? String.valueOf(kindObj) : "Resource";
            Map<String, Object> metadata = asMap(doc.get("metadata"));
            if (metadata.containsKey("name")) {
                targetName = kind + "/" + metadata.get("name");
            }
            Map<String, Object> annotations = asMap(metadata.get("annotations"));

            String protocols = findAnnotation(annotations, "ssl-protocols", "tls-min-version", "minProtocolVersion");
            if (protocols != null) {
                declaredProtocols = protocols;
                String upper = protocols.toUpperCase(Locale.ROOT);
                if (upper.contains("TLSV1.0") || upper.contains("TLSV1 ") || upper.endsWith("TLSV1")
                        || upper.contains("TLSV1.1") || upper.contains("SSLV3")) {
                    findings.add(new TlsFindingItem(
                            "K8S-TLS-001",
                            Severity.CRITICAL,
                            "Legacy TLS protocol enabled in Ingress annotation",
                            "Found ssl-protocols/tls-min-version='" + protocols + "' on " + targetName + ".",
                            "Restrict protocols strictly to 'TLSv1.3' (or 'TLSv1.2 TLSv1.3' during migration)."));
                } else if (!upper.contains("1.3")) {
                    findings.add(new TlsFindingItem(
                            "K8S-TLS-002",
                            Severity.MEDIUM,
                            "TLS 1.3 not enabled in Ingress configuration",
                            "Declared protocols '" + protocols + "' omit TLSv1.3.",
                            "Add TLSv1.3 to support hybrid post-quantum key exchange."));
                }
            }

            String ciphers = findAnnotation(annotations, "ssl-ciphers", "ssl-ecdh-curve", "cipher-suites");
            if (ciphers != null) {
                declaredCiphers = ciphers;
                String upperCiphers = ciphers.toUpperCase(Locale.ROOT);
                if (upperCiphers.contains("RC4") || upperCiphers.contains("3DES") || upperCiphers.contains("DES")
                        || upperCiphers.contains("MD5") || upperCiphers.contains("RSA_WITH_")) {
                    findings.add(new TlsFindingItem(
                            "K8S-TLS-003",
                            Severity.CRITICAL,
                            "Weak or static-RSA cipher suites configured",
                            "Configured ciphers/curves '" + ciphers + "' contain deprecated algorithms.",
                            "Remove RC4/3DES/static-RSA ciphers and enable TLS 1.3 AEAD suites + X25519MLKEM768."));
                }
                if (upperCiphers.contains("MLKEM") || upperCiphers.contains("KYBER")) {
                    pqcHybrid = true;
                }
            }

            Map<String, Object> spec = asMap(doc.get("spec"));
            if (spec.containsKey("tls") && spec.get("tls") instanceof List<?> tlsList && !tlsList.isEmpty()) {
                hasAnyTlsSection = true;
                for (Object item : tlsList) {
                    Map<String, Object> tlsEntry = asMap(item);
                    if (!tlsEntry.containsKey("secretName") || String.valueOf(tlsEntry.get("secretName")).isBlank()) {
                        findings.add(new TlsFindingItem(
                                "K8S-TLS-004",
                                Severity.HIGH,
                                "Ingress TLS block missing secretName",
                                "A spec.tls entry on " + targetName + " has no secretName configured.",
                                "Bind a cert-manager managed TLS Secret to each Ingress host."));
                    }
                }
            }
        }

        if (!hasAnyTlsSection) {
            findings.add(new TlsFindingItem(
                    "K8S-TLS-005",
                    Severity.CRITICAL,
                    "Manifest exposes routes without spec.tls",
                    "No spec.tls certificate configuration found in " + targetName + ".",
                    "Configure spec.tls with cert-manager and enforce TLS 1.3 termination."));
        }

        if (!pqcHybrid) {
            findings.add(new TlsFindingItem(
                    "K8S-TLS-006",
                    Severity.HIGH,
                    "No PQC hybrid key exchange configured (X25519MLKEM768)",
                    "Ingress configuration does not specify ML-KEM / Kyber hybrid curves or groups.",
                    "Configure ingress-nginx/Envoy/Gateway TLS groups to prefer X25519MLKEM768 (NIST FIPS 203)."));
        }

        return new K8sEvaluation(targetName, declaredProtocols, declaredCiphers, pqcHybrid, findings);
    }

    private ProbeSnapshot executeTlsHandshake(String host, int port) {
        AtomicBoolean trusted = new AtomicBoolean(true);
        StringBuilder trustErr = new StringBuilder();

        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            X509TrustManager defaultTm = (X509TrustManager) tmf.getTrustManagers()[0];

            X509TrustManager inspectingTm = new X509TrustManager() {
                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return defaultTm.getAcceptedIssuers();
                }

                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    defaultTm.checkClientTrusted(chain, authType);
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                    try {
                        defaultTm.checkServerTrusted(chain, authType);
                    } catch (CertificateException ex) {
                        trusted.set(false);
                        trustErr.append(ex.getMessage());
                    }
                }
            };

            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] { inspectingTm }, null);

            try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                SSLParameters params = socket.getSSLParameters();
                params.setServerNames(List.of(new SNIHostName(host)));
                socket.setSSLParameters(params);
                socket.setSoTimeout(TIMEOUT_MS);
                socket.connect(new InetSocketAddress(host, port), TIMEOUT_MS);
                socket.startHandshake();

                SSLSession session = socket.getSession();
                String protocol = session.getProtocol();
                String cipher = session.getCipherSuite();
                String keyExchange = inferKeyExchange(protocol, cipher);
                boolean pqcHybrid = keyExchange.toUpperCase(Locale.ROOT).contains("MLKEM");

                Certificate[] certs = session.getPeerCertificates();
                String subject = null, issuer = null, keyAlgo = null;
                Integer keyBits = null;
                Instant expiresAt = null;
                Integer daysLeft = null;

                if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                    subject = x509.getSubjectX500Principal().getName();
                    issuer = x509.getIssuerX500Principal().getName();
                    PublicKey pub = x509.getPublicKey();
                    keyAlgo = pub.getAlgorithm();
                    if (pub instanceof RSAPublicKey rsa) {
                        keyBits = rsa.getModulus().bitLength();
                    } else if (pub instanceof ECPublicKey ec) {
                        keyBits = ec.getParams().getOrder().bitLength();
                    }
                    expiresAt = x509.getNotAfter().toInstant();
                    daysLeft = (int) Duration.between(Instant.now(), expiresAt).toDays();
                }

                return new ProbeSnapshot(
                        protocol, cipher, keyExchange, pqcHybrid,
                        subject, issuer, keyAlgo, keyBits, expiresAt, daysLeft,
                        trusted.get(), trustErr.isEmpty() ? null : trustErr.toString());
            }
        } catch (IOException ex) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_GATEWAY,
                    "Failed to connect/handshake with " + host + ":" + port + " — " + ex.getMessage(),
                    ex);
        } catch (Exception ex) {
            throw new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    "TLS probe error: " + ex.getMessage(),
                    ex);
        }
    }

    private boolean supportsLegacyProtocols(String host, int port) {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] { new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
            }}, null);
            try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                socket.setEnabledProtocols(new String[] { "TLSv1", "TLSv1.1" });
                socket.setSoTimeout(2500);
                socket.connect(new InetSocketAddress(host, port), 2500);
                socket.startHandshake();
                return true;
            }
        } catch (Exception ignored) {
            return false;
        }
    }

    private static String inferKeyExchange(String protocol, String cipher) {
        String c = cipher != null ? cipher.toUpperCase(Locale.ROOT) : "";
        if (c.contains("MLKEM") || c.contains("KYBER")) return "X25519MLKEM768";
        if ("TLSv1.3".equalsIgnoreCase(protocol)) return "ECDHE (X25519 / P-256)";
        if (c.contains("ECDHE")) return "ECDHE";
        if (c.contains("DHE")) return "DHE";
        if (c.startsWith("TLS_RSA_") || c.contains("_RSA_WITH_")) return "RSA (Static)";
        return "Classical";
    }

    public static double computeScore(List<TlsFindingItem> findings) {
        int penalty = 0;
        for (TlsFindingItem f : findings) {
            if ("TLS-OK".equals(f.ruleId())) continue;
            switch (f.severity()) {
                case CRITICAL -> penalty += 30;
                case HIGH -> penalty += 15;
                case MEDIUM -> penalty += 8;
                case LOW -> penalty += 2;
            }
        }
        return Math.max(0.0, 100.0 - penalty);
    }

    private static Severity highestSeverity(List<TlsFindingItem> findings) {
        Severity max = Severity.LOW;
        for (TlsFindingItem f : findings) {
            if (severityRank(f.severity()) > severityRank(max)) {
                max = f.severity();
            }
        }
        return max;
    }

    private static int severityRank(Severity s) {
        return switch (s) {
            case CRITICAL -> 4;
            case HIGH -> 3;
            case MEDIUM -> 2;
            case LOW -> 1;
        };
    }

    private static String sanitizeHost(String raw) {
        String trimmed = raw.trim()
                .replaceFirst("^https?://", "")
                .split("/")[0];
        if (trimmed.contains(":")) {
            trimmed = trimmed.split(":")[0];
        }
        if (trimmed.isBlank() || trimmed.contains(" ")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid hostname: " + raw);
        }
        return trimmed;
    }

    private static String normalizeEnv(String env) {
        return (env != null && !env.isBlank()) ? env.trim() : "production";
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object obj) {
        return (obj instanceof Map<?, ?> map) ? (Map<String, Object>) map : Map.of();
    }

    private static String findAnnotation(Map<String, Object> annotations, String... suffixes) {
        for (Map.Entry<String, Object> entry : annotations.entrySet()) {
            String key = entry.getKey().toLowerCase(Locale.ROOT);
            for (String suffix : suffixes) {
                if (key.endsWith(suffix.toLowerCase(Locale.ROOT)) && entry.getValue() != null) {
                    return String.valueOf(entry.getValue());
                }
            }
        }
        return null;
    }

    private String serializeFindings(List<TlsFindingItem> findings) {
        try {
            return objectMapper.writeValueAsString(findings);
        } catch (JsonProcessingException ex) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to serialize findings", ex);
        }
    }

    private List<TlsFindingItem> deserializeFindings(String json) {
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }

    private TlsInspectionResponse toResponse(TlsInspectionEntity e, List<TlsFindingItem> findings) {
        return new TlsInspectionResponse(
                e.getId(),
                e.getEnvironmentName(),
                e.getSourceType(),
                e.getTarget(),
                e.getPort(),
                e.getTlsVersion(),
                e.getCipherSuite(),
                e.getKeyExchange(),
                e.isPqcHybridNegotiated(),
                e.getCertSubject(),
                e.getCertIssuer(),
                e.getCertKeyAlgorithm(),
                e.getCertKeyBits(),
                e.getCertExpiresAt(),
                e.getDaysUntilExpiry(),
                e.getQuantumReadinessScore().doubleValue(),
                e.getRiskLevel(),
                findings,
                e.getInspectedAt());
    }

    public record ProbeSnapshot(
            String tlsVersion,
            String cipherSuite,
            String keyExchange,
            boolean pqcHybridNegotiated,
            String certSubject,
            String certIssuer,
            String certKeyAlgorithm,
            Integer certKeyBits,
            Instant certExpiresAt,
            Integer daysUntilExpiry,
            boolean certTrusted,
            String trustError
    ) {}

    public record K8sEvaluation(
            String targetName,
            String declaredProtocols,
            String declaredCiphers,
            boolean pqcHybridConfigured,
            List<TlsFindingItem> findings
    ) {}
}
