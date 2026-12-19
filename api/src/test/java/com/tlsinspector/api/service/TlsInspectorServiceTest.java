package com.tlsinspector.api.service;

import static org.junit.jupiter.api.Assertions.*;

import com.tlsinspector.api.dto.TlsDtos.TlsFindingItem;
import com.tlsinspector.api.model.Severity;
import com.tlsinspector.api.service.TlsInspectorService.K8sEvaluation;
import com.tlsinspector.api.service.TlsInspectorService.ProbeSnapshot;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

class TlsInspectorServiceTest {

    @Test
    void flagsLegacyTlsStaticRsaAndExpiredCert() {
        ProbeSnapshot snap = new ProbeSnapshot(
                "TLSv1.1",
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "RSA (Static)",
                false,
                "CN=legacy.example.com",
                "CN=Example CA",
                "RSA",
                1024,
                Instant.now().minus(5, ChronoUnit.DAYS),
                -5,
                false,
                "Certificate expired"
        );

        List<TlsFindingItem> findings = TlsInspectorService.evaluateEndpointFindings(snap, true);
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("TLS-001") && f.severity() == Severity.CRITICAL));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("TLS-003") && f.severity() == Severity.CRITICAL));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("TLS-005") && f.severity() == Severity.CRITICAL));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("TLS-006") && f.severity() == Severity.CRITICAL));
        assertEquals(0.0, TlsInspectorService.computeScore(findings));
    }

    @Test
    void evaluatesKubernetesIngressYamlForWeakTlsAndMissingPqc() {
        String k8sYaml = """
                apiVersion: networking.k8s.io/v1
                kind: Ingress
                metadata:
                  name: payment-gateway
                  annotations:
                    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.1 TLSv1.2"
                    nginx.ingress.kubernetes.io/ssl-ciphers: "TLS_RSA_WITH_AES_128_CBC_SHA"
                spec:
                  tls:
                    - hosts:
                        - pay.example.com
                      secretName: pay-tls-secret
                """;
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        @SuppressWarnings("unchecked")
        Map<String, Object> doc = (Map<String, Object>) yaml.load(k8sYaml);

        K8sEvaluation eval = TlsInspectorService.evaluateK8sDocuments(List.of(doc), null);
        assertEquals("Ingress/payment-gateway", eval.targetName());
        assertFalse(eval.pqcHybridConfigured());
        assertTrue(eval.findings().stream().anyMatch(f -> f.ruleId().equals("K8S-TLS-001")));
        assertTrue(eval.findings().stream().anyMatch(f -> f.ruleId().equals("K8S-TLS-003")));
        assertTrue(eval.findings().stream().anyMatch(f -> f.ruleId().equals("K8S-TLS-006")));
    }
}
