package com.tlsinspector.api.controller;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class TlsControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void inspectK8sManifestAndListInspections() throws Exception {
        String payload = """
                {
                  "environmentName": "staging",
                  "name": "edge-ingress",
                  "yamlContent": "apiVersion: networking.k8s.io/v1\\nkind: Ingress\\nmetadata:\\n  name: edge-ingress\\n  annotations:\\n    nginx.ingress.kubernetes.io/ssl-protocols: TLSv1.3\\n    nginx.ingress.kubernetes.io/ssl-ecdh-curve: X25519MLKEM768\\nspec:\\n  tls:\\n    - hosts: [app.example.com]\\n      secretName: edge-cert\\n"
                }
                """;

        mockMvc.perform(post("/api/v1/tls/inspect-k8s")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sourceType").value("K8S_MANIFEST"))
                .andExpect(jsonPath("$.pqcHybridNegotiated").value(true))
                .andExpect(jsonPath("$.quantumReadinessScore").value(100.0));

        mockMvc.perform(get("/api/v1/tls/inspections").param("environmentName", "staging"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].target").value("Ingress/edge-ingress"));
    }
}
