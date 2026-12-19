package com.tlsinspector.api.dto;

import com.tlsinspector.api.model.Severity;
import com.tlsinspector.api.model.TlsSourceType;
import jakarta.validation.constraints.NotBlank;
import java.time.Instant;
import java.util.List;

public final class TlsDtos {
    private TlsDtos() {}

    public record TlsProbeRequest(
            @NotBlank String host,
            Integer port,
            String environmentName
    ) {}

    public record K8sTlsInspectRequest(
            @NotBlank String yamlContent,
            String name,
            String environmentName
    ) {}

    public record TlsFindingItem(
            String ruleId,
            Severity severity,
            String title,
            String detail,
            String recommendation
    ) {}

    public record TlsInspectionResponse(
            Long id,
            String environmentName,
            TlsSourceType sourceType,
            String target,
            Integer port,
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
            double quantumReadinessScore,
            Severity riskLevel,
            List<TlsFindingItem> findings,
            Instant inspectedAt
    ) {}
}
