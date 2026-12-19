package com.tlsinspector.api.controller;

import com.tlsinspector.api.dto.TlsDtos.K8sTlsInspectRequest;
import com.tlsinspector.api.dto.TlsDtos.TlsInspectionResponse;
import com.tlsinspector.api.dto.TlsDtos.TlsProbeRequest;
import com.tlsinspector.api.service.TlsInspectorService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/tls")
public class TlsController {

    private final TlsInspectorService tlsInspectorService;

    public TlsController(TlsInspectorService tlsInspectorService) {
        this.tlsInspectorService = tlsInspectorService;
    }

    @PostMapping("/probe")
    public TlsInspectionResponse probeEndpoint(@Valid @RequestBody TlsProbeRequest req) {
        return tlsInspectorService.probeEndpoint(req);
    }

    @PostMapping("/inspect-k8s")
    public TlsInspectionResponse inspectK8s(@Valid @RequestBody K8sTlsInspectRequest req) {
        return tlsInspectorService.inspectK8sManifest(req);
    }

    @GetMapping("/inspections")
    public List<TlsInspectionResponse> listInspections(@RequestParam(required = false) String environmentName) {
        return tlsInspectorService.listInspections(environmentName);
    }
}
