package com.tlsinspector.api.repository;

import com.tlsinspector.api.model.TlsInspectionEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TlsInspectionRepository extends JpaRepository<TlsInspectionEntity, Long> {
    List<TlsInspectionEntity> findTop25ByOrderByInspectedAtDesc();
    List<TlsInspectionEntity> findByEnvironmentNameOrderByInspectedAtDesc(String environmentName);
}
