package ru.cleaning.service;

import org.slf4j.LoggerFactory;
import ru.cleaning.common.SecurityUtils;
import ru.cleaning.db.Database;
import ru.cleaning.repository.AuditRepository;

public final class AuditService {
    private final Database database;
    private final AuditRepository auditRepository;

    public AuditService(Database database, AuditRepository auditRepository) {
        this.database = database;
        this.auditRepository = auditRepository;
    }

    public void record(Long actorId, String action, String entityType, Long entityId, String ip, String details) {
        String safeDetails = SecurityUtils.safeText(details, 1000);
        String safeIp = SecurityUtils.safeText(ip, 80);
        String safeAction = SecurityUtils.safeText(action, 100);
        try {
            database.withConnection(connection ->
                    auditRepository.insert(connection, actorId, safeAction, entityType, entityId, safeIp, safeDetails));
            LoggerFactory.getLogger("AUDIT").info("action={} actor={} entity={} id={} ip={} details={}",
                    action, actorId, entityType, entityId, safeIp, safeDetails);
        } catch (RuntimeException e) {
            LoggerFactory.getLogger("SECURITY").error("Could not persist audit event action={}", action, e);
        }
    }

    public void recordServerError(String errorType, String ip) {
        record(null, "server_error", "api", null, ip, SecurityUtils.safeText(errorType, 100));
    }
}
