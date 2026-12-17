package ru.cleaning.service;

import ru.cleaning.common.Validation;
import ru.cleaning.db.Database;
import ru.cleaning.model.AuthUser;
import ru.cleaning.repository.AuditRepository;
import ru.cleaning.repository.StatisticsRepository;

import java.util.List;
import java.util.Map;

public final class ReportService {
    private final Database database;
    private final StatisticsRepository statisticsRepository;
    private final AuditRepository auditRepository;

    public ReportService(Database database, StatisticsRepository statisticsRepository,
                         AuditRepository auditRepository) {
        this.database = database;
        this.statisticsRepository = statisticsRepository;
        this.auditRepository = auditRepository;
    }

    public Map<String, Object> statistics(AuthUser user) {
        if (user.role().equals("cleaner")) {
            List<Map<String, Object>> own = database.withConnection(connection ->
                    statisticsRepository.ordersByStatusForCleaner(connection, user.id()));
            return Validation.obj("ordersByStatus", own);
        }
        return overview();
    }

    public Map<String, Object> overview() {
        return database.withConnection(connection -> Validation.obj(
                "activeClients", statisticsRepository.countActiveClients(connection),
                "activeCleaners", statisticsRepository.countActiveCleaners(connection),
                "lowStockItems", statisticsRepository.countLowStockItems(connection),
                "ordersByStatus", statisticsRepository.ordersByStatus(connection),
                "recentOrders", statisticsRepository.recentOrders(connection)));
    }

    public List<Map<String, Object>> audit(int limit) {
        int safeLimit = Math.min(300, Math.max(1, limit));
        return database.withConnection(connection -> auditRepository.list(connection, safeLimit));
    }
}
