package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

public final class StatisticsRepository extends RepositorySupport {
    public StatisticsRepository(Database database) {
        super(database);
    }

    public List<Map<String, Object>> ordersByStatusForCleaner(Connection connection, long cleanerId)
            throws SQLException {
        return query(connection, """
                SELECT status, COUNT(*) AS count FROM cleaning_order
                WHERE cleaner_id=? GROUP BY status ORDER BY status
                """, ps -> ps.setLong(1, cleanerId));
    }

    public long countActiveClients(Connection connection) throws SQLException {
        return scalarLong(connection, "SELECT COUNT(*) FROM client WHERE archived_at IS NULL", ps -> {});
    }

    public long countActiveCleaners(Connection connection) throws SQLException {
        return scalarLong(connection,
                "SELECT COUNT(*) FROM app_user WHERE role='cleaner' AND active=TRUE", ps -> {});
    }

    public long countLowStockItems(Connection connection) throws SQLException {
        return scalarLong(connection,
                "SELECT COUNT(*) FROM inventory_item WHERE quantity < min_quantity", ps -> {});
    }

    public List<Map<String, Object>> ordersByStatus(Connection connection) throws SQLException {
        return query(connection,
                "SELECT status, COUNT(*) AS count FROM cleaning_order GROUP BY status ORDER BY status",
                ps -> {});
    }

    public List<Map<String, Object>> recentOrders(Connection connection) throws SQLException {
        return query(connection, """
                SELECT o.id, o.status, o.scheduled_at AS "scheduledAt", c.name AS "clientName",
                       u.full_name AS "cleanerName"
                FROM cleaning_order o JOIN client c ON c.id=o.client_id
                LEFT JOIN app_user u ON u.id=o.cleaner_id
                ORDER BY o.created_at DESC LIMIT 8
                """, ps -> {});
    }
}
