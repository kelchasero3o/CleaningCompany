package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;
import ru.cleaning.model.OrderConsumptionInfo;
import ru.cleaning.model.OrderSchedule;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public final class OrderRepository extends RepositorySupport {
    private static final String ORDER_SELECT = """
            SELECT o.id, o.client_id AS "clientId", o.cleaner_id AS "cleanerId",
                   o.service_type AS "serviceType", o.scheduled_at AS "scheduledAt",
                   o.duration_minutes AS "durationMinutes", o.area_sqm AS "areaSqm",
                   o.address, o.special_requests AS "specialRequests",
                   o.estimated_price AS "estimatedPrice", o.status,
                   c.name AS "clientName", c.phone AS "clientPhone",
                   u.full_name AS "cleanerName", o.created_at AS "createdAt"
            FROM cleaning_order o
            JOIN client c ON c.id=o.client_id
            LEFT JOIN app_user u ON u.id=o.cleaner_id
            """;

    public OrderRepository(Database database) {
        super(database);
    }

    public List<Map<String, Object>> list(Connection connection, Long cleanerId, String status, String scope)
            throws SQLException {
        StringBuilder sql = new StringBuilder(ORDER_SELECT).append(" WHERE 1=1");
        List<Object> parameters = new ArrayList<>();
        if (cleanerId != null) {
            sql.append(" AND o.cleaner_id=?");
            parameters.add(cleanerId);
        }
        if (status != null && !status.isBlank()) {
            sql.append(" AND o.status=?");
            parameters.add(status);
        }
        if ("today".equals(scope)) {
            sql.append(" AND o.scheduled_at >= date_trunc('day', NOW()) AND o.scheduled_at < date_trunc('day', NOW()) + INTERVAL '1 day'");
        } else if ("week".equals(scope)) {
            sql.append(" AND o.scheduled_at >= date_trunc('week', NOW()) AND o.scheduled_at < date_trunc('week', NOW()) + INTERVAL '1 week'");
        }
        sql.append(" ORDER BY o.scheduled_at DESC LIMIT 300");
        return query(connection, sql.toString(), ps -> bind(ps, parameters));
    }

    public Map<String, Object> findById(Connection connection, long id) throws SQLException {
        List<Map<String, Object>> rows = query(connection, ORDER_SELECT + " WHERE o.id=?",
                ps -> ps.setLong(1, id));
        return rows.isEmpty() ? null : rows.get(0);
    }

    public long insert(Connection connection, long clientId, Long cleanerId, long createdBy,
                       String serviceType, Instant scheduledAt, int duration, BigDecimal area,
                       String address, String specialRequests, BigDecimal estimatedPrice, String status)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO cleaning_order(
                    client_id, cleaner_id, created_by, service_type, scheduled_at,
                    duration_minutes, area_sqm, address, special_requests, estimated_price, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING id
                """)) {
            ps.setLong(1, clientId);
            if (cleanerId == null) ps.setNull(2, java.sql.Types.BIGINT); else ps.setLong(2, cleanerId);
            ps.setLong(3, createdBy);
            ps.setString(4, serviceType);
            ps.setTimestamp(5, Timestamp.from(scheduledAt));
            ps.setInt(6, duration);
            ps.setBigDecimal(7, area);
            ps.setString(8, address);
            ps.setString(9, specialRequests);
            ps.setBigDecimal(10, estimatedPrice);
            ps.setString(11, status);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public int assign(Connection connection, long orderId, long cleanerId) throws SQLException {
        return execute(connection, """
                UPDATE cleaning_order SET cleaner_id=?, status='assigned', updated_at=NOW(), version=version+1
                WHERE id=?
                """, ps -> {
            ps.setLong(1, cleanerId);
            ps.setLong(2, orderId);
        });
    }

    public OrderSchedule lockSchedule(Connection connection, long orderId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT scheduled_at, duration_minutes, status FROM cleaning_order WHERE id=? FOR UPDATE
                """)) {
            ps.setLong(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                return new OrderSchedule(rs.getTimestamp(1).toInstant(), rs.getInt(2), rs.getString(3));
            }
        }
    }

    public int updateStatus(Connection connection, long orderId, String next, String current, Long cleanerId)
            throws SQLException {
        String sql = """
                UPDATE cleaning_order SET status=?, updated_at=NOW(), version=version+1
                WHERE id=? AND status=?
                """ + (cleanerId != null ? " AND cleaner_id=?" : "");
        return execute(connection, sql, ps -> {
            ps.setString(1, next);
            ps.setLong(2, orderId);
            ps.setString(3, current);
            if (cleanerId != null) ps.setLong(4, cleanerId);
        });
    }

    public boolean lockActiveCleaner(Connection connection, long cleanerId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT id FROM app_user WHERE id=? AND role='cleaner' AND active=TRUE FOR UPDATE
                """)) {
            ps.setLong(1, cleanerId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public boolean hasScheduleConflict(Connection connection, long cleanerId, Instant scheduledAt,
                                       int durationMinutes, Long excludedOrderId) throws SQLException {
        String sql = """
                SELECT 1 FROM cleaning_order
                WHERE cleaner_id=? AND status<>'cancelled'
                  AND scheduled_at < CAST(? AS TIMESTAMPTZ)
                  AND scheduled_at + (duration_minutes * INTERVAL '1 minute') > CAST(? AS TIMESTAMPTZ)
                """ + (excludedOrderId == null ? "" : " AND id<>?") + " LIMIT 1";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setLong(1, cleanerId);
            Instant scheduledEnd = scheduledAt.plusSeconds(durationMinutes * 60L);
            ps.setTimestamp(2, Timestamp.from(scheduledEnd));
            ps.setTimestamp(3, Timestamp.from(scheduledAt));
            if (excludedOrderId != null) ps.setLong(4, excludedOrderId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public List<Map<String, Object>> listNotes(Connection connection, long orderId) throws SQLException {
        return query(connection, """
                SELECT n.id, n.order_id AS "orderId", n.kind, n.content,
                       n.created_at AS "createdAt",
                       COALESCE(u.full_name, 'Пользователь удалён') AS "authorName"
                FROM order_note n
                LEFT JOIN app_user u ON u.id=n.author_user_id
                WHERE n.order_id=?
                ORDER BY n.created_at, n.id
                """, ps -> ps.setLong(1, orderId));
    }

    public long insertNote(Connection connection, long orderId, long authorId, String kind, String content)
            throws SQLException {
        try (PreparedStatement insert = connection.prepareStatement("""
                INSERT INTO order_note(order_id, author_user_id, kind, content)
                VALUES (?, ?, ?, ?)
                RETURNING id
                """)) {
            insert.setLong(1, orderId);
            insert.setLong(2, authorId);
            insert.setString(3, kind);
            insert.setString(4, content);
            try (ResultSet rs = insert.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public OrderConsumptionInfo lockForConsumption(Connection connection, long orderId) throws SQLException {
        try (PreparedStatement lock = connection.prepareStatement("""
                SELECT cleaner_id, status FROM cleaning_order WHERE id=? FOR UPDATE
                """)) {
            lock.setLong(1, orderId);
            try (ResultSet rs = lock.executeQuery()) {
                if (!rs.next()) return null;
                long cleanerId = rs.getLong(1);
                Long cleaner = rs.wasNull() ? null : cleanerId;
                return new OrderConsumptionInfo(cleaner, rs.getString(2));
            }
        }
    }

    private static void bind(PreparedStatement ps, List<Object> values) throws SQLException {
        for (int i = 0; i < values.size(); i++) ps.setObject(i + 1, values.get(i));
    }
}
