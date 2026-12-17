package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

public final class AuditRepository extends RepositorySupport {
    public AuditRepository(Database database) {
        super(database);
    }

    public int insert(Connection connection, Long actorId, String action, String entityType,
                      Long entityId, String ipAddress, String details) throws SQLException {
        return execute(connection, """
                INSERT INTO audit_event(actor_user_id, action, entity_type, entity_id, ip_address, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """, ps -> {
            if (actorId == null) ps.setNull(1, java.sql.Types.BIGINT); else ps.setLong(1, actorId);
            ps.setString(2, action);
            ps.setString(3, entityType);
            if (entityId == null) ps.setNull(4, java.sql.Types.BIGINT); else ps.setLong(4, entityId);
            ps.setString(5, ipAddress);
            ps.setString(6, details);
        });
    }

    public List<Map<String, Object>> list(Connection connection, int limit) throws SQLException {
        return query(connection, """
                SELECT a.id, a.action, a.entity_type AS "entityType", a.entity_id AS "entityId",
                       a.ip_address AS "ipAddress", a.details, a.created_at AS "createdAt",
                       u.username AS "actorUsername", u.full_name AS "actorName"
                FROM audit_event a LEFT JOIN app_user u ON u.id=a.actor_user_id
                ORDER BY a.created_at DESC LIMIT ?
                """, ps -> ps.setInt(1, limit));
    }
}
