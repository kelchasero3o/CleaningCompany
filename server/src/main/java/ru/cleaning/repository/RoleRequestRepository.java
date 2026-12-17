package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;
import ru.cleaning.model.RoleRequestReview;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

public final class RoleRequestRepository extends RepositorySupport {
    public RoleRequestRepository(Database database) {
        super(database);
    }

    public long insert(Connection connection, long userId, String requestedRole) throws SQLException {
        try (PreparedStatement insert = connection.prepareStatement("""
                INSERT INTO role_request(user_id, requested_role)
                VALUES (?, ?)
                RETURNING id
                """)) {
            insert.setLong(1, userId);
            insert.setString(2, requestedRole);
            try (ResultSet rs = insert.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public List<Map<String, Object>> listByStatus(Connection connection, String status) throws SQLException {
        return query(connection, """
                SELECT r.id, r.user_id AS "userId", u.username,
                       u.full_name AS "fullName", u.active,
                       r.requested_role AS "requestedRole", r.status,
                       r.requested_at AS "requestedAt", r.reviewed_at AS "reviewedAt",
                       reviewer.username AS "reviewedBy"
                FROM role_request r
                JOIN app_user u ON u.id=r.user_id
                LEFT JOIN app_user reviewer ON reviewer.id=r.reviewed_by
                WHERE (?='all' OR r.status=?)
                ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END, r.requested_at DESC
                LIMIT 300
                """, ps -> {
            ps.setString(1, status);
            ps.setString(2, status);
        });
    }

    public RoleRequestReview lockForReview(Connection connection, long requestId) throws SQLException {
        try (PreparedStatement select = connection.prepareStatement("""
                SELECT r.user_id, r.requested_role, r.status, u.active
                FROM role_request r
                JOIN app_user u ON u.id=r.user_id
                WHERE r.id=?
                FOR UPDATE OF r, u
                """)) {
            select.setLong(1, requestId);
            try (ResultSet rs = select.executeQuery()) {
                if (!rs.next()) return null;
                return new RoleRequestReview(
                        rs.getLong(1),
                        rs.getString(2),
                        rs.getString(3),
                        rs.getBoolean(4));
            }
        }
    }

    public int markReviewed(Connection connection, long requestId, String status, long reviewerId, String note)
            throws SQLException {
        return execute(connection, """
                UPDATE role_request
                SET status=?, reviewed_at=NOW(), reviewed_by=?, review_note=?
                WHERE id=? AND status='pending'
                """, ps -> {
            ps.setString(1, status);
            ps.setLong(2, reviewerId);
            ps.setString(3, note);
            ps.setLong(4, requestId);
        });
    }

    public int resolvePendingForUser(Connection connection, long userId, String role, long reviewerId)
            throws SQLException {
        return execute(connection, """
                UPDATE role_request
                SET status=CASE WHEN requested_role=? THEN 'approved' ELSE 'rejected' END,
                    reviewed_at=NOW(), reviewed_by=?, review_note='Роль назначена CEO напрямую'
                WHERE user_id=? AND status='pending'
                """, ps -> {
            ps.setString(1, role);
            ps.setLong(2, reviewerId);
            ps.setLong(3, userId);
        });
    }
}
