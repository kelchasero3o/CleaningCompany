package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;
import ru.cleaning.model.AuthUser;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public final class SessionRepository extends RepositorySupport {
    public SessionRepository(Database database) {
        super(database);
    }

    public void insert(Connection connection, String sessionHash, String csrfHash, long userId, int ttlDays)
            throws SQLException {
        execute(connection, """
                INSERT INTO app_session(id_hash, csrf_hash, user_id, expires_at)
                VALUES (?, ?, ?, NOW() + (? * INTERVAL '1 day'))
                """, ps -> {
            ps.setString(1, sessionHash);
            ps.setString(2, csrfHash);
            ps.setLong(3, userId);
            ps.setInt(4, ttlDays);
        });
    }

    public int deleteByHash(Connection connection, String sessionHash) throws SQLException {
        return execute(connection, "DELETE FROM app_session WHERE id_hash = ?",
                ps -> ps.setString(1, sessionHash));
    }

    public int deleteByUser(Connection connection, long userId) throws SQLException {
        return execute(connection, "DELETE FROM app_session WHERE user_id=?",
                ps -> ps.setLong(1, userId));
    }

    public int deleteByUserExcept(Connection connection, long userId, String keepSessionHash) throws SQLException {
        return execute(connection, "DELETE FROM app_session WHERE user_id = ? AND id_hash <> ?", ps -> {
            ps.setLong(1, userId);
            ps.setString(2, keepSessionHash);
        });
    }

    public AuthUser findAuthUser(Connection connection, String sessionHash) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT u.id, u.username, u.full_name AS "fullName", u.role,
                       u.must_change_password AS "mustChangePassword",
                       latest.requested_role AS "requestedRole",
                       latest.status AS "roleRequestStatus"
                FROM app_session s JOIN app_user u ON u.id=s.user_id
                LEFT JOIN LATERAL (
                    SELECT requested_role, status FROM role_request
                    WHERE user_id=u.id ORDER BY requested_at DESC, id DESC LIMIT 1
                ) latest ON TRUE
                WHERE s.id_hash=? AND s.expires_at>NOW() AND u.active=TRUE
                """)) {
            ps.setString(1, sessionHash);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                return new AuthUser(
                        rs.getLong("id"),
                        rs.getString("username"),
                        rs.getString("fullName"),
                        rs.getString("role"),
                        rs.getBoolean("mustChangePassword"),
                        rs.getString("requestedRole"),
                        rs.getString("roleRequestStatus"));
            }
        }
    }

    public String findCsrfHash(Connection connection, String sessionHash, long userId) throws SQLException {
        return scalarString(connection, """
                SELECT csrf_hash FROM app_session WHERE id_hash=? AND user_id=? AND expires_at>NOW()
                """, ps -> {
            ps.setString(1, sessionHash);
            ps.setLong(2, userId);
        });
    }
}
