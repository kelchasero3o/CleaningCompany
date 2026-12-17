package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;
import ru.cleaning.model.UserAccount;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

public final class UserRepository extends RepositorySupport {
    private static final String USER_SELECT = """
            SELECT u.id, u.username, u.full_name AS "fullName", u.password_hash AS "passwordHash",
                   u.role, u.active, u.must_change_password AS "mustChangePassword",
                   latest.requested_role AS "requestedRole", latest.status AS "roleRequestStatus"
            FROM app_user u
            LEFT JOIN LATERAL (
                SELECT requested_role, status FROM role_request
                WHERE user_id=u.id ORDER BY requested_at DESC, id DESC LIMIT 1
            ) latest ON TRUE
            """;

    public UserRepository(Database database) {
        super(database);
    }

    public UserAccount findByUsername(Connection connection, String username) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(USER_SELECT + " WHERE u.username=?")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapAccount(rs) : null;
            }
        }
    }

    public UserAccount findById(Connection connection, long id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(USER_SELECT + " WHERE u.id=?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapAccount(rs) : null;
            }
        }
    }

    public long insert(Connection connection, String username, String fullName, String passwordHash,
                       String role, boolean mustChangePassword) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO app_user(username, full_name, password_hash, role, must_change_password)
                VALUES (?, ?, ?, ?, ?) RETURNING id
                """)) {
            ps.setString(1, username);
            ps.setString(2, fullName);
            ps.setString(3, passwordHash);
            ps.setString(4, role);
            ps.setBoolean(5, mustChangePassword);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public List<Map<String, Object>> listAll(Connection connection) throws SQLException {
        return query(connection, """
                SELECT id, username, full_name AS "fullName", role, active,
                       must_change_password AS "mustChangePassword", created_at AS "createdAt"
                FROM app_user ORDER BY role, full_name LIMIT 500
                """, ps -> {});
    }

    public List<Map<String, Object>> listActiveCleaners(Connection connection) throws SQLException {
        return query(connection, """
                SELECT id, username, full_name AS "fullName"
                FROM app_user WHERE role='cleaner' AND active=TRUE ORDER BY full_name
                """, ps -> {});
    }

    public int updateActive(Connection connection, long id, boolean active) throws SQLException {
        return execute(connection, "UPDATE app_user SET active=?, updated_at=NOW() WHERE id=?",
                ps -> {
                    ps.setBoolean(1, active);
                    ps.setLong(2, id);
                });
    }

    public int updateRole(Connection connection, long id, String role) throws SQLException {
        return execute(connection, "UPDATE app_user SET role=?, updated_at=NOW() WHERE id=?",
                ps -> {
                    ps.setString(1, role);
                    ps.setLong(2, id);
                });
    }

    public int promoteCleaner(Connection connection, long id, String role) throws SQLException {
        return execute(connection, """
                UPDATE app_user SET role=?, updated_at=NOW()
                WHERE id=? AND role='cleaner' AND active=TRUE
                """, ps -> {
            ps.setString(1, role);
            ps.setLong(2, id);
        });
    }

    public int updatePassword(Connection connection, long id, String passwordHash, boolean mustChangePassword)
            throws SQLException {
        return execute(connection, """
                UPDATE app_user SET password_hash=?, must_change_password=?, updated_at=NOW()
                WHERE id=?
                """, ps -> {
                    ps.setString(1, passwordHash);
                    ps.setBoolean(2, mustChangePassword);
                    ps.setLong(3, id);
                });
    }

    public int updateFullName(Connection connection, long id, String fullName) throws SQLException {
        return execute(connection, "UPDATE app_user SET full_name=?, updated_at=NOW() WHERE id=?",
                ps -> {
                    ps.setString(1, fullName);
                    ps.setLong(2, id);
                });
    }

    public long countOtherActiveAdmins(Connection connection, long excludedId) throws SQLException {
        return scalarLong(connection, """
                SELECT COUNT(*) FROM app_user
                WHERE role='admin' AND active=TRUE AND id<>?
                """, ps -> ps.setLong(1, excludedId));
    }

    private static UserAccount mapAccount(ResultSet rs) throws SQLException {
        return new UserAccount(
                rs.getLong("id"),
                rs.getString("username"),
                rs.getString("fullName"),
                rs.getString("passwordHash"),
                rs.getString("role"),
                rs.getBoolean("active"),
                rs.getBoolean("mustChangePassword"),
                rs.getString("requestedRole"),
                rs.getString("roleRequestStatus"));
    }
}
