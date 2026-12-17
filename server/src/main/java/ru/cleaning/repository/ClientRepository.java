package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

public final class ClientRepository extends RepositorySupport {
    public ClientRepository(Database database) {
        super(database);
    }

    public List<Map<String, Object>> list(Connection connection, boolean archived) throws SQLException {
        String archiveCondition = archived ? "archived_at IS NOT NULL" : "archived_at IS NULL";
        return query(connection, """
                SELECT id, kind, name, phone, email, address, notes, created_at, updated_at
                FROM client WHERE
                """ + archiveCondition + " ORDER BY name LIMIT 500", ps -> {});
    }

    public long insert(Connection connection, String kind, String name, String phone, String email,
                       String address, String notes) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO client(kind, name, phone, email, address, notes)
                VALUES (?, ?, ?, ?, ?, ?) RETURNING id
                """)) {
            statement.setString(1, kind);
            statement.setString(2, name);
            statement.setString(3, phone);
            statement.setString(4, email);
            statement.setString(5, address);
            statement.setString(6, notes);
            try (ResultSet rs = statement.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public String findActiveAddress(Connection connection, long clientId) throws SQLException {
        return scalarString(connection,
                "SELECT address FROM client WHERE id=? AND archived_at IS NULL",
                ps -> ps.setLong(1, clientId));
    }

    public int update(Connection connection, long id, String kind, String name, String phone,
                      String email, String address, String notes) throws SQLException {
        return execute(connection, """
                UPDATE client SET kind=?, name=?, phone=?, email=?, address=?, notes=?, updated_at=NOW()
                WHERE id=? AND archived_at IS NULL
                """, ps -> {
            ps.setString(1, kind);
            ps.setString(2, name);
            ps.setString(3, phone);
            ps.setString(4, email);
            ps.setString(5, address);
            ps.setString(6, notes);
            ps.setLong(7, id);
        });
    }

    public int archive(Connection connection, long id) throws SQLException {
        return execute(connection,
                "UPDATE client SET archived_at=NOW(), updated_at=NOW() WHERE id=? AND archived_at IS NULL",
                ps -> ps.setLong(1, id));
    }

    public int restore(Connection connection, long id) throws SQLException {
        return execute(connection, """
                UPDATE client SET archived_at=NULL, updated_at=NOW()
                WHERE id=? AND archived_at IS NOT NULL
                """, ps -> ps.setLong(1, id));
    }
}
