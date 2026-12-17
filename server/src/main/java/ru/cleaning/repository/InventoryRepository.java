package ru.cleaning.repository;

import ru.cleaning.db.Database;
import ru.cleaning.db.RepositorySupport;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class InventoryRepository extends RepositorySupport {
    public InventoryRepository(Database database) {
        super(database);
    }

    public List<Map<String, Object>> listItems(Connection connection) throws SQLException {
        return query(connection, """
                SELECT id, name, category, unit, quantity, min_quantity AS "minQuantity",
                       quantity < min_quantity AS "lowStock", updated_at AS "updatedAt"
                FROM inventory_item ORDER BY name LIMIT 500
                """, ps -> {});
    }

    public long insertItem(Connection connection, String name, String category, String unit,
                           BigDecimal quantity, BigDecimal minQuantity) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO inventory_item(name, category, unit, quantity, min_quantity)
                VALUES (?, ?, ?, ?, ?) RETURNING id
                """)) {
            ps.setString(1, name);
            ps.setString(2, category);
            ps.setString(3, unit);
            ps.setBigDecimal(4, quantity);
            ps.setBigDecimal(5, minQuantity);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public void insertMovement(Connection connection, long itemId, long actorUserId, Long orderId,
                               BigDecimal delta, String reason) throws SQLException {
        try (PreparedStatement movement = connection.prepareStatement("""
                INSERT INTO inventory_movement(item_id, actor_user_id, order_id, delta, reason)
                VALUES (?, ?, ?, ?, ?)
                """)) {
            movement.setLong(1, itemId);
            movement.setLong(2, actorUserId);
            if (orderId == null) movement.setNull(3, java.sql.Types.BIGINT); else movement.setLong(3, orderId);
            movement.setBigDecimal(4, delta);
            movement.setString(5, reason);
            movement.executeUpdate();
        }
    }

    public int updateItem(Connection connection, long id, String name, String category, String unit,
                          BigDecimal minQuantity) throws SQLException {
        return execute(connection, """
                UPDATE inventory_item SET name=?, category=?, unit=?, min_quantity=?, updated_at=NOW()
                WHERE id=?
                """, ps -> {
            ps.setString(1, name);
            ps.setString(2, category);
            ps.setString(3, unit);
            ps.setBigDecimal(4, minQuantity);
            ps.setLong(5, id);
        });
    }

    public String adjust(Connection connection, long itemId, BigDecimal delta) throws SQLException {
        try (PreparedStatement update = connection.prepareStatement("""
                UPDATE inventory_item SET quantity=quantity+?, updated_at=NOW()
                WHERE id=? AND quantity+?>=0 RETURNING name
                """)) {
            update.setBigDecimal(1, delta);
            update.setLong(2, itemId);
            update.setBigDecimal(3, delta);
            try (ResultSet rs = update.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    public String consume(Connection connection, long itemId, BigDecimal quantity) throws SQLException {
        try (PreparedStatement update = connection.prepareStatement("""
                UPDATE inventory_item SET quantity=quantity-?, updated_at=NOW()
                WHERE id=? AND quantity>=? RETURNING name
                """)) {
            update.setBigDecimal(1, quantity);
            update.setLong(2, itemId);
            update.setBigDecimal(3, quantity);
            try (ResultSet rs = update.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    public List<Map<String, Object>> listMovements(Connection connection, int limit) throws SQLException {
        return query(connection, """
                SELECT m.id, m.item_id AS "itemId", i.name AS "itemName",
                       m.actor_user_id AS "actorUserId", u.full_name AS "actorName",
                       m.order_id AS "orderId", m.delta, m.reason, m.created_at AS "createdAt"
                FROM inventory_movement m
                JOIN inventory_item i ON i.id=m.item_id
                LEFT JOIN app_user u ON u.id=m.actor_user_id
                ORDER BY m.created_at DESC LIMIT ?
                """, ps -> ps.setInt(1, limit));
    }

    public List<Map<String, Object>> analytics(Connection connection, String bucket, Instant start, Instant end,
                                               List<Long> itemIds) throws SQLException {
        String itemFilter = itemIds.isEmpty() ? "" : " AND m.item_id IN ("
                + String.join(",", java.util.Collections.nCopies(itemIds.size(), "?")) + ")";
        String sql = """
                SELECT date_trunc(?, m.created_at) AS bucket,
                       i.id AS "itemId", i.name AS "itemName", i.unit,
                       SUM(-m.delta) AS quantity
                FROM inventory_movement m
                JOIN inventory_item i ON i.id=m.item_id
                WHERE m.delta<0
                  AND m.created_at>=CAST(? AS TIMESTAMPTZ)
                  AND m.created_at<CAST(? AS TIMESTAMPTZ)
                """ + itemFilter + """
                GROUP BY bucket, i.id, i.name, i.unit
                ORDER BY bucket, i.name
                LIMIT 5000
                """;
        return query(connection, sql, ps -> {
            ps.setString(1, bucket);
            ps.setTimestamp(2, Timestamp.from(start));
            ps.setTimestamp(3, Timestamp.from(end));
            for (int i = 0; i < itemIds.size(); i++) ps.setLong(4 + i, itemIds.get(i));
        });
    }
}
