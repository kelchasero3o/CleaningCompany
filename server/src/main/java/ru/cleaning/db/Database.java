package ru.cleaning.db;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.flywaydb.core.Flyway;
import org.slf4j.LoggerFactory;
import ru.cleaning.api.ApiException;
import ru.cleaning.config.AppConfig;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.ZoneId;

public final class Database implements AutoCloseable {
    private final HikariDataSource dataSource;

    public Database(AppConfig config) {
        HikariConfig hikari = new HikariConfig();
        hikari.setJdbcUrl(config.dbUrl());
        hikari.setUsername(config.dbUser());
        hikari.setPassword(config.dbPassword());
        hikari.setMaximumPoolSize(Math.max(2, config.dbPoolSize()));
        hikari.setMinimumIdle(1);
        hikari.setConnectionTimeout(10_000);
        hikari.setValidationTimeout(5_000);
        hikari.setPoolName("cleaning-postgres");
        hikari.setAutoCommit(true);
        String timezone = ZoneId.of(config.timezone()).getId();
        hikari.setConnectionInitSql("SET TIME ZONE '" + timezone.replace("'", "''") + "'");
        this.dataSource = new HikariDataSource(hikari);

        Flyway.configure()
                .dataSource(dataSource)
                .locations("classpath:db/migration")
                .validateMigrationNaming(true)
                .load()
                .migrate();
    }

    public Connection connection() throws SQLException {
        return dataSource.getConnection();
    }

    public DataSource dataSource() {
        return dataSource;
    }

    public <T> T withConnection(SqlWork<T> work) {
        try (Connection connection = connection()) {
            return work.run(connection);
        } catch (SQLException e) {
            throw databaseError(e);
        }
    }

    public <T> T inTransaction(SqlWork<T> work) {
        try (Connection connection = connection()) {
            connection.setAutoCommit(false);
            try {
                T result = work.run(connection);
                connection.commit();
                return result;
            } catch (Exception e) {
                try {
                    connection.rollback();
                } catch (SQLException ignored) {
                    // Keep the original failure.
                }
                if (e instanceof RuntimeException runtime) throw runtime;
                if (e instanceof SQLException sql) throw databaseError(sql);
                throw new IllegalStateException(e);
            } finally {
                try {
                    connection.setAutoCommit(true);
                } catch (SQLException ignored) {
                    // The connection is returned to the pool after this block.
                }
            }
        } catch (SQLException e) {
            throw databaseError(e);
        }
    }

    public ApiException databaseError(SQLException e) {
        LoggerFactory.getLogger(Database.class).error("Database operation failed, sqlState={}", e.getSQLState(), e);
        return new ApiException(500, "Ошибка при обработке данных");
    }

    @Override
    public void close() {
        dataSource.close();
    }
}
