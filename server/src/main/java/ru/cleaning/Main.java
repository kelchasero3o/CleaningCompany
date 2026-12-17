package ru.cleaning;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.Appender;
import ch.qos.logback.core.ConsoleAppender;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.cleaning.api.ApiController;
import ru.cleaning.api.ApiServer;
import ru.cleaning.cli.AdminCli;
import ru.cleaning.config.AppConfig;
import ru.cleaning.db.Database;
import ru.cleaning.security.PasswordHasher;
import ru.cleaning.service.ApplicationServices;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        AppConfig config = new AppConfig();
        System.setProperty("LOG_DIR", config.logDirectory());
        Logger log = LoggerFactory.getLogger(Main.class);
        boolean adminMode = args.length > 0 && args[0].equalsIgnoreCase("admin");
        if (adminMode) configureCliLogging();

        Database database = new Database(config);
        ApplicationServices services = new ApplicationServices(database, config);

        if (adminMode) {
            int exitCode;
            try {
                exitCode = new AdminCli(services).run(Arrays.copyOfRange(args, 1, args.length));
            } finally {
                database.close();
            }
            if (exitCode != 0) System.exit(exitCode);
            return;
        }

        bootstrapChiefExecutive(database, config);

        ApiServer server = new ApiServer(config, new ApiController(services));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            log.info("Graceful shutdown requested");
            server.close();
            database.close();
        }, "shutdown"));

        server.start();
        log.info("Cleaning service is listening on {}:{}", config.serverHost(), config.serverPort());
        log.info("OpenAPI specification is served by the web container at /openapi.yaml");
    }

    private static void bootstrapChiefExecutive(Database database, AppConfig config) throws Exception {
        String username = config.bootstrapUsername().trim().toLowerCase(Locale.ROOT);
        if (username.isBlank()) username = "admin";
        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement demotePrevious = connection.prepareStatement("""
                        UPDATE app_user SET role='admin', updated_at=NOW()
                        WHERE role='ceo' AND username<>?
                        """)) {
                    demotePrevious.setString(1, username);
                    demotePrevious.executeUpdate();
                }

                Long userId = null;
                try (PreparedStatement find = connection.prepareStatement(
                        "SELECT id FROM app_user WHERE username=? FOR UPDATE")) {
                    find.setString(1, username);
                    try (ResultSet result = find.executeQuery()) {
                        if (result.next()) userId = result.getLong(1);
                    }
                }

                if (userId != null) {
                    try (PreparedStatement promote = connection.prepareStatement("""
                            UPDATE app_user SET role='ceo', active=TRUE, updated_at=NOW()
                            WHERE id=?
                            """)) {
                        promote.setLong(1, userId);
                        promote.executeUpdate();
                    }
                    connection.commit();
                    LoggerFactory.getLogger("SECURITY").info(
                            "Configured account is the CEO account; existing password retained: username={}", username);
                    return;
                }

                String password = config.bootstrapPassword();
                boolean generated = password.isBlank();
                if (generated) password = generatePassword();
                try (PreparedStatement insert = connection.prepareStatement("""
                        INSERT INTO app_user(username, full_name, password_hash, role, must_change_password)
                        VALUES (?, ?, ?, 'ceo', TRUE)
                        """)) {
                    insert.setString(1, username);
                    insert.setString(2, config.bootstrapFullName());
                    insert.setString(3, PasswordHasher.hash(password));
                    insert.executeUpdate();
                }
                connection.commit();
                LoggerFactory.getLogger("SECURITY").warn("Initial CEO account created: username={}", username);
                if (generated) {
                    System.out.println("============================================================");
                    System.out.println("One-time initial CEO password (change after login):");
                    System.out.println("username: " + username);
                    System.out.println("password: " + password);
                    System.out.println("Retrieve this once from `docker compose logs api`.");
                    System.out.println("============================================================");
                } else {
                    System.out.println("Initial CEO '" + username
                            + "' created from external configuration; change the password after first login.");
                }
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        }
    }

    private static void configureCliLogging() {
        LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
        context.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME).setLevel(Level.WARN);
        detachConsoleAppender(context.getLogger("AUDIT"));
        detachConsoleAppender(context.getLogger("SECURITY"));
    }

    private static void detachConsoleAppender(ch.qos.logback.classic.Logger logger) {
        List<Appender<ILoggingEvent>> toDetach = new ArrayList<>();
        var iterator = logger.iteratorForAppenders();
        while (iterator.hasNext()) {
            Appender<ILoggingEvent> appender = iterator.next();
            if (appender instanceof ConsoleAppender<?>) toDetach.add(appender);
        }
        for (Appender<ILoggingEvent> appender : toDetach) logger.detachAppender(appender);
    }

    private static String generatePassword() {
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
