package ru.cleaning.api;

import org.slf4j.LoggerFactory;
import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.config.AppConfig;
import ru.cleaning.db.Database;
import ru.cleaning.security.PasswordHasher;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.time.temporal.TemporalAdjusters;
import java.util.concurrent.ConcurrentHashMap;

public final class ApiController {
    private static final Set<String> PUBLIC_ROLES = Set.of("cleaner", "manager", "admin");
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
    private static final Set<String> SERVICE_TYPES = Set.of("standard", "deep", "after_repair");
    private static final Set<String> ORDER_STATUSES =
            Set.of("new", "assigned", "on_the_way", "in_progress", "completed", "cancelled");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String DUMMY_HASH = PasswordHasher.hash("not-a-real-password-for-timing");
    private static final long LOGIN_WINDOW_SECONDS = 900;
    private static final int LOGIN_FAILURE_LIMIT = 10;

    private final Database database;
    private final AppConfig config;
    private final ConcurrentHashMap<String, FailedLogin> failedLogins = new ConcurrentHashMap<>();

    public ApiController(Database database, AppConfig config) {
        this.database = database;
        this.config = config;
    }

    public Response handle(Request request) {
        List<String> path = request.path();
        if (path.isEmpty()) throw new ApiException(404, "Маршрут не найден");

        if (path.equals(List.of("health")) && request.method().equals("GET")) {
            return ok(Map.of("status", "ok"));
        }
        if (path.get(0).equals("auth")) return auth(request);
        if (path.get(0).equals("role-requests")) return roleRequests(request);
        if (path.get(0).equals("clients")) return clients(request);
        if (path.get(0).equals("orders")) return orders(request);
        if (path.get(0).equals("cleaners")) return cleaners(request);
        if (path.get(0).equals("inventory")) return inventory(request);
        if (path.get(0).equals("users")) return users(request);
        if (path.equals(List.of("stats")) && request.method().equals("GET")) return statistics(request);
        if (path.equals(List.of("audit")) && request.method().equals("GET")) return auditLog(request);
        throw new ApiException(404, "Маршрут не найден");
    }

    public void recordServerError(Request request, String errorType) {
        audit(null, "server_error", "api", null, request, safeText(errorType, 100));
    }

    private Response auth(Request request) {
        List<String> path = request.path();
        if (path.equals(List.of("auth", "register")) && request.method().equals("POST")) {
            validateSameOriginIfPresent(request);
            return register(request);
        }
        if (path.equals(List.of("auth", "login")) && request.method().equals("POST")) {
            validateSameOriginIfPresent(request);
            return login(request);
        }
        if (path.equals(List.of("auth", "me")) && request.method().equals("GET")) {
            AuthUser user = requireUser(request, true);
            return ok(user.toMap());
        }
        if (path.equals(List.of("auth", "logout")) && request.method().equals("POST")) {
            AuthUser user = requireUser(request, true);
            validateMutation(request, user);
            String sessionHash = sha256(request.cookies().getOrDefault("CLEANING_SESSION", ""));
            execute("DELETE FROM app_session WHERE id_hash = ?", ps -> ps.setString(1, sessionHash));
            audit(user.id(), "logout", "session", null, request, "");
            return new Response(200, Map.of("ok", true), clearSessionCookies());
        }
        if (path.equals(List.of("auth", "change-password")) && request.method().equals("POST")) {
            AuthUser user = requireUser(request, true);
            validateMutation(request, user);
            changePassword(request, user);
            return new Response(200, Map.of("ok", true), List.of());
        }
        if (path.equals(List.of("auth", "profile")) && request.method().equals("PATCH")) {
            AuthUser user = requireUser(request, false);
            validateMutation(request, user);
            String fullName = requiredString(request.body(), "fullName", 1, 160);
            execute("UPDATE app_user SET full_name=?, updated_at=NOW() WHERE id=?",
                    ps -> { ps.setString(1, fullName); ps.setLong(2, user.id()); });
            audit(user.id(), "profile_updated", "user", user.id(), request, "full name changed");
            return ok(Map.of("fullName", fullName));
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private Response login(Request request) {
        String ip = safeText(request.remoteAddress(), 80);
        FailedLogin previous = failedLogins.get(ip);
        long now = Instant.now().getEpochSecond();
        if (previous != null && now - previous.windowStarted() < LOGIN_WINDOW_SECONDS
                && previous.failures() >= LOGIN_FAILURE_LIMIT) {
            throw new ApiException(429, "Слишком много попыток входа. Попробуйте позже.");
        }

        String username = optionalString(request.body(), "username", 80).toLowerCase(Locale.ROOT);
        String password = rawString(request.body().get("password"));
        if (username.isBlank() || password.isEmpty() || password.length() > 128) {
            recordLoginFailure(ip, now);
            throw new ApiException(401, "Неверное имя пользователя или пароль");
        }

        Map<String, Object> row = null;
        try (Connection connection = database.connection();
             PreparedStatement statement = connection.prepareStatement(USER_SELECT + " WHERE u.username = ?")) {
            statement.setString(1, username);
            try (ResultSet rs = statement.executeQuery()) {
                if (rs.next()) {
                    row = userRow(rs);
                }
            }
        } catch (SQLException e) {
            throw databaseError(e);
        }

        String encoded = row == null ? DUMMY_HASH : (String) row.get("passwordHash");
        boolean passwordMatches = PasswordHasher.verify(password, encoded);
        if (row == null || !passwordMatches || !Boolean.TRUE.equals(row.get("active"))) {
            recordLoginFailure(ip, now);
            LoggerFactory.getLogger("SECURITY").warn("Failed login from ip={}", ip);
            audit(null, "login_failed", "session", null, request, "invalid credentials");
            throw new ApiException(401, "Неверное имя пользователя или пароль");
        }

        failedLogins.remove(ip);
        AuthUser user = authUser(row);
        return createSession(user, request, 200, "login_succeeded");
    }

    private Response createSession(AuthUser user, Request request, int status, String auditAction) {
        String sessionToken = randomToken(32);
        String csrfToken = randomToken(32);
        long maxAge = Math.max(1, config.sessionTtlDays()) * 24L * 60L * 60L;
        try (Connection connection = database.connection();
             PreparedStatement statement = connection.prepareStatement("""
                     INSERT INTO app_session(id_hash, csrf_hash, user_id, expires_at)
                     VALUES (?, ?, ?, NOW() + (? * INTERVAL '1 day'))
                     """)) {
            statement.setString(1, sha256(sessionToken));
            statement.setString(2, sha256(csrfToken));
            statement.setLong(3, user.id());
            statement.setInt(4, Math.max(1, config.sessionTtlDays()));
            statement.executeUpdate();
        } catch (SQLException e) {
            throw databaseError(e);
        }

        audit(user.id(), auditAction, "session", null, request, "");
        List<String> cookies = List.of(
                sessionCookie("CLEANING_SESSION", sessionToken, maxAge, true),
                sessionCookie("CSRF-TOKEN", csrfToken, maxAge, false));
        return new Response(status, user.toMap(), cookies);
    }

    private Response register(Request request) {
        String ip = safeText(request.remoteAddress(), 80);
        long now = Instant.now().getEpochSecond();
        FailedLogin previous = failedLogins.get("register:" + ip);
        if (previous != null && now - previous.windowStarted() < LOGIN_WINDOW_SECONDS
                && previous.failures() >= 5) {
            throw new ApiException(429, "Слишком много попыток регистрации. Попробуйте позже.");
        }
        recordLoginFailure("register:" + ip, now);

        String username = requiredString(request.body(), "username", 3, 80).toLowerCase(Locale.ROOT);
        if (!username.matches("[a-z0-9._-]{3,80}")) {
            throw new ApiException(400, "Логин: от 3 до 80 символов (латиница, цифры, . _ -)");
        }
        String fullName = requiredString(request.body(), "fullName", 1, 160);
        String password = rawString(request.body().get("password"));
        String confirmPassword = rawString(request.body().get("confirmPassword"));
        validateNewPassword(password);
        if (!password.equals(confirmPassword)) {
            throw new ApiException(400, "Пароли не совпадают");
        }
        String requestedRole = enumValue(request.body(), "requestedRole", PUBLIC_ROLES, null);
        long userId;
        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement insert = connection.prepareStatement("""
                        INSERT INTO app_user(username, full_name, password_hash, role,
                                             active, must_change_password)
                        VALUES (?, ?, ?, 'cleaner', TRUE, FALSE)
                        RETURNING id
                        """)) {
                    insert.setString(1, username);
                    insert.setString(2, fullName);
                    insert.setString(3, PasswordHasher.hash(password));
                    try (ResultSet rs = insert.executeQuery()) {
                        rs.next();
                        userId = rs.getLong(1);
                    }
                }
                if (!requestedRole.equals("cleaner")) {
                    insertRoleRequest(connection, userId, requestedRole);
                }
                connection.commit();
            } catch (SQLException e) {
                connection.rollback();
                if ("23505".equals(e.getSQLState())) throw new ApiException(409, "Такой логин уже существует");
                throw databaseError(e);
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (ApiException e) {
            throw e;
        } catch (SQLException e) {
            throw databaseError(e);
        }

        failedLogins.remove("register:" + ip);
        if (!requestedRole.equals("cleaner")) {
            audit(userId, "role_requested", "user", userId, request, requestedRole);
        }
        audit(userId, "registered", "user", userId, request, "cleaner");
        AuthUser user = loadUser(userId);
        return createSession(user, request, 201, "registration_session_created");
    }

    private Response roleRequests(Request request) {
        List<String> path = request.path();
        if (path.size() == 1 && request.method().equals("GET")) {
            AuthUser actor = requireUser(request, false);
            requireRole(actor, "ceo");
            String status = request.query().getOrDefault("status", "pending");
            if (!Set.of("pending", "approved", "rejected", "all").contains(status)) {
                throw new ApiException(400, "Некорректный фильтр заявок");
            }
            return ok(query("""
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
                    """, ps -> { ps.setString(1, status); ps.setString(2, status); }));
        }

        if (path.size() == 1 && request.method().equals("POST")) {
            AuthUser user = requireUser(request, false);
            requireRole(user, "cleaner");
            validateMutation(request, user);
            String requestedRole = enumValue(request.body(), "requestedRole", Set.of("manager", "admin"), null);
            try (Connection connection = database.connection()) {
                connection.setAutoCommit(false);
                try {
                    long id = insertRoleRequest(connection, user.id(), requestedRole);
                    connection.commit();
                    audit(user.id(), "role_requested", "role_request", id, request, requestedRole);
                    return new Response(201, Map.of("id", id, "requestedRole", requestedRole, "status", "pending"));
                } catch (SQLException e) {
                    connection.rollback();
                    if ("23505".equals(e.getSQLState())) {
                        throw new ApiException(409, "У вас уже есть ожидающая рассмотрения заявка");
                    }
                    throw databaseError(e);
                } catch (Exception e) {
                    connection.rollback();
                    throw e;
                } finally {
                    connection.setAutoCommit(true);
                }
            } catch (ApiException e) {
                throw e;
            } catch (SQLException e) {
                throw databaseError(e);
            }
        }

        if (path.size() == 3 && request.method().equals("POST")
                && Set.of("approve", "reject").contains(path.get(2))) {
            AuthUser actor = requireUser(request, false);
            requireRole(actor, "ceo");
            validateMutation(request, actor);
            reviewRoleRequest(pathId(path.get(1)), path.get(2).equals("approve"), request, actor);
            return ok(Map.of("ok", true));
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private void reviewRoleRequest(long requestId, boolean approve, Request request, AuthUser actor) {
        String note = optionalString(request.body(), "note", 500);
        long subjectId;
        String requestedRole;
        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement select = connection.prepareStatement("""
                        SELECT r.user_id, r.requested_role, r.status, u.active
                        FROM role_request r
                        JOIN app_user u ON u.id=r.user_id
                        WHERE r.id=?
                        FOR UPDATE OF r, u
                        """)) {
                    select.setLong(1, requestId);
                    try (ResultSet rs = select.executeQuery()) {
                        if (!rs.next()) throw new ApiException(404, "Заявка не найдена");
                        subjectId = rs.getLong(1);
                        requestedRole = rs.getString(2);
                        if (!rs.getString(3).equals("pending")) {
                            throw new ApiException(409, "Эта заявка уже рассмотрена");
                        }
                        if (subjectId == actor.id()) {
                            throw new ApiException(403, "Нельзя одобрить собственную заявку");
                        }
                        if (approve && !rs.getBoolean(4)) {
                            throw new ApiException(409, "Нельзя повысить заблокированную учётную запись");
                        }
                    }
                }
                if (approve) {
                    try (PreparedStatement promote = connection.prepareStatement("""
                            UPDATE app_user SET role=?, updated_at=NOW()
                            WHERE id=? AND role='cleaner' AND active=TRUE
                            """)) {
                        promote.setString(1, requestedRole);
                        promote.setLong(2, subjectId);
                        if (promote.executeUpdate() != 1) {
                            throw new ApiException(409, "Учётная запись больше не может быть повышена");
                        }
                    }
                    try (PreparedStatement revoke = connection.prepareStatement(
                            "DELETE FROM app_session WHERE user_id=?")) {
                        revoke.setLong(1, subjectId);
                        revoke.executeUpdate();
                    }
                }
                try (PreparedStatement update = connection.prepareStatement("""
                        UPDATE role_request
                        SET status=?, reviewed_at=NOW(), reviewed_by=?, review_note=?
                        WHERE id=? AND status='pending'
                        """)) {
                    update.setString(1, approve ? "approved" : "rejected");
                    update.setLong(2, actor.id());
                    update.setString(3, blankToNull(note));
                    update.setLong(4, requestId);
                    if (update.executeUpdate() != 1) {
                        throw new ApiException(409, "Заявка уже была обработана");
                    }
                }
                connection.commit();
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (ApiException e) {
            throw e;
        } catch (SQLException e) {
            throw databaseError(e);
        }
        audit(actor.id(), approve ? "role_request_approved" : "role_request_rejected",
                "role_request", requestId, request, "user=" + subjectId + "; role=" + requestedRole
                        + (note.isBlank() ? "" : "; note=" + note));
    }

    private long insertRoleRequest(Connection connection, long userId, String requestedRole) throws SQLException {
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

    private void changePassword(Request request, AuthUser user) {
        String current = rawString(request.body().get("currentPassword"));
        String next = rawString(request.body().get("newPassword"));
        String confirmPassword = rawString(request.body().get("confirmPassword"));
        validateNewPassword(next);
        if (!next.equals(confirmPassword)) {
            throw new ApiException(400, "Новые пароли не совпадают");
        }
        String oldHash;
        try (Connection connection = database.connection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT password_hash FROM app_user WHERE id = ?")) {
            statement.setLong(1, user.id());
            try (ResultSet rs = statement.executeQuery()) {
                if (!rs.next()) throw new ApiException(401, "Сессия недействительна");
                oldHash = rs.getString(1);
            }
        } catch (SQLException e) {
            throw databaseError(e);
        }
        if (!PasswordHasher.verify(current, oldHash)) {
            throw new ApiException(400, "Текущий пароль указан неверно");
        }
        String sessionHash = sha256(request.cookies().getOrDefault("CLEANING_SESSION", ""));
        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try (PreparedStatement update = connection.prepareStatement("""
                    UPDATE app_user SET password_hash = ?, must_change_password = FALSE, updated_at = NOW()
                    WHERE id = ?
                    """);
                 PreparedStatement revoke = connection.prepareStatement(
                         "DELETE FROM app_session WHERE user_id = ? AND id_hash <> ?")) {
                update.setString(1, PasswordHasher.hash(next));
                update.setLong(2, user.id());
                update.executeUpdate();
                revoke.setLong(1, user.id());
                revoke.setString(2, sessionHash);
                revoke.executeUpdate();
                connection.commit();
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (SQLException e) {
            throw databaseError(e);
        }
        audit(user.id(), "password_changed", "user", user.id(), request, "");
    }

    private Response clients(Request request) {
        AuthUser user = requireUser(request, false);
        requireRole(user, "manager", "admin", "ceo");
        List<String> path = request.path();

        if (path.size() == 1 && request.method().equals("GET")) {
            String archivedFilter = request.query().getOrDefault("archived", "false");
            if (!Set.of("true", "false").contains(archivedFilter)) {
                throw new ApiException(400, "Параметр archived должен быть true или false");
            }
            String archiveCondition = archivedFilter.equals("true")
                    ? "archived_at IS NOT NULL" : "archived_at IS NULL";
            return ok(query("""
                    SELECT id, kind, name, phone, email, address, notes, created_at, updated_at
                    FROM client WHERE
                    """ + archiveCondition + " ORDER BY name LIMIT 500", ps -> {}));
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            validateMutation(request, user);
            String kind = enumValue(request.body(), "kind", Set.of("private", "business"), "private");
            String name = requiredString(request.body(), "name", 1, 160);
            String phone = requiredString(request.body(), "phone", 3, 50);
            String email = optionalString(request.body(), "email", 254);
            validateEmail(email);
            String address = requiredString(request.body(), "address", 3, 300);
            String notes = optionalString(request.body(), "notes", 2000);
            long id;
            try (Connection connection = database.connection();
                 PreparedStatement statement = connection.prepareStatement("""
                         INSERT INTO client(kind, name, phone, email, address, notes)
                         VALUES (?, ?, ?, ?, ?, ?) RETURNING id
                         """)) {
                statement.setString(1, kind);
                statement.setString(2, name);
                statement.setString(3, phone);
                statement.setString(4, blankToNull(email));
                statement.setString(5, address);
                statement.setString(6, blankToNull(notes));
                try (ResultSet rs = statement.executeQuery()) { rs.next(); id = rs.getLong(1); }
            } catch (SQLException e) { throw databaseError(e); }
            audit(user.id(), "client_created", "client", id, request, name);
            return new Response(201, Map.of("id", id));
        }
        if (path.size() == 2 && request.method().equals("PUT")) {
            validateMutation(request, user);
            long id = pathId(path.get(1));
            String kind = enumValue(request.body(), "kind", Set.of("private", "business"), "private");
            String name = requiredString(request.body(), "name", 1, 160);
            String phone = requiredString(request.body(), "phone", 3, 50);
            String email = optionalString(request.body(), "email", 254);
            validateEmail(email);
            String address = requiredString(request.body(), "address", 3, 300);
            String notes = optionalString(request.body(), "notes", 2000);
            int changed = execute("""
                    UPDATE client SET kind=?, name=?, phone=?, email=?, address=?, notes=?, updated_at=NOW()
                    WHERE id=? AND archived_at IS NULL
                    """, ps -> {
                ps.setString(1, kind); ps.setString(2, name); ps.setString(3, phone);
                ps.setString(4, blankToNull(email)); ps.setString(5, address);
                ps.setString(6, blankToNull(notes)); ps.setLong(7, id);
            });
            if (changed == 0) throw new ApiException(404, "Клиент не найден");
            audit(user.id(), "client_updated", "client", id, request, name);
            return ok(Map.of("ok", true));
        }
        if (path.size() == 2 && request.method().equals("DELETE")) {
            validateMutation(request, user);
            long id = pathId(path.get(1));
            int changed = execute("UPDATE client SET archived_at=NOW(), updated_at=NOW() WHERE id=? AND archived_at IS NULL",
                    ps -> ps.setLong(1, id));
            if (changed == 0) throw new ApiException(404, "Клиент не найден");
            audit(user.id(), "client_archived", "client", id, request, "");
            return ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("restore") && request.method().equals("POST")) {
            validateMutation(request, user);
            long id = pathId(path.get(1));
            int changed = execute("""
                    UPDATE client SET archived_at=NULL, updated_at=NOW()
                    WHERE id=? AND archived_at IS NOT NULL
                    """, ps -> ps.setLong(1, id));
            if (changed == 0) throw new ApiException(404, "Архивная карточка клиента не найдена");
            audit(user.id(), "client_restored", "client", id, request, "");
            return ok(Map.of("ok", true));
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private Response cleaners(Request request) {
        AuthUser user = requireUser(request, false);
        requireRole(user, "manager", "admin", "ceo");
        if (request.method().equals("GET") && request.path().size() == 1) {
            return ok(query("""
                    SELECT id, username, full_name AS "fullName"
                    FROM app_user WHERE role='cleaner' AND active=TRUE ORDER BY full_name
                    """, ps -> {}));
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private Response orders(Request request) {
        AuthUser user = requireUser(request, false);
        List<String> path = request.path();
        if (path.size() == 1 && request.method().equals("GET")) {
            return listOrders(request, user);
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            return createOrder(request, user);
        }
        if (path.size() == 2 && request.method().equals("GET")) {
            long id = pathId(path.get(1));
            Map<String, Object> order = getOrder(id);
            requireOrderAccess(user, order);
            return ok(order);
        }
        if (path.size() == 3 && path.get(2).equals("notes") && request.method().equals("GET")) {
            long orderId = pathId(path.get(1));
            Map<String, Object> order = getOrder(orderId);
            requireOrderAccess(user, order);
            return ok(query("""
                    SELECT n.id, n.order_id AS "orderId", n.kind, n.content,
                           n.created_at AS "createdAt",
                           COALESCE(u.full_name, 'Пользователь удалён') AS "authorName"
                    FROM order_note n
                    LEFT JOIN app_user u ON u.id=n.author_user_id
                    WHERE n.order_id=?
                    ORDER BY n.created_at, n.id
                    """, ps -> ps.setLong(1, orderId)));
        }
        if (path.size() == 3 && path.get(2).equals("notes") && request.method().equals("POST")) {
            validateMutation(request, user);
            long orderId = pathId(path.get(1));
            long noteId = addOrderNote(orderId, request, user);
            return new Response(201, Map.of("id", noteId));
        }
        if (path.size() == 3 && path.get(2).equals("assign") && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            assignOrder(pathId(path.get(1)), request, user);
            return ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("status") && request.method().equals("PATCH")) {
            validateMutation(request, user);
            updateOrderStatus(pathId(path.get(1)), request, user);
            return ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("consumption") && request.method().equals("POST")) {
            validateMutation(request, user);
            reportConsumption(pathId(path.get(1)), request, user);
            return ok(Map.of("ok", true));
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private Response listOrders(Request request, AuthUser user) {
        StringBuilder sql = new StringBuilder("""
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
                WHERE 1=1
                """);
        List<Object> parameters = new ArrayList<>();
        if (user.role().equals("cleaner")) {
            sql.append(" AND o.cleaner_id=?");
            parameters.add(user.id());
        }
        String status = request.query().get("status");
        if (status != null && !status.isBlank()) {
            if (!ORDER_STATUSES.contains(status)) throw new ApiException(400, "Некорректный статус заказа");
            sql.append(" AND o.status=?");
            parameters.add(status);
        }
        String scope = request.query().getOrDefault("scope", user.role().equals("cleaner") ? "week" : "all");
        if (scope.equals("today")) {
            sql.append(" AND o.scheduled_at >= date_trunc('day', NOW()) AND o.scheduled_at < date_trunc('day', NOW()) + INTERVAL '1 day'");
        } else if (scope.equals("week")) {
            sql.append(" AND o.scheduled_at >= date_trunc('week', NOW()) AND o.scheduled_at < date_trunc('week', NOW()) + INTERVAL '1 week'");
        } else if (!scope.equals("all")) {
            throw new ApiException(400, "Некорректный период");
        }
        sql.append(" ORDER BY o.scheduled_at DESC LIMIT 300");
        return ok(query(sql.toString(), ps -> bind(ps, parameters)));
    }

    private Response createOrder(Request request, AuthUser user) {
        long clientId = requiredLong(request.body(), "clientId");
        String serviceType = enumValue(request.body(), "serviceType", SERVICE_TYPES, null);
        Instant scheduledAt = parseInstant(requiredString(request.body(), "scheduledAt", 10, 50));
        long durationValue = requiredLong(request.body(), "durationMinutes");
        if (durationValue < 30 || durationValue > 1440) {
            throw new ApiException(400, "Длительность должна быть от 30 до 1440 минут");
        }
        int duration = (int) durationValue;
        BigDecimal area = decimal(request.body().get("areaSqm"), "Площадь");
        if (area.signum() <= 0 || area.compareTo(new BigDecimal("100000")) > 0) {
            throw new ApiException(400, "Площадь должна быть больше 0 и не превышать 100000 м²");
        }
        String special = optionalString(request.body(), "specialRequests", 2000);
        BigDecimal price = request.body().containsKey("estimatedPrice")
                ? decimal(request.body().get("estimatedPrice"), "Стоимость")
                : area.multiply(BigDecimal.valueOf(config.pricePerSquareMeter(serviceType)))
                     .setScale(2, RoundingMode.HALF_UP);
        if (price.signum() < 0 || price.compareTo(new BigDecimal("100000000")) > 0) {
            throw new ApiException(400, "Некорректная оценочная стоимость");
        }
        Long cleanerId = nullableLong(request.body().get("cleanerId"), "Исполнитель");
        String address = optionalString(request.body(), "address", 300);
        long id;

        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try {
                String clientAddress;
                try (PreparedStatement ps = connection.prepareStatement(
                        "SELECT address FROM client WHERE id=? AND archived_at IS NULL")) {
                    ps.setLong(1, clientId);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (!rs.next()) throw new ApiException(404, "Клиент не найден или архивирован");
                        clientAddress = rs.getString(1);
                    }
                }
                if (cleanerId != null) {
                    lockActiveCleaner(connection, cleanerId);
                    ensureNoScheduleConflict(connection, cleanerId, scheduledAt, duration, null);
                }
                try (PreparedStatement ps = connection.prepareStatement("""
                        INSERT INTO cleaning_order(
                            client_id, cleaner_id, created_by, service_type, scheduled_at,
                            duration_minutes, area_sqm, address, special_requests, estimated_price, status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        RETURNING id
                        """)) {
                    ps.setLong(1, clientId);
                    if (cleanerId == null) ps.setNull(2, java.sql.Types.BIGINT); else ps.setLong(2, cleanerId);
                    ps.setLong(3, user.id());
                    ps.setString(4, serviceType);
                    ps.setTimestamp(5, Timestamp.from(scheduledAt));
                    ps.setInt(6, duration);
                    ps.setBigDecimal(7, area);
                    ps.setString(8, address.isBlank() ? clientAddress : address);
                    ps.setString(9, blankToNull(special));
                    ps.setBigDecimal(10, price);
                    ps.setString(11, cleanerId == null ? "new" : "assigned");
                    try (ResultSet rs = ps.executeQuery()) { rs.next(); id = rs.getLong(1); }
                }
                connection.commit();
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (ApiException e) {
            throw e;
        } catch (SQLException e) {
            throw databaseError(e);
        }
        audit(user.id(), "order_created", "order", id, request, serviceType);
        return new Response(201, Map.of("id", id, "estimatedPrice", price));
    }

    private void assignOrder(long orderId, Request request, AuthUser actor) {
        long cleanerId = requiredLong(request.body(), "cleanerId");
        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try {
                lockActiveCleaner(connection, cleanerId);
                OrderSchedule order = lockOrder(connection, orderId);
                if (!Set.of("new", "assigned").contains(order.status())) {
                    throw new ApiException(409, "Исполнителя можно менять только у нового или ещё не начатого заказа");
                }
                ensureNoScheduleConflict(connection, cleanerId, order.scheduledAt(), order.durationMinutes(), orderId);
                try (PreparedStatement ps = connection.prepareStatement("""
                        UPDATE cleaning_order SET cleaner_id=?, status='assigned', updated_at=NOW(), version=version+1
                        WHERE id=?
                        """)) {
                    ps.setLong(1, cleanerId);
                    ps.setLong(2, orderId);
                    ps.executeUpdate();
                }
                connection.commit();
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (ApiException e) {
            throw e;
        } catch (SQLException e) {
            throw databaseError(e);
        }
        audit(actor.id(), "order_assigned", "order", orderId, request, "cleaner=" + cleanerId);
    }

    private void updateOrderStatus(long orderId, Request request, AuthUser actor) {
        String next = enumValue(request.body(), "status", ORDER_STATUSES, null);
        Map<String, Object> order = getOrder(orderId);
        requireOrderAccess(actor, order);
        String current = (String) order.get("status");
        if (actor.role().equals("cleaner")) {
            String allowed = switch (current) {
                case "assigned" -> "on_the_way";
                case "on_the_way" -> "in_progress";
                case "in_progress" -> "completed";
                default -> "";
            };
            if (!next.equals(allowed)) throw new ApiException(409, "Недопустимый переход статуса заказа");
        } else {
            if (Set.of("completed", "cancelled").contains(current)) {
                throw new ApiException(409, "Закрытый заказ нельзя повторно открыть");
            }
            if (next.equals("assigned") && order.get("cleanerId") == null) {
                throw new ApiException(409, "Сначала назначьте клинера");
            }
        }
        String sql = """
                UPDATE cleaning_order SET status=?, updated_at=NOW(), version=version+1
                WHERE id=? AND status=?
                """ + (actor.role().equals("cleaner") ? " AND cleaner_id=?" : "");
        int changed = execute(sql, ps -> {
            ps.setString(1, next); ps.setLong(2, orderId); ps.setString(3, current);
            if (actor.role().equals("cleaner")) ps.setLong(4, actor.id());
        });
        if (changed == 0) throw new ApiException(409, "Заказ уже изменён другим пользователем");
        audit(actor.id(), "order_status_changed", "order", orderId, request, current + " -> " + next);
    }

    private void reportConsumption(long orderId, Request request, AuthUser actor) {
        Object rawItems = request.body().get("items");
        if (!(rawItems instanceof List<?> items) || items.isEmpty() || items.size() > 50) {
            throw new ApiException(400, "Укажите от 1 до 50 позиций расходников");
        }

        List<Map<String, Object>> consumedItems = new ArrayList<>();
        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try {
                String orderStatus;
                try (PreparedStatement lock = connection.prepareStatement("""
                        SELECT cleaner_id, status FROM cleaning_order WHERE id=? FOR UPDATE
                        """)) {
                    lock.setLong(1, orderId);
                    try (ResultSet rs = lock.executeQuery()) {
                        if (!rs.next()) throw new ApiException(404, "Заказ не найден");
                        long cleanerId = rs.getLong(1);
                        boolean noCleaner = rs.wasNull();
                        orderStatus = rs.getString(2);
                        if (actor.role().equals("cleaner") && (noCleaner || cleanerId != actor.id())) {
                            throw new ApiException(404, "Заказ не найден");
                        }
                    }
                }
                if (!Set.of("assigned", "on_the_way", "in_progress", "completed").contains(orderStatus)) {
                    throw new ApiException(409, "Расходники можно списывать только по назначенному заказу");
                }
                for (Object raw : items) {
                    if (!(raw instanceof Map<?, ?> item)) throw new ApiException(400, "Некорректная позиция расходника");
                    long itemId = asLong(item.get("itemId"), "ID расходника");
                    BigDecimal quantity = decimal(item.get("quantity"), "Количество");
                    if (quantity.signum() <= 0 || quantity.compareTo(new BigDecimal("100000")) > 0) {
                        throw new ApiException(400, "Количество расходника должно быть больше 0");
                    }
                    String itemName;
                    try (PreparedStatement update = connection.prepareStatement("""
                            UPDATE inventory_item SET quantity=quantity-?, updated_at=NOW()
                            WHERE id=? AND quantity>=? RETURNING name
                            """)) {
                        update.setBigDecimal(1, quantity);
                        update.setLong(2, itemId);
                        update.setBigDecimal(3, quantity);
                        try (ResultSet rs = update.executeQuery()) {
                            if (!rs.next()) throw new ApiException(409, "Расходника нет в наличии или позиция не найдена");
                            itemName = rs.getString(1);
                        }
                    }
                    try (PreparedStatement movement = connection.prepareStatement("""
                            INSERT INTO inventory_movement(item_id, actor_user_id, order_id, delta, reason)
                            VALUES (?, ?, ?, ?, ?)
                            """)) {
                        movement.setLong(1, itemId);
                        movement.setLong(2, actor.id());
                        movement.setLong(3, orderId);
                        movement.setBigDecimal(4, quantity.negate());
                        movement.setString(5, "Расход по заказу #" + orderId);
                        movement.executeUpdate();
                    }
                    consumedItems.add(obj("name", itemName, "quantity", quantity));
                }
                connection.commit();
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (ApiException e) {
            throw e;
        } catch (SQLException e) {
            throw databaseError(e);
        }
        for (Map<String, Object> item : consumedItems) {
            audit(actor.id(), "inventory_consumed", "order", orderId, request,
                    safeText(String.valueOf(item.get("name")), 100) + ": " + item.get("quantity"));
        }
    }

    private long addOrderNote(long orderId, Request request, AuthUser author) {
        Map<String, Object> order = getOrder(orderId);
        requireOrderAccess(author, order);
        if (!"completed".equals(order.get("status"))) {
            throw new ApiException(409, "Примечания можно добавлять после завершения уборки");
        }
        String kind;
        if (author.role().equals("cleaner")) {
            kind = "cleaner_report";
        } else {
            requireRole(author, "manager", "admin", "ceo");
            kind = "quality_review";
        }
        String content = requiredString(request.body(), "content", 2, 3000);
        long id;
        try (Connection connection = database.connection();
             PreparedStatement insert = connection.prepareStatement("""
                     INSERT INTO order_note(order_id, author_user_id, kind, content)
                     VALUES (?, ?, ?, ?)
                     RETURNING id
                     """)) {
            insert.setLong(1, orderId);
            insert.setLong(2, author.id());
            insert.setString(3, kind);
            insert.setString(4, content);
            try (ResultSet rs = insert.executeQuery()) {
                rs.next();
                id = rs.getLong(1);
            }
        } catch (SQLException e) {
            throw databaseError(e);
        }
        audit(author.id(), "order_note_added", "order", orderId, request, kind);
        return id;
    }

    private Map<String, Object> getOrder(long id) {
        List<Map<String, Object>> rows = query("""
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
                WHERE o.id=?
                """, ps -> ps.setLong(1, id));
        if (rows.isEmpty()) throw new ApiException(404, "Заказ не найден");
        return rows.get(0);
    }

    private void requireOrderAccess(AuthUser user, Map<String, Object> order) {
        if (user.role().equals("cleaner")) {
            Object cleanerId = order.get("cleanerId");
            if (!(cleanerId instanceof Number number) || number.longValue() != user.id()) {
                throw new ApiException(404, "Заказ не найден");
            }
        }
    }

    private Response inventory(Request request) {
        AuthUser user = requireUser(request, false);
        requireRole(user, "manager", "admin", "ceo", "cleaner");
        List<String> path = request.path();
        if (path.size() == 2 && path.get(1).equals("analytics") && request.method().equals("GET")) {
            return inventoryAnalytics(request);
        }
        if (path.size() == 1 && request.method().equals("GET")) {
            return ok(query("""
                    SELECT id, name, category, unit, quantity, min_quantity AS "minQuantity",
                           quantity < min_quantity AS "lowStock", updated_at AS "updatedAt"
                    FROM inventory_item ORDER BY name LIMIT 500
                    """, ps -> {}));
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            String name = requiredString(request.body(), "name", 1, 160);
            String category = enumValue(request.body(), "category",
                    Set.of("chemical", "equipment", "other"), "chemical");
            String unit = requiredString(request.body(), "unit", 1, 30);
            BigDecimal quantity = nonNegativeDecimal(request.body().getOrDefault("quantity", 0), "Остаток");
            BigDecimal min = nonNegativeDecimal(request.body().getOrDefault("minQuantity", 0), "Минимальный остаток");
            long id;
            try (Connection connection = database.connection()) {
                connection.setAutoCommit(false);
                try (PreparedStatement ps = connection.prepareStatement("""
                        INSERT INTO inventory_item(name, category, unit, quantity, min_quantity)
                        VALUES (?, ?, ?, ?, ?) RETURNING id
                        """)) {
                    ps.setString(1, name); ps.setString(2, category); ps.setString(3, unit);
                    ps.setBigDecimal(4, quantity); ps.setBigDecimal(5, min);
                    try (ResultSet rs = ps.executeQuery()) { rs.next(); id = rs.getLong(1); }
                    if (quantity.signum() > 0) {
                        try (PreparedStatement movement = connection.prepareStatement("""
                                INSERT INTO inventory_movement(item_id, actor_user_id, delta, reason)
                                VALUES (?, ?, ?, 'Начальный остаток')
                                """)) {
                            movement.setLong(1, id); movement.setLong(2, user.id()); movement.setBigDecimal(3, quantity);
                            movement.executeUpdate();
                        }
                    }
                    connection.commit();
                } catch (Exception e) {
                    connection.rollback();
                    throw e;
                } finally {
                    connection.setAutoCommit(true);
                }
            } catch (SQLException e) { throw databaseError(e); }
            audit(user.id(), "inventory_item_created", "inventory_item", id, request, name);
            return new Response(201, Map.of("id", id));
        }
        if (path.size() == 2 && request.method().equals("PUT")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            long id = pathId(path.get(1));
            String name = requiredString(request.body(), "name", 1, 160);
            String category = enumValue(request.body(), "category",
                    Set.of("chemical", "equipment", "other"), null);
            String unit = requiredString(request.body(), "unit", 1, 30);
            BigDecimal min = nonNegativeDecimal(request.body().get("minQuantity"), "Минимальный остаток");
            int changed = execute("""
                    UPDATE inventory_item SET name=?, category=?, unit=?, min_quantity=?, updated_at=NOW()
                    WHERE id=?
                    """, ps -> {
                ps.setString(1, name); ps.setString(2, category); ps.setString(3, unit);
                ps.setBigDecimal(4, min); ps.setLong(5, id);
            });
            if (changed == 0) throw new ApiException(404, "Позиция не найдена");
            audit(user.id(), "inventory_item_updated", "inventory_item", id, request, name);
            return ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("adjust") && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            adjustInventory(pathId(path.get(1)), request, user);
            return ok(Map.of("ok", true));
        }
        if (path.size() == 2 && path.get(1).equals("movements") && request.method().equals("GET")) {
            requireRole(user, "manager", "admin", "ceo");
            int limit = Math.min(200, Math.max(1, integerQuery(request, "limit", 100)));
            return ok(query("""
                    SELECT m.id, m.item_id AS "itemId", i.name AS "itemName",
                           m.actor_user_id AS "actorUserId", u.full_name AS "actorName",
                           m.order_id AS "orderId", m.delta, m.reason, m.created_at AS "createdAt"
                    FROM inventory_movement m
                    JOIN inventory_item i ON i.id=m.item_id
                    LEFT JOIN app_user u ON u.id=m.actor_user_id
                    ORDER BY m.created_at DESC LIMIT ?
                    """, ps -> ps.setInt(1, limit)));
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private Response inventoryAnalytics(Request request) {
        String period = request.query().getOrDefault("period", "week");
        if (!Set.of("day", "week", "month", "year").contains(period)) {
            throw new ApiException(400, "Период должен быть day, week, month или year");
        }
        LocalDate anchor;
        try {
            anchor = LocalDate.parse(request.query().getOrDefault(
                    "anchor", LocalDate.now(ZoneId.of(config.timezone())).toString()));
        } catch (RuntimeException e) {
            throw new ApiException(400, "Дата периода должна быть в формате YYYY-MM-DD");
        }
        ZoneId zone = ZoneId.of(config.timezone());
        ZonedDateTime start;
        ZonedDateTime end;
        String bucket;
        switch (period) {
            case "day" -> {
                start = anchor.atStartOfDay(zone);
                end = start.plusDays(1);
                bucket = "hour";
            }
            case "week" -> {
                start = anchor.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY)).atStartOfDay(zone);
                end = start.plusWeeks(1);
                bucket = "day";
            }
            case "month" -> {
                start = anchor.withDayOfMonth(1).atStartOfDay(zone);
                end = start.plusMonths(1);
                bucket = "day";
            }
            case "year" -> {
                start = anchor.withDayOfYear(1).atStartOfDay(zone);
                end = start.plusYears(1);
                bucket = "month";
            }
            default -> throw new ApiException(400, "Некорректный период");
        }

        List<Long> itemIds = parseItemIds(request.query().get("itemIds"));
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
        List<Map<String, Object>> rows = query(sql, ps -> {
            ps.setString(1, bucket);
            ps.setTimestamp(2, Timestamp.from(start.toInstant()));
            ps.setTimestamp(3, Timestamp.from(end.toInstant()));
            for (int i = 0; i < itemIds.size(); i++) ps.setLong(4 + i, itemIds.get(i));
        });
        return ok(Map.of(
                "period", period,
                "anchor", anchor.toString(),
                "bucket", bucket,
                "start", start.toInstant().toString(),
                "end", end.toInstant().toString(),
                "rows", rows));
    }

    private List<Long> parseItemIds(String raw) {
        if (raw == null || raw.isBlank()) return List.of();
        String[] parts = raw.split(",");
        if (parts.length > 50) throw new ApiException(400, "Можно выбрать не более 50 позиций");
        LinkedHashSet<Long> ids = new LinkedHashSet<>();
        for (String part : parts) ids.add(pathId(part.trim()));
        return List.copyOf(ids);
    }

    private void adjustInventory(long itemId, Request request, AuthUser user) {
        BigDecimal delta = decimal(request.body().get("delta"), "Изменение остатка");
        if (delta.signum() == 0 || delta.abs().compareTo(new BigDecimal("100000")) > 0) {
            throw new ApiException(400, "Изменение должно быть ненулевым и не превышать 100000");
        }
        String reason = requiredString(request.body(), "reason", 2, 500);
        try (Connection connection = database.connection()) {
            connection.setAutoCommit(false);
            try (PreparedStatement update = connection.prepareStatement("""
                    UPDATE inventory_item SET quantity=quantity+?, updated_at=NOW()
                    WHERE id=? AND quantity+?>=0 RETURNING name
                    """)) {
                update.setBigDecimal(1, delta); update.setLong(2, itemId); update.setBigDecimal(3, delta);
                String itemName;
                try (ResultSet rs = update.executeQuery()) {
                    if (!rs.next()) throw new ApiException(409, "Недостаточный остаток или позиция не найдена");
                    itemName = rs.getString(1);
                }
                try (PreparedStatement movement = connection.prepareStatement("""
                        INSERT INTO inventory_movement(item_id, actor_user_id, delta, reason)
                        VALUES (?, ?, ?, ?)
                        """)) {
                    movement.setLong(1, itemId); movement.setLong(2, user.id());
                    movement.setBigDecimal(3, delta); movement.setString(4, reason);
                    movement.executeUpdate();
                }
                connection.commit();
                audit(user.id(), "inventory_adjusted", "inventory_item", itemId, request,
                        safeText(itemName, 100) + ": " + delta);
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (ApiException e) {
            throw e;
        } catch (SQLException e) { throw databaseError(e); }
    }

    private Response users(Request request) {
        AuthUser actor = requireUser(request, false);
        requireRole(actor, "admin", "ceo");
        List<String> path = request.path();
        if (path.size() == 1 && request.method().equals("GET")) {
            return ok(query("""
                    SELECT id, username, full_name AS "fullName", role, active,
                           must_change_password AS "mustChangePassword", created_at AS "createdAt"
                    FROM app_user ORDER BY role, full_name LIMIT 500
                    """, ps -> {}));
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            validateMutation(request, actor);
            String username = requiredString(request.body(), "username", 3, 80).toLowerCase(Locale.ROOT);
            if (!username.matches("[a-z0-9._-]{3,80}")) {
                throw new ApiException(400, "Логин: от 3 до 80 символов (латиница, цифры, . _ -)");
            }
            String fullName = requiredString(request.body(), "fullName", 1, 160);
            String role = enumValue(request.body(), "role", Set.of("admin", "manager", "cleaner"), null);
            if (actor.role().equals("admin") && !role.equals("cleaner")) {
                throw new ApiException(403, "Только CEO может создавать аккаунты с повышенными ролями");
            }
            String password = optionalString(request.body(), "password", 128);
            boolean generated = password.isBlank();
            if (generated) password = randomToken(18);
            if (password.length() < 12) throw new ApiException(400, "Пароль должен содержать не менее 12 символов");
            long id;
            try (Connection connection = database.connection();
                 PreparedStatement ps = connection.prepareStatement("""
                         INSERT INTO app_user(username, full_name, password_hash, role, must_change_password)
                         VALUES (?, ?, ?, ?, TRUE) RETURNING id
                         """)) {
                ps.setString(1, username); ps.setString(2, fullName);
                ps.setString(3, PasswordHasher.hash(password)); ps.setString(4, role);
                try (ResultSet rs = ps.executeQuery()) { rs.next(); id = rs.getLong(1); }
            } catch (SQLException e) {
                if ("23505".equals(e.getSQLState())) throw new ApiException(409, "Такой логин уже существует");
                throw databaseError(e);
            }
            audit(actor.id(), "user_created", "user", id, request, role);
            Map<String, Object> result = obj("id", id, "username", username, "role", role,
                    "temporaryPassword", generated ? password : null);
            return new Response(201, result);
        }
        if (path.size() == 3 && path.get(2).equals("active") && request.method().equals("PATCH")) {
            validateMutation(request, actor);
            long id = pathId(path.get(1));
            boolean active = booleanValue(request.body().get("active"), "Статус аккаунта");
            if (id == actor.id() && !active) throw new ApiException(400, "Нельзя заблокировать собственный аккаунт");
            preserveAdministrator(id, "active", active);
            int changed = execute("UPDATE app_user SET active=?, updated_at=NOW() WHERE id=?",
                    ps -> { ps.setBoolean(1, active); ps.setLong(2, id); });
            if (changed == 0) throw new ApiException(404, "Пользователь не найден");
            if (!active) execute("DELETE FROM app_session WHERE user_id=?", ps -> ps.setLong(1, id));
            audit(actor.id(), active ? "user_unblocked" : "user_blocked", "user", id, request, "");
            return ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("role") && request.method().equals("PATCH")) {
            requireRole(actor, "ceo");
            validateMutation(request, actor);
            long id = pathId(path.get(1));
            String role = enumValue(request.body(), "role", Set.of("admin", "manager", "cleaner"), null);
            if (id == actor.id()) throw new ApiException(400, "Нельзя изменить собственную роль CEO");
            preserveAdministrator(id, "role", role);
            int changed = execute("UPDATE app_user SET role=?, updated_at=NOW() WHERE id=?",
                    ps -> { ps.setString(1, role); ps.setLong(2, id); });
            if (changed == 0) throw new ApiException(404, "Пользователь не найден");
            execute("DELETE FROM app_session WHERE user_id=?", ps -> ps.setLong(1, id));
            execute("""
                    UPDATE role_request
                    SET status=CASE WHEN requested_role=? THEN 'approved' ELSE 'rejected' END,
                        reviewed_at=NOW(), reviewed_by=?, review_note='Роль назначена CEO напрямую'
                    WHERE user_id=? AND status='pending'
                    """, ps -> { ps.setString(1, role); ps.setLong(2, actor.id()); ps.setLong(3, id); });
            audit(actor.id(), "user_role_changed", "user", id, request, role);
            return ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("reset-password") && request.method().equals("POST")) {
            validateMutation(request, actor);
            long id = pathId(path.get(1));
            if (isChiefExecutive(id) && !actor.role().equals("ceo")) {
                throw new ApiException(403, "Только CEO может управлять собственным доступом");
            }
            String password = randomToken(18);
            try (Connection connection = database.connection()) {
                connection.setAutoCommit(false);
                try {
                    int changed;
                    try (PreparedStatement update = connection.prepareStatement("""
                            UPDATE app_user SET password_hash=?, must_change_password=TRUE, updated_at=NOW()
                            WHERE id=?
                            """)) {
                        update.setString(1, PasswordHasher.hash(password));
                        update.setLong(2, id);
                        changed = update.executeUpdate();
                    }
                    if (changed == 0) throw new ApiException(404, "Пользователь не найден");
                    try (PreparedStatement revoke = connection.prepareStatement("DELETE FROM app_session WHERE user_id=?")) {
                        revoke.setLong(1, id);
                        revoke.executeUpdate();
                    }
                    connection.commit();
                } catch (Exception e) {
                    connection.rollback();
                    throw e;
                } finally {
                    connection.setAutoCommit(true);
                }
            } catch (ApiException e) {
                throw e;
            } catch (SQLException e) {
                throw databaseError(e);
            }
            audit(actor.id(), "password_reset", "user", id, request, "");
            return ok(Map.of("temporaryPassword", password));
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private void preserveAdministrator(long targetId, String field, Object replacement) {
        List<Map<String, Object>> target = query("SELECT role, active FROM app_user WHERE id=?",
                ps -> ps.setLong(1, targetId));
        if (target.isEmpty()) throw new ApiException(404, "Пользователь не найден");
        Map<String, Object> row = target.get(0);
        if ("ceo".equals(row.get("role"))) {
            boolean remainsChiefExecutive = field.equals("role")
                    ? "ceo".equals(replacement)
                    : Boolean.TRUE.equals(replacement);
            if (!remainsChiefExecutive) {
                throw new ApiException(409, "Учётная запись CEO нельзя заблокировать или понизить");
            }
            return;
        }
        if (!"admin".equals(row.get("role")) || !Boolean.TRUE.equals(row.get("active"))) return;
        boolean remainsAdmin = field.equals("role") ? "admin".equals(replacement) : Boolean.TRUE.equals(replacement);
        if (remainsAdmin) return;
        long otherAdmins = scalarLong("""
                SELECT COUNT(*) FROM app_user
                WHERE role='admin' AND active=TRUE AND id<>?
                """, ps -> ps.setLong(1, targetId));
        if (otherAdmins == 0) throw new ApiException(409, "Нельзя отключить или понизить последнего активного администратора");
    }

    private boolean isChiefExecutive(long userId) {
        return scalarLong("SELECT COUNT(*) FROM app_user WHERE id=? AND role='ceo'",
                ps -> ps.setLong(1, userId)) > 0;
    }

    private Response statistics(Request request) {
        AuthUser user = requireUser(request, false);
        if (user.role().equals("cleaner")) {
            List<Map<String, Object>> own = query("""
                    SELECT status, COUNT(*) AS count FROM cleaning_order
                    WHERE cleaner_id=? GROUP BY status ORDER BY status
                    """, ps -> ps.setLong(1, user.id()));
            return ok(Map.of("ordersByStatus", own));
        }
        requireRole(user, "manager", "admin", "ceo");
        Map<String, Object> counts = obj(
                "activeClients", scalarLong("SELECT COUNT(*) FROM client WHERE archived_at IS NULL", ps -> {}),
                "activeCleaners", scalarLong("SELECT COUNT(*) FROM app_user WHERE role='cleaner' AND active=TRUE", ps -> {}),
                "lowStockItems", scalarLong("SELECT COUNT(*) FROM inventory_item WHERE quantity < min_quantity", ps -> {}),
                "ordersByStatus", query("SELECT status, COUNT(*) AS count FROM cleaning_order GROUP BY status ORDER BY status", ps -> {}),
                "recentOrders", query("""
                        SELECT o.id, o.status, o.scheduled_at AS "scheduledAt", c.name AS "clientName",
                               u.full_name AS "cleanerName"
                        FROM cleaning_order o JOIN client c ON c.id=o.client_id
                        LEFT JOIN app_user u ON u.id=o.cleaner_id
                        ORDER BY o.created_at DESC LIMIT 8
                        """, ps -> {}));
        return ok(counts);
    }

    private Response auditLog(Request request) {
        AuthUser user = requireUser(request, false);
        requireRole(user, "admin", "ceo");
        int limit = Math.min(300, Math.max(1, integerQuery(request, "limit", 100)));
        return ok(query("""
                SELECT a.id, a.action, a.entity_type AS "entityType", a.entity_id AS "entityId",
                       a.ip_address AS "ipAddress", a.details, a.created_at AS "createdAt",
                       u.username AS "actorUsername", u.full_name AS "actorName"
                FROM audit_event a LEFT JOIN app_user u ON u.id=a.actor_user_id
                ORDER BY a.created_at DESC LIMIT ?
                """, ps -> ps.setInt(1, limit)));
    }

    private AuthUser requireUser(Request request, boolean allowForcedPasswordChange) {
        String token = request.cookies().get("CLEANING_SESSION");
        if (token == null || token.isBlank()) throw new ApiException(401, "Требуется авторизация");
        List<Map<String, Object>> rows = query("""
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
                """, ps -> ps.setString(1, sha256(token)));
        if (rows.isEmpty()) throw new ApiException(401, "Сессия истекла или отозвана");
        Map<String, Object> row = rows.get(0);
        AuthUser user = authUser(row);
        if (user.mustChangePassword() && !allowForcedPasswordChange) {
            throw new ApiException(403, "Сначала необходимо сменить временный пароль");
        }
        return user;
    }

    private AuthUser loadUser(long id) {
        List<Map<String, Object>> rows = query(USER_SELECT + " WHERE u.id=?", ps -> ps.setLong(1, id));
        if (rows.isEmpty()) throw new ApiException(404, "Пользователь не найден");
        return authUser(rows.get(0));
    }

    private AuthUser authUser(Map<String, Object> row) {
        return new AuthUser(
                ((Number) row.get("id")).longValue(),
                (String) row.get("username"),
                (String) row.get("fullName"),
                (String) row.get("role"),
                Boolean.TRUE.equals(row.get("mustChangePassword")),
                (String) row.get("requestedRole"),
                (String) row.get("roleRequestStatus"));
    }

    private void validateMutation(Request request, AuthUser user) {
        validateSameOriginIfPresent(request);
        String header = request.headers().getOrDefault("x-csrf-token", "");
        String cookie = request.cookies().getOrDefault("CSRF-TOKEN", "");
        if (header.isBlank() || cookie.isBlank() || !constantEquals(header, cookie)) {
            throw new ApiException(403, "CSRF-проверка не пройдена");
        }
        String expectedHash = scalarString(
                "SELECT csrf_hash FROM app_session WHERE id_hash=? AND user_id=? AND expires_at>NOW()",
                ps -> { ps.setString(1, sha256(request.cookies().getOrDefault("CLEANING_SESSION", ""))); ps.setLong(2, user.id()); });
        if (expectedHash == null || !constantEquals(expectedHash, sha256(header))) {
            throw new ApiException(403, "CSRF-проверка не пройдена");
        }
    }

    private void validateSameOriginIfPresent(Request request) {
        String origin = request.headers().get("origin");
        if (origin == null || origin.isBlank()) return;
        try {
            URI uri = URI.create(origin);
            String originAuthority = uri.getRawAuthority();
            String host = request.headers().get("x-forwarded-host");
            if (host == null || host.isBlank()) host = request.headers().get("host");
            if (originAuthority == null || host == null || !constantEquals(originAuthority, host)) {
                throw new ApiException(403, "Запрос с другого источника отклонён");
            }
        } catch (IllegalArgumentException e) {
            throw new ApiException(403, "Некорректный Origin");
        }
    }

    private void requireRole(AuthUser user, String... roles) {
        for (String role : roles) if (user.role().equals(role)) return;
        throw new ApiException(403, "Недостаточно прав для выполнения операции");
    }

    private void lockActiveCleaner(Connection connection, long cleanerId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT id FROM app_user WHERE id=? AND role='cleaner' AND active=TRUE FOR UPDATE
                """)) {
            ps.setLong(1, cleanerId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) throw new ApiException(400, "Исполнитель не найден или неактивен");
            }
        }
    }

    private OrderSchedule lockOrder(Connection connection, long orderId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT scheduled_at, duration_minutes, status FROM cleaning_order WHERE id=? FOR UPDATE
                """)) {
            ps.setLong(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) throw new ApiException(404, "Заказ не найден");
                return new OrderSchedule(rs.getTimestamp(1).toInstant(), rs.getInt(2), rs.getString(3));
            }
        }
    }

    private void ensureNoScheduleConflict(Connection connection, long cleanerId, Instant scheduledAt,
                                          int duration, Long excludedOrderId) throws SQLException {
        String sql = """
                SELECT 1 FROM cleaning_order
                WHERE cleaner_id=? AND status<>'cancelled'
                  AND scheduled_at < CAST(? AS TIMESTAMPTZ)
                  AND scheduled_at + (duration_minutes * INTERVAL '1 minute') > CAST(? AS TIMESTAMPTZ)
                """ + (excludedOrderId == null ? "" : " AND id<>?") + " LIMIT 1";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setLong(1, cleanerId);
            Instant scheduledEnd = scheduledAt.plusSeconds(duration * 60L);
            ps.setTimestamp(2, Timestamp.from(scheduledEnd));
            ps.setTimestamp(3, Timestamp.from(scheduledAt));
            if (excludedOrderId != null) ps.setLong(4, excludedOrderId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) throw new ApiException(409, "У клинера уже есть заказ на это время");
            }
        }
    }

    private void audit(Long actorId, String action, String entityType, Long entityId,
                       Request request, String details) {
        String safeDetails = safeText(details, 1000);
        try (Connection connection = database.connection();
             PreparedStatement ps = connection.prepareStatement("""
                     INSERT INTO audit_event(actor_user_id, action, entity_type, entity_id, ip_address, details)
                     VALUES (?, ?, ?, ?, ?, ?)
                     """)) {
            if (actorId == null) ps.setNull(1, java.sql.Types.BIGINT); else ps.setLong(1, actorId);
            ps.setString(2, safeText(action, 100));
            ps.setString(3, entityType);
            if (entityId == null) ps.setNull(4, java.sql.Types.BIGINT); else ps.setLong(4, entityId);
            ps.setString(5, safeText(request.remoteAddress(), 80));
            ps.setString(6, safeDetails);
            ps.executeUpdate();
            LoggerFactory.getLogger("AUDIT").info("action={} actor={} entity={} id={} ip={} details={}",
                    action, actorId, entityType, entityId, safeText(request.remoteAddress(), 80), safeDetails);
        } catch (SQLException e) {
            LoggerFactory.getLogger("SECURITY").error("Could not persist audit event action={}", action, e);
        }
    }

    private List<Map<String, Object>> query(String sql, SqlBinder binder) {
        try (Connection connection = database.connection();
             PreparedStatement ps = connection.prepareStatement(sql)) {
            binder.bind(ps);
            try (ResultSet rs = ps.executeQuery()) {
                List<Map<String, Object>> rows = new ArrayList<>();
                var metadata = rs.getMetaData();
                while (rs.next()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    for (int i = 1; i <= metadata.getColumnCount(); i++) {
                        Object value = rs.getObject(i);
                        if (value instanceof Timestamp timestamp) value = timestamp.toInstant().toString();
                        else if (value instanceof OffsetDateTime dateTime) value = dateTime.toInstant().toString();
                        row.put(metadata.getColumnLabel(i), value);
                    }
                    rows.add(row);
                }
                return rows;
            }
        } catch (SQLException e) {
            throw databaseError(e);
        }
    }

    private long scalarLong(String sql, SqlBinder binder) {
        try (Connection connection = database.connection();
             PreparedStatement ps = connection.prepareStatement(sql)) {
            binder.bind(ps);
            try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getLong(1); }
        } catch (SQLException e) { throw databaseError(e); }
    }

    private String scalarString(String sql, SqlBinder binder) {
        try (Connection connection = database.connection();
             PreparedStatement ps = connection.prepareStatement(sql)) {
            binder.bind(ps);
            try (ResultSet rs = ps.executeQuery()) { return rs.next() ? rs.getString(1) : null; }
        } catch (SQLException e) { throw databaseError(e); }
    }

    private int execute(String sql, SqlBinder binder) {
        try (Connection connection = database.connection();
             PreparedStatement ps = connection.prepareStatement(sql)) {
            binder.bind(ps);
            return ps.executeUpdate();
        } catch (SQLException e) { throw databaseError(e); }
    }

    private ApiException databaseError(SQLException e) {
        LoggerFactory.getLogger(ApiController.class).error("Database operation failed, sqlState={}", e.getSQLState(), e);
        return new ApiException(500, "Ошибка при обработке данных");
    }

    private static Response ok(Object body) { return new Response(200, body); }
    private static String rawString(Object value) { return value == null ? "" : String.valueOf(value); }
    private static String blankToNull(String value) { return value == null || value.isBlank() ? null : value; }

    private static void validateEmail(String email) {
        if (!email.isBlank() && !email.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$")) {
            throw new ApiException(400, "Некорректный адрес электронной почты");
        }
    }

    private static String requiredString(Map<String, Object> body, String key, int min, int max) {
        String value = rawString(body.get(key)).trim();
        if (value.length() < min || value.length() > max) {
            throw new ApiException(400, "Поле «" + key + "» обязательно и должно содержать от "
                    + min + " до " + max + " символов");
        }
        return value;
    }

    private static String optionalString(Map<String, Object> body, String key, int max) {
        String value = rawString(body.get(key)).trim();
        if (value.length() > max) throw new ApiException(400, "Поле «" + key + "» слишком длинное");
        return value;
    }

    private static String enumValue(Map<String, Object> body, String key, Set<String> allowed, String fallback) {
        String value = optionalString(body, key, 100);
        if (value.isBlank()) value = fallback;
        if (value == null || !allowed.contains(value)) throw new ApiException(400, "Некорректное значение поля «" + key + "»");
        return value;
    }

    private static long requiredLong(Map<String, Object> body, String key) {
        return asLong(body.get(key), key);
    }

    private static Long nullableLong(Object value, String label) {
        if (value == null || String.valueOf(value).isBlank()) return null;
        return asLong(value, label);
    }

    private static long asLong(Object value, String label) {
        try {
            if (value instanceof Number number) return new BigDecimal(number.toString()).longValueExact();
            return Long.parseLong(String.valueOf(value));
        } catch (RuntimeException e) {
            throw new ApiException(400, "Поле «" + label + "» должно быть целым числом");
        }
    }

    private static BigDecimal decimal(Object value, String label) {
        try {
            if (value == null) throw new NumberFormatException();
            BigDecimal result = new BigDecimal(String.valueOf(value));
            if (result.scale() > 3 || result.precision() > 15) throw new NumberFormatException();
            return result;
        } catch (NumberFormatException e) {
            throw new ApiException(400, "Поле «" + label + "» должно быть корректным числом");
        }
    }

    private static BigDecimal nonNegativeDecimal(Object value, String label) {
        BigDecimal result = decimal(value, label);
        if (result.signum() < 0) throw new ApiException(400, "Поле «" + label + "» не может быть отрицательным");
        return result;
    }

    private static boolean booleanValue(Object value, String label) {
        if (value instanceof Boolean result) return result;
        throw new ApiException(400, "Поле «" + label + "» должно быть логическим");
    }

    private static Instant parseInstant(String value) {
        try {
            return Instant.parse(value);
        } catch (RuntimeException e) {
            throw new ApiException(400, "Дата заказа должна передаваться в ISO-8601 UTC");
        }
    }

    private static int integerQuery(Request request, String key, int fallback) {
        try { return Integer.parseInt(request.query().getOrDefault(key, Integer.toString(fallback))); }
        catch (NumberFormatException e) { throw new ApiException(400, "Некорректный параметр " + key); }
    }

    private static long pathId(String value) {
        try {
            long id = Long.parseLong(value);
            if (id < 1) throw new NumberFormatException();
            return id;
        } catch (NumberFormatException e) {
            throw new ApiException(400, "Некорректный идентификатор");
        }
    }

    private static Map<String, Object> userRow(ResultSet rs) throws SQLException {
        return obj("id", rs.getLong("id"),
                "username", rs.getString("username"),
                "fullName", rs.getString("fullName"),
                "passwordHash", rs.getString("passwordHash"),
                "role", rs.getString("role"),
                "active", rs.getBoolean("active"),
                "mustChangePassword", rs.getBoolean("mustChangePassword"),
                "requestedRole", rs.getString("requestedRole"),
                "roleRequestStatus", rs.getString("roleRequestStatus"));
    }

    private static void validateNewPassword(String password) {
        if (password.length() < 12 || password.length() > 128) {
            throw new ApiException(400, "Пароль должен содержать от 12 до 128 символов");
        }
    }

    private static Map<String, Object> obj(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) result.put(String.valueOf(pairs[i]), pairs[i + 1]);
        return result;
    }

    private String sessionCookie(String name, String value, long maxAge, boolean httpOnly) {
        StringBuilder cookie = new StringBuilder(name).append('=').append(value)
                .append("; Path=/; Max-Age=").append(maxAge).append("; SameSite=Strict");
        if (httpOnly) cookie.append("; HttpOnly");
        if (config.cookieSecure()) cookie.append("; Secure");
        return cookie.toString();
    }

    private List<String> clearSessionCookies() {
        String flags = "; Path=/; Max-Age=0; SameSite=Strict" + (config.cookieSecure() ? "; Secure" : "");
        return List.of("CLEANING_SESSION=; HttpOnly" + flags, "CSRF-TOKEN=" + flags);
    }

    private static String randomToken(int bytesCount) {
        byte[] bytes = new byte[bytesCount];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    private static boolean constantEquals(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static String safeText(String value, int max) {
        if (value == null) return "";
        String sanitized = value.replace('\n', ' ').replace('\r', ' ').replace('\t', ' ');
        return sanitized.length() > max ? sanitized.substring(0, max) : sanitized;
    }

    private void recordLoginFailure(String ip, long now) {
        failedLogins.compute(ip, (key, previous) -> {
            if (previous == null || now - previous.windowStarted() >= LOGIN_WINDOW_SECONDS) {
                return new FailedLogin(now, 1);
            }
            return new FailedLogin(previous.windowStarted(), previous.failures() + 1);
        });
        if (failedLogins.size() > 10_000) failedLogins.clear();
    }

    private static void bind(PreparedStatement ps, List<Object> values) throws SQLException {
        for (int i = 0; i < values.size(); i++) ps.setObject(i + 1, values.get(i));
    }

    @FunctionalInterface
    private interface SqlBinder {
        void bind(PreparedStatement statement) throws SQLException;
    }

    private record AuthUser(long id, String username, String fullName, String role,
                            boolean mustChangePassword, String requestedRole, String roleRequestStatus) {
        Map<String, Object> toMap() {
            return obj("id", id, "username", username, "fullName", fullName, "role", role,
                    "mustChangePassword", mustChangePassword, "requestedRole", requestedRole,
                    "roleRequestStatus", roleRequestStatus);
        }
    }
    private record FailedLogin(long windowStarted, int failures) {}
    private record OrderSchedule(Instant scheduledAt, int durationMinutes, String status) {}
}
