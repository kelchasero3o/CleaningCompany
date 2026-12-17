package ru.cleaning.service;

import org.slf4j.LoggerFactory;
import ru.cleaning.api.ApiException;
import ru.cleaning.common.SecurityUtils;
import ru.cleaning.common.Validation;
import ru.cleaning.config.AppConfig;
import ru.cleaning.db.Database;
import ru.cleaning.model.AuthSession;
import ru.cleaning.model.AuthUser;
import ru.cleaning.model.SessionTokens;
import ru.cleaning.model.UserAccount;
import ru.cleaning.repository.RoleRequestRepository;
import ru.cleaning.repository.SessionRepository;
import ru.cleaning.repository.UserRepository;
import ru.cleaning.security.PasswordHasher;

import java.net.URI;
import java.sql.SQLException;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class AuthService {
    public static final Set<String> PUBLIC_ROLES = Set.of("cleaner", "manager", "admin");

    private static final String DUMMY_HASH = PasswordHasher.hash("not-a-real-password-for-timing");
    private static final long LOGIN_WINDOW_SECONDS = 900;
    private static final int LOGIN_FAILURE_LIMIT = 10;

    private final Database database;
    private final AppConfig config;
    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;
    private final RoleRequestRepository roleRequestRepository;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, FailedLogin> failedLogins = new ConcurrentHashMap<>();

    public AuthService(Database database, AppConfig config, UserRepository userRepository,
                       SessionRepository sessionRepository, RoleRequestRepository roleRequestRepository,
                       AuditService auditService) {
        this.database = database;
        this.config = config;
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.roleRequestRepository = roleRequestRepository;
        this.auditService = auditService;
    }

    public AuthSession register(String username, String fullName, String password, String confirmPassword,
                                String requestedRole, String ip) {
        String key = "register:" + ip;
        long now = java.time.Instant.now().getEpochSecond();
        FailedLogin previous = failedLogins.get(key);
        if (previous != null && now - previous.windowStarted() < LOGIN_WINDOW_SECONDS
                && previous.failures() >= 5) {
            throw new ApiException(429, "Слишком много попыток регистрации. Попробуйте позже.");
        }
        recordLoginFailure(key, now);

        String login = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        if (!login.matches("[a-z0-9._-]{3,80}")) {
            throw new ApiException(400, "Логин: от 3 до 80 символов (латиница, цифры, . _ -)");
        }
        String name = fullName == null ? "" : fullName.trim();
        Validation.requireText(name, "fullName", 1, 160);
        String rawPassword = Validation.rawString(password);
        Validation.validateNewPassword(rawPassword);
        if (!rawPassword.equals(Validation.rawString(confirmPassword))) {
            throw new ApiException(400, "Пароли не совпадают");
        }
        if (!PUBLIC_ROLES.contains(requestedRole)) {
            throw new ApiException(400, "Некорректное значение поля «requestedRole»");
        }

        long userId = database.inTransaction(connection -> {
            try {
                long id = userRepository.insert(connection, login, name, PasswordHasher.hash(rawPassword),
                        "cleaner", false);
                if (!requestedRole.equals("cleaner")) {
                    roleRequestRepository.insert(connection, id, requestedRole);
                }
                return id;
            } catch (SQLException e) {
                if ("23505".equals(e.getSQLState())) {
                    throw new ApiException(409, "Такой логин уже существует");
                }
                throw e;
            }
        });

        failedLogins.remove(key);
        if (!requestedRole.equals("cleaner")) {
            auditService.record(userId, "role_requested", "user", userId, ip, requestedRole);
        }
        auditService.record(userId, "registered", "user", userId, ip, "cleaner");
        AuthUser user = loadUser(userId).toAuthUser();
        return new AuthSession(user, createSession(user, ip, "registration_session_created"));
    }

    public AuthSession login(String username, String password, String ip) {
        FailedLogin previous = failedLogins.get(ip);
        long now = java.time.Instant.now().getEpochSecond();
        if (previous != null && now - previous.windowStarted() < LOGIN_WINDOW_SECONDS
                && previous.failures() >= LOGIN_FAILURE_LIMIT) {
            throw new ApiException(429, "Слишком много попыток входа. Попробуйте позже.");
        }

        String login = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        String pass = Validation.rawString(password);
        if (login.isBlank() || pass.isEmpty() || pass.length() > 128) {
            recordLoginFailure(ip, now);
            throw new ApiException(401, "Неверное имя пользователя или пароль");
        }

        UserAccount account = database.withConnection(connection -> userRepository.findByUsername(connection, login));
        String encoded = account == null ? DUMMY_HASH : account.passwordHash();
        boolean passwordMatches = PasswordHasher.verify(pass, encoded);
        if (account == null || !passwordMatches || !account.active()) {
            recordLoginFailure(ip, now);
            LoggerFactory.getLogger("SECURITY").warn("Failed login from ip={}", ip);
            auditService.record(null, "login_failed", "session", null, ip, "invalid credentials");
            throw new ApiException(401, "Неверное имя пользователя или пароль");
        }

        failedLogins.remove(ip);
        AuthUser user = account.toAuthUser();
        return new AuthSession(user, createSession(user, ip, "login_succeeded"));
    }

    private SessionTokens createSession(AuthUser user, String ip, String auditAction) {
        String sessionToken = SecurityUtils.randomToken(32);
        String csrfToken = SecurityUtils.randomToken(32);
        int ttlDays = Math.max(1, config.sessionTtlDays());
        long maxAge = ttlDays * 24L * 60L * 60L;
        database.withConnection(connection -> {
            sessionRepository.insert(connection, SecurityUtils.sha256(sessionToken),
                    SecurityUtils.sha256(csrfToken), user.id(), ttlDays);
            return null;
        });
        auditService.record(user.id(), auditAction, "session", null, ip, "");
        return new SessionTokens(sessionToken, csrfToken, maxAge);
    }

    public void logout(AuthUser user, String sessionToken, String ip) {
        String sessionHash = SecurityUtils.sha256(sessionToken == null ? "" : sessionToken);
        database.withConnection(connection -> sessionRepository.deleteByHash(connection, sessionHash));
        auditService.record(user.id(), "logout", "session", null, ip, "");
    }

    public void changePassword(AuthUser user, String currentPassword, String newPassword,
                               String confirmPassword, String sessionToken, String ip) {
        String next = Validation.rawString(newPassword);
        Validation.validateNewPassword(next);
        if (!next.equals(Validation.rawString(confirmPassword))) {
            throw new ApiException(400, "Новые пароли не совпадают");
        }
        UserAccount account = database.withConnection(connection -> userRepository.findById(connection, user.id()));
        if (account == null) throw new ApiException(401, "Сессия недействительна");
        if (!PasswordHasher.verify(Validation.rawString(currentPassword), account.passwordHash())) {
            throw new ApiException(400, "Текущий пароль указан неверно");
        }
        String sessionHash = SecurityUtils.sha256(sessionToken == null ? "" : sessionToken);
        database.inTransaction(connection -> {
            userRepository.updatePassword(connection, user.id(), PasswordHasher.hash(next), false);
            sessionRepository.deleteByUserExcept(connection, user.id(), sessionHash);
            return null;
        });
        auditService.record(user.id(), "password_changed", "user", user.id(), ip, "");
    }

    public void updateProfile(AuthUser user, String fullName, String ip) {
        database.withConnection(connection -> userRepository.updateFullName(connection, user.id(), fullName));
        auditService.record(user.id(), "profile_updated", "user", user.id(), ip, "full name changed");
    }

    public AuthUser authenticate(String sessionToken, boolean allowForcedPasswordChange) {
        if (sessionToken == null || sessionToken.isBlank()) {
            throw new ApiException(401, "Требуется авторизация");
        }
        AuthUser user = database.withConnection(connection ->
                sessionRepository.findAuthUser(connection, SecurityUtils.sha256(sessionToken)));
        if (user == null) throw new ApiException(401, "Сессия истекла или отозвана");
        if (user.mustChangePassword() && !allowForcedPasswordChange) {
            throw new ApiException(403, "Сначала необходимо сменить временный пароль");
        }
        return user;
    }

    public void validateMutation(String sessionToken, String csrfHeader, String csrfCookie, AuthUser user) {
        if (csrfHeader == null || csrfHeader.isBlank() || csrfCookie == null || csrfCookie.isBlank()
                || !SecurityUtils.constantEquals(csrfHeader, csrfCookie)) {
            throw new ApiException(403, "CSRF-проверка не пройдена");
        }
        String sessionHash = SecurityUtils.sha256(sessionToken == null ? "" : sessionToken);
        String expectedHash = database.withConnection(connection ->
                sessionRepository.findCsrfHash(connection, sessionHash, user.id()));
        if (expectedHash == null
                || !SecurityUtils.constantEquals(expectedHash, SecurityUtils.sha256(csrfHeader))) {
            throw new ApiException(403, "CSRF-проверка не пройдена");
        }
    }

    public void validateSameOrigin(String origin, String forwardedHost, String host) {
        if (origin == null || origin.isBlank()) return;
        try {
            URI uri = URI.create(origin);
            String originAuthority = uri.getRawAuthority();
            String expectedHost = forwardedHost == null || forwardedHost.isBlank() ? host : forwardedHost;
            if (originAuthority == null || expectedHost == null
                    || !SecurityUtils.constantEquals(originAuthority, expectedHost)) {
                throw new ApiException(403, "Запрос с другого источника отклонён");
            }
        } catch (IllegalArgumentException e) {
            throw new ApiException(403, "Некорректный Origin");
        }
    }

    private UserAccount loadUser(long id) {
        UserAccount account = database.withConnection(connection -> userRepository.findById(connection, id));
        if (account == null) throw new ApiException(404, "Пользователь не найден");
        return account;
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

    private record FailedLogin(long windowStarted, int failures) {}
}
