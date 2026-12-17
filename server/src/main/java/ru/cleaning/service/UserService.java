package ru.cleaning.service;

import ru.cleaning.api.ApiException;
import ru.cleaning.common.SecurityUtils;
import ru.cleaning.common.Validation;
import ru.cleaning.db.Database;
import ru.cleaning.model.AuthUser;
import ru.cleaning.model.UserAccount;
import ru.cleaning.repository.RoleRequestRepository;
import ru.cleaning.repository.SessionRepository;
import ru.cleaning.repository.UserRepository;
import ru.cleaning.security.PasswordHasher;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class UserService {
    private static final Set<String> ROLES = Set.of("admin", "manager", "cleaner");

    private final Database database;
    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;
    private final RoleRequestRepository roleRequestRepository;
    private final AuditService auditService;

    public UserService(Database database, UserRepository userRepository, SessionRepository sessionRepository,
                       RoleRequestRepository roleRequestRepository, AuditService auditService) {
        this.database = database;
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.roleRequestRepository = roleRequestRepository;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> list() {
        return database.withConnection(userRepository::listAll);
    }

    public List<Map<String, Object>> listCleaners() {
        return database.withConnection(userRepository::listActiveCleaners);
    }

    public Map<String, Object> create(AuthUser actor, String rawUsername, String rawFullName, String role,
                                      String password, String ip) {
        String username = rawUsername == null ? "" : rawUsername.trim().toLowerCase(Locale.ROOT);
        if (!username.matches("[a-z0-9._-]{3,80}")) {
            throw new ApiException(400, "Логин: от 3 до 80 символов (латиница, цифры, . _ -)");
        }
        String fullName = Validation.requireText(rawFullName, "fullName", 1, 160);
        if (!ROLES.contains(role)) throw new ApiException(400, "Некорректное значение поля «role»");
        if (actor.role().equals("admin") && !role.equals("cleaner")) {
            throw new ApiException(403, "Только CEO может создавать аккаунты с повышенными ролями");
        }
        String effectivePassword = password == null ? "" : password;
        boolean generated = effectivePassword.isBlank();
        if (generated) effectivePassword = SecurityUtils.randomToken(18);
        if (effectivePassword.length() < 12) {
            throw new ApiException(400, "Пароль должен содержать не менее 12 символов");
        }
        final String finalPassword = effectivePassword;
        long id = database.withConnection(connection -> {
            try {
                return userRepository.insert(connection, username, fullName,
                        PasswordHasher.hash(finalPassword), role, true);
            } catch (SQLException e) {
                if ("23505".equals(e.getSQLState())) {
                    throw new ApiException(409, "Такой логин уже существует");
                }
                throw e;
            }
        });
        auditService.record(actor.id(), "user_created", "user", id, ip, role);
        return Validation.obj("id", id, "username", username, "role", role,
                "temporaryPassword", generated ? finalPassword : null);
    }

    public void setActive(long targetId, boolean active, Long actorId, String ip) {
        if (actorId != null && targetId == actorId && !active) {
            throw new ApiException(400, "Нельзя заблокировать собственный аккаунт");
        }
        database.inTransaction(connection -> {
            preserveAdministrator(connection, targetId, "active", active);
            int changed = userRepository.updateActive(connection, targetId, active);
            if (changed == 0) throw new ApiException(404, "Пользователь не найден");
            if (!active) sessionRepository.deleteByUser(connection, targetId);
            return null;
        });
        auditService.record(actorId, active ? "user_unblocked" : "user_blocked", "user", targetId, ip, "");
    }

    public void setRole(long targetId, String role, long actorId, String ip) {
        if (!ROLES.contains(role)) throw new ApiException(400, "Некорректное значение поля «role»");
        if (targetId == actorId) throw new ApiException(400, "Нельзя изменить собственную роль CEO");
        database.inTransaction(connection -> {
            preserveAdministrator(connection, targetId, "role", role);
            int changed = userRepository.updateRole(connection, targetId, role);
            if (changed == 0) throw new ApiException(404, "Пользователь не найден");
            sessionRepository.deleteByUser(connection, targetId);
            roleRequestRepository.resolvePendingForUser(connection, targetId, role, actorId);
            return null;
        });
        auditService.record(actorId, "user_role_changed", "user", targetId, ip, role);
    }

    public String resetPassword(long targetId, Long actorId, boolean actorIsCeo, String ip) {
        if (!actorIsCeo && isChiefExecutive(targetId)) {
            throw new ApiException(403, "Только CEO может управлять собственным доступом");
        }
        String password = SecurityUtils.randomToken(18);
        database.inTransaction(connection -> {
            int changed = userRepository.updatePassword(connection, targetId,
                    PasswordHasher.hash(password), true);
            if (changed == 0) throw new ApiException(404, "Пользователь не найден");
            sessionRepository.deleteByUser(connection, targetId);
            return null;
        });
        auditService.record(actorId, "password_reset", "user", targetId, ip, "");
        return password;
    }

    public void setActiveByUsername(String username, boolean active, String ip) {
        UserAccount account = findAccountByUsername(username);
        setActive(account.id(), active, null, ip);
    }

    public String resetPasswordByUsername(String username, String ip) {
        UserAccount account = findAccountByUsername(username);
        return resetPassword(account.id(), null, true, ip);
    }

    public UserAccount findAccountByUsername(String username) {
        String login = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        UserAccount account = database.withConnection(connection -> userRepository.findByUsername(connection, login));
        if (account == null) throw new ApiException(404, "Пользователь не найден");
        return account;
    }

    private void preserveAdministrator(Connection connection, long targetId, String field, Object replacement)
            throws SQLException {
        UserAccount target = userRepository.findById(connection, targetId);
        if (target == null) throw new ApiException(404, "Пользователь не найден");
        if ("ceo".equals(target.role())) {
            boolean remainsChiefExecutive = field.equals("role")
                    ? "ceo".equals(replacement)
                    : Boolean.TRUE.equals(replacement);
            if (!remainsChiefExecutive) {
                throw new ApiException(409, "Учётная запись CEO нельзя заблокировать или понизить");
            }
            return;
        }
        if (!"admin".equals(target.role()) || !target.active()) return;
        boolean remainsAdmin = field.equals("role") ? "admin".equals(replacement)
                : Boolean.TRUE.equals(replacement);
        if (remainsAdmin) return;
        long otherAdmins = userRepository.countOtherActiveAdmins(connection, targetId);
        if (otherAdmins == 0) {
            throw new ApiException(409, "Нельзя отключить или понизить последнего активного администратора");
        }
    }

    private boolean isChiefExecutive(long userId) {
        UserAccount account = database.withConnection(connection -> userRepository.findById(connection, userId));
        return account != null && "ceo".equals(account.role());
    }
}
