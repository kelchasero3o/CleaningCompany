package ru.cleaning.service;

import ru.cleaning.api.ApiException;
import ru.cleaning.common.Validation;
import ru.cleaning.db.Database;
import ru.cleaning.model.AuthUser;
import ru.cleaning.model.RoleRequestReview;
import ru.cleaning.repository.RoleRequestRepository;
import ru.cleaning.repository.SessionRepository;
import ru.cleaning.repository.UserRepository;

import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class RoleRequestService {
    private final Database database;
    private final RoleRequestRepository roleRequestRepository;
    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;
    private final AuditService auditService;

    public RoleRequestService(Database database, RoleRequestRepository roleRequestRepository,
                              UserRepository userRepository, SessionRepository sessionRepository,
                              AuditService auditService) {
        this.database = database;
        this.roleRequestRepository = roleRequestRepository;
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> list(String status) {
        String filter = status == null ? "pending" : status;
        if (!Set.of("pending", "approved", "rejected", "all").contains(filter)) {
            throw new ApiException(400, "Некорректный фильтр заявок");
        }
        return database.withConnection(connection -> roleRequestRepository.listByStatus(connection, filter));
    }

    public long request(AuthUser user, String requestedRole, String ip) {
        if (!Set.of("manager", "admin").contains(requestedRole)) {
            throw new ApiException(400, "Некорректное значение поля «requestedRole»");
        }
        long id = database.inTransaction(connection -> {
            try {
                return roleRequestRepository.insert(connection, user.id(), requestedRole);
            } catch (SQLException e) {
                if ("23505".equals(e.getSQLState())) {
                    throw new ApiException(409, "У вас уже есть ожидающая рассмотрения заявка");
                }
                throw e;
            }
        });
        auditService.record(user.id(), "role_requested", "role_request", id, ip, requestedRole);
        return id;
    }

    public void review(long requestId, boolean approve, String note, AuthUser actor, String ip) {
        if (!"ceo".equals(actor.role())) {
            throw new ApiException(403, "Недостаточно прав для выполнения операции");
        }
        String safeNote = note == null ? "" : note;
        Reviewed reviewed = database.inTransaction(connection -> {
            RoleRequestReview request = roleRequestRepository.lockForReview(connection, requestId);
            if (request == null) throw new ApiException(404, "Заявка не найдена");
            if (!"pending".equals(request.status())) throw new ApiException(409, "Эта заявка уже рассмотрена");
            if (request.userId() == actor.id()) {
                throw new ApiException(403, "Нельзя одобрить собственную заявку");
            }
            if (approve && !request.userActive()) {
                throw new ApiException(409, "Нельзя повысить заблокированную учётную запись");
            }
            if (approve) {
                if (userRepository.promoteCleaner(connection, request.userId(), request.requestedRole()) != 1) {
                    throw new ApiException(409, "Учётная запись больше не может быть повышена");
                }
                sessionRepository.deleteByUser(connection, request.userId());
            }
            if (roleRequestRepository.markReviewed(connection, requestId, approve ? "approved" : "rejected",
                    actor.id(), Validation.blankToNull(safeNote)) != 1) {
                throw new ApiException(409, "Заявка уже была обработана");
            }
            return new Reviewed(request.userId(), request.requestedRole());
        });
        auditService.record(actor.id(), approve ? "role_request_approved" : "role_request_rejected",
                "role_request", requestId, ip, "user=" + reviewed.userId() + "; role=" + reviewed.requestedRole()
                        + (safeNote.isBlank() ? "" : "; note=" + safeNote));
    }

    private record Reviewed(long userId, String requestedRole) {}
}
