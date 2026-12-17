package ru.cleaning.service;

import ru.cleaning.api.ApiException;
import ru.cleaning.common.Validation;
import ru.cleaning.db.Database;
import ru.cleaning.model.AuthUser;
import ru.cleaning.repository.ClientRepository;

import java.util.List;
import java.util.Map;

public final class ClientService {
    private final Database database;
    private final ClientRepository clientRepository;
    private final AuditService auditService;

    public ClientService(Database database, ClientRepository clientRepository, AuditService auditService) {
        this.database = database;
        this.clientRepository = clientRepository;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> list(boolean archived) {
        return database.withConnection(connection -> clientRepository.list(connection, archived));
    }

    public long create(String kind, String name, String phone, String email, String address,
                       String notes, AuthUser actor, String ip) {
        long id = database.withConnection(connection -> clientRepository.insert(
                connection, kind, name, phone, Validation.blankToNull(email), address, Validation.blankToNull(notes)));
        auditService.record(actor.id(), "client_created", "client", id, ip, name);
        return id;
    }

    public void update(long id, String kind, String name, String phone, String email,
                       String address, String notes, AuthUser actor, String ip) {
        int changed = database.withConnection(connection -> clientRepository.update(
                connection, id, kind, name, phone, Validation.blankToNull(email), address, Validation.blankToNull(notes)));
        if (changed == 0) throw new ApiException(404, "Клиент не найден");
        auditService.record(actor.id(), "client_updated", "client", id, ip, name);
    }

    public void archive(long id, AuthUser actor, String ip) {
        int changed = database.withConnection(connection -> clientRepository.archive(connection, id));
        if (changed == 0) throw new ApiException(404, "Клиент не найден");
        auditService.record(actor.id(), "client_archived", "client", id, ip, "");
    }

    public void restore(long id, AuthUser actor, String ip) {
        int changed = database.withConnection(connection -> clientRepository.restore(connection, id));
        if (changed == 0) throw new ApiException(404, "Архивная карточка клиента не найдена");
        auditService.record(actor.id(), "client_restored", "client", id, ip, "");
    }
}
