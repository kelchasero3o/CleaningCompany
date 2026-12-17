package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.common.Validation;
import ru.cleaning.model.AuthUser;
import ru.cleaning.service.ApplicationServices;

import java.util.List;
import java.util.Map;
import java.util.Set;

public final class ClientController extends BaseController {
    private static final Set<String> CLIENT_KINDS = Set.of("private", "business");

    public ClientController(ApplicationServices services) {
        super(services);
    }

    public Response handle(Request request) {
        List<String> path = request.path();
        if (path.get(0).equals("cleaners")) return cleaners(request);
        return clients(request);
    }

    private Response cleaners(Request request) {
        AuthUser user = requireUser(request, false);
        requireRole(user, "manager", "admin", "ceo");
        if (request.method().equals("GET") && request.path().size() == 1) {
            return ApiSupport.ok(services.users().listCleaners());
        }
        throw new ApiException(404, "Маршрут не найден");
    }

    private Response clients(Request request) {
        AuthUser user = requireUser(request, false);
        requireRole(user, "manager", "admin", "ceo");
        List<String> path = request.path();
        Map<String, Object> body = request.body();

        if (path.size() == 1 && request.method().equals("GET")) {
            String archivedFilter = request.query().getOrDefault("archived", "false");
            if (!Set.of("true", "false").contains(archivedFilter)) {
                throw new ApiException(400, "Параметр archived должен быть true или false");
            }
            return ApiSupport.ok(services.clients().list(archivedFilter.equals("true")));
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            validateMutation(request, user);
            String kind = Validation.enumValue(body, "kind", CLIENT_KINDS, "private");
            String name = Validation.requiredString(body, "name", 1, 160);
            String phone = Validation.requiredString(body, "phone", 3, 50);
            String email = Validation.optionalString(body, "email", 254);
            Validation.validateEmail(email);
            String address = Validation.requiredString(body, "address", 3, 300);
            String notes = Validation.optionalString(body, "notes", 2000);
            long id = services.clients().create(kind, name, phone, email, address, notes,
                    user, request.remoteAddress());
            return new Response(201, Map.of("id", id));
        }
        if (path.size() == 2 && request.method().equals("PUT")) {
            validateMutation(request, user);
            long id = ApiSupport.pathId(path.get(1));
            String kind = Validation.enumValue(body, "kind", CLIENT_KINDS, "private");
            String name = Validation.requiredString(body, "name", 1, 160);
            String phone = Validation.requiredString(body, "phone", 3, 50);
            String email = Validation.optionalString(body, "email", 254);
            Validation.validateEmail(email);
            String address = Validation.requiredString(body, "address", 3, 300);
            String notes = Validation.optionalString(body, "notes", 2000);
            services.clients().update(id, kind, name, phone, email, address, notes,
                    user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        if (path.size() == 2 && request.method().equals("DELETE")) {
            validateMutation(request, user);
            services.clients().archive(ApiSupport.pathId(path.get(1)), user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("restore") && request.method().equals("POST")) {
            validateMutation(request, user);
            services.clients().restore(ApiSupport.pathId(path.get(1)), user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        throw new ApiException(404, "Маршрут не найден");
    }
}
