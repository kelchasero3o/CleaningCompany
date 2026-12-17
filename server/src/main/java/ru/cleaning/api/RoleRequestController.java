package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.common.Validation;
import ru.cleaning.model.AuthUser;
import ru.cleaning.service.ApplicationServices;

import java.util.List;
import java.util.Map;
import java.util.Set;

public final class RoleRequestController extends BaseController {
    public RoleRequestController(ApplicationServices services) {
        super(services);
    }

    public Response handle(Request request) {
        List<String> path = request.path();
        if (path.size() == 1 && request.method().equals("GET")) {
            AuthUser actor = requireUser(request, false);
            requireRole(actor, "ceo");
            String status = request.query().getOrDefault("status", "pending");
            return ApiSupport.ok(services.roleRequests().list(status));
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            AuthUser user = requireUser(request, false);
            requireRole(user, "cleaner");
            validateMutation(request, user);
            String requestedRole = Validation.enumValue(request.body(), "requestedRole",
                    Set.of("manager", "admin"), null);
            long id = services.roleRequests().request(user, requestedRole, request.remoteAddress());
            return new Response(201, Validation.obj(
                    "id", id, "requestedRole", requestedRole, "status", "pending"));
        }
        if (path.size() == 3 && request.method().equals("POST")
                && Set.of("approve", "reject").contains(path.get(2))) {
            AuthUser actor = requireUser(request, false);
            requireRole(actor, "ceo");
            validateMutation(request, actor);
            String note = Validation.optionalString(request.body(), "note", 500);
            services.roleRequests().review(ApiSupport.pathId(path.get(1)),
                    path.get(2).equals("approve"), note, actor, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        throw new ApiException(404, "Маршрут не найден");
    }
}
