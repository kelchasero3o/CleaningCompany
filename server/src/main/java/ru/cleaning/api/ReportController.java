package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.model.AuthUser;
import ru.cleaning.service.ApplicationServices;

import java.util.List;

public final class ReportController extends BaseController {
    public ReportController(ApplicationServices services) {
        super(services);
    }

    public Response handle(Request request) {
        List<String> path = request.path();
        if (path.equals(List.of("stats")) && request.method().equals("GET")) {
            AuthUser user = requireUser(request, false);
            return ApiSupport.ok(services.reports().statistics(user));
        }
        if (path.equals(List.of("audit")) && request.method().equals("GET")) {
            AuthUser user = requireUser(request, false);
            requireRole(user, "admin", "ceo");
            int limit = Math.min(300, Math.max(1, ApiSupport.integerQuery(request, "limit", 100)));
            return ApiSupport.ok(services.reports().audit(limit));
        }
        throw new ApiException(404, "Маршрут не найден");
    }
}
