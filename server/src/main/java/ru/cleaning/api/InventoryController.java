package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.common.Validation;
import ru.cleaning.model.AuthUser;
import ru.cleaning.service.ApplicationServices;
import ru.cleaning.service.InventoryService;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

public final class InventoryController extends BaseController {
    public InventoryController(ApplicationServices services) {
        super(services);
    }

    public Response handle(Request request) {
        AuthUser user = requireUser(request, false);
        requireRole(user, "manager", "admin", "ceo", "cleaner");
        List<String> path = request.path();
        Map<String, Object> body = request.body();

        if (path.size() == 2 && path.get(1).equals("analytics") && request.method().equals("GET")) {
            String anchor = request.query().containsKey("anchor") ? request.query().get("anchor") : null;
            return ApiSupport.ok(services.inventory().analytics(
                    request.query().get("period"), anchor, request.query().get("itemIds")));
        }
        if (path.size() == 1 && request.method().equals("GET")) {
            return ApiSupport.ok(services.inventory().list());
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            String name = Validation.requiredString(body, "name", 1, 160);
            String category = Validation.enumValue(body, "category",
                    InventoryService.CATEGORIES, "chemical");
            String unit = Validation.requiredString(body, "unit", 1, 30);
            BigDecimal quantity = Validation.nonNegativeDecimal(
                    body.getOrDefault("quantity", 0), "Остаток");
            BigDecimal min = Validation.nonNegativeDecimal(
                    body.getOrDefault("minQuantity", 0), "Минимальный остаток");
            long id = services.inventory().create(name, category, unit, quantity, min,
                    user, request.remoteAddress());
            return new Response(201, Map.of("id", id));
        }
        if (path.size() == 2 && request.method().equals("PUT")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            long id = ApiSupport.pathId(path.get(1));
            String name = Validation.requiredString(body, "name", 1, 160);
            String category = Validation.enumValue(body, "category", InventoryService.CATEGORIES, null);
            String unit = Validation.requiredString(body, "unit", 1, 30);
            BigDecimal min = Validation.nonNegativeDecimal(body.get("minQuantity"), "Минимальный остаток");
            services.inventory().update(id, name, category, unit, min, user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("adjust") && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            long id = ApiSupport.pathId(path.get(1));
            BigDecimal delta = Validation.decimal(body.get("delta"), "Изменение остатка");
            String reason = Validation.requiredString(body, "reason", 2, 500);
            services.inventory().adjust(id, delta, reason, user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        if (path.size() == 2 && path.get(1).equals("movements") && request.method().equals("GET")) {
            requireRole(user, "manager", "admin", "ceo");
            int limit = Math.min(200, Math.max(1, ApiSupport.integerQuery(request, "limit", 100)));
            return ApiSupport.ok(services.inventory().movements(limit));
        }
        throw new ApiException(404, "Маршрут не найден");
    }
}
