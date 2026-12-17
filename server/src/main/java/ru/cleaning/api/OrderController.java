package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.common.Validation;
import ru.cleaning.model.AuthUser;
import ru.cleaning.service.ApplicationServices;
import ru.cleaning.service.OrderService;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class OrderController extends BaseController {
    public OrderController(ApplicationServices services) {
        super(services);
    }

    public Response handle(Request request) {
        AuthUser user = requireUser(request, false);
        List<String> path = request.path();
        Map<String, Object> body = request.body();

        if (path.size() == 1 && request.method().equals("GET")) {
            return ApiSupport.ok(services.orders().list(user,
                    request.query().get("status"), request.query().get("scope")));
        }
        if (path.size() == 1 && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            long clientId = Validation.requiredLong(body, "clientId");
            String serviceType = Validation.enumValue(body, "serviceType", OrderService.SERVICE_TYPES, null);
            Instant scheduledAt = Validation.parseInstant(
                    Validation.requiredString(body, "scheduledAt", 10, 50));
            long durationValue = Validation.requiredLong(body, "durationMinutes");
            BigDecimal area = Validation.decimal(body.get("areaSqm"), "Площадь");
            String special = Validation.optionalString(body, "specialRequests", 2000);
            BigDecimal requestedPrice = body.containsKey("estimatedPrice")
                    ? Validation.decimal(body.get("estimatedPrice"), "Стоимость")
                    : null;
            Long cleanerId = Validation.nullableLong(body.get("cleanerId"), "Исполнитель");
            String address = Validation.optionalString(body, "address", 300);
            OrderService.CreatedOrder created = services.orders().create(clientId, serviceType, scheduledAt,
                    durationValue, area, special, requestedPrice, cleanerId, address, user, request.remoteAddress());
            return new Response(201, Map.of("id", created.id(), "estimatedPrice", created.estimatedPrice()));
        }
        if (path.size() == 2 && request.method().equals("GET")) {
            long id = ApiSupport.pathId(path.get(1));
            return ApiSupport.ok(services.orders().getAccessibleOrder(id, user));
        }
        if (path.size() == 3 && path.get(2).equals("notes") && request.method().equals("GET")) {
            long orderId = ApiSupport.pathId(path.get(1));
            return ApiSupport.ok(services.orders().notes(orderId, user));
        }
        if (path.size() == 3 && path.get(2).equals("notes") && request.method().equals("POST")) {
            validateMutation(request, user);
            long orderId = ApiSupport.pathId(path.get(1));
            long noteId = services.orders().addNote(orderId, user,
                    Validation.rawString(body.get("content")), request.remoteAddress());
            return new Response(201, Map.of("id", noteId));
        }
        if (path.size() == 3 && path.get(2).equals("assign") && request.method().equals("POST")) {
            requireRole(user, "manager", "admin", "ceo");
            validateMutation(request, user);
            long cleanerId = Validation.requiredLong(body, "cleanerId");
            services.orders().assign(ApiSupport.pathId(path.get(1)), cleanerId, user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("status") && request.method().equals("PATCH")) {
            validateMutation(request, user);
            String next = Validation.enumValue(body, "status", OrderService.ORDER_STATUSES, null);
            services.orders().updateStatus(ApiSupport.pathId(path.get(1)), next, user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        if (path.size() == 3 && path.get(2).equals("consumption") && request.method().equals("POST")) {
            validateMutation(request, user);
            services.orders().reportConsumption(ApiSupport.pathId(path.get(1)), body.get("items"),
                    user, request.remoteAddress());
            return ApiSupport.ok(Map.of("ok", true));
        }
        throw new ApiException(404, "Маршрут не найден");
    }
}
