package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.service.ApplicationServices;

import java.util.List;
import java.util.Map;

public final class ApiController {
    private final ApplicationServices services;
    private final AuthController authController;
    private final RoleRequestController roleRequestController;
    private final ClientController clientController;
    private final OrderController orderController;
    private final InventoryController inventoryController;
    private final UserController userController;
    private final ReportController reportController;

    public ApiController(ApplicationServices services) {
        this.services = services;
        this.authController = new AuthController(services);
        this.roleRequestController = new RoleRequestController(services);
        this.clientController = new ClientController(services);
        this.orderController = new OrderController(services);
        this.inventoryController = new InventoryController(services);
        this.userController = new UserController(services);
        this.reportController = new ReportController(services);
    }

    public Response handle(Request request) {
        List<String> path = request.path();
        if (path.isEmpty()) throw new ApiException(404, "Маршрут не найден");

        if (path.equals(List.of("health")) && request.method().equals("GET")) {
            return ApiSupport.ok(Map.of("status", "ok"));
        }
        return switch (path.get(0)) {
            case "auth" -> authController.handle(request);
            case "role-requests" -> roleRequestController.handle(request);
            case "clients", "cleaners" -> clientController.handle(request);
            case "orders" -> orderController.handle(request);
            case "inventory" -> inventoryController.handle(request);
            case "users" -> userController.handle(request);
            case "stats", "audit" -> reportController.handle(request);
            default -> throw new ApiException(404, "Маршрут не найден");
        };
    }

    public void recordServerError(Request request, String errorType) {
        services.audit().recordServerError(errorType, request.remoteAddress());
    }
}
