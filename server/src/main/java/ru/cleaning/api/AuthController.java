package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.common.Validation;
import ru.cleaning.model.AuthSession;
import ru.cleaning.model.AuthUser;
import ru.cleaning.service.AuthService;

import java.util.List;
import java.util.Locale;
import java.util.Map;

public final class AuthController extends BaseController {
    public AuthController(ru.cleaning.service.ApplicationServices services) {
        super(services);
    }

    public Response handle(Request request) {
        List<String> path = request.path();
        if (path.equals(List.of("auth", "register")) && request.method().equals("POST")) {
            ApiSupport.validateSameOrigin(services.auth(), request);
            Map<String, Object> body = request.body();
            String username = Validation.requiredString(body, "username", 3, 80)
                    .toLowerCase(Locale.ROOT);
            String fullName = Validation.requiredString(body, "fullName", 1, 160);
            String password = Validation.rawString(body.get("password"));
            String confirmPassword = Validation.rawString(body.get("confirmPassword"));
            String requestedRole = Validation.enumValue(body, "requestedRole",
                    AuthService.PUBLIC_ROLES, null);
            AuthSession session = services.auth().register(
                    username, fullName, password, confirmPassword, requestedRole, request.remoteAddress());
            return new Response(201, session.user().toMap(),
                    ApiSupport.issueCookies(services.config(), session.tokens()));
        }
        if (path.equals(List.of("auth", "login")) && request.method().equals("POST")) {
            ApiSupport.validateSameOrigin(services.auth(), request);
            Map<String, Object> body = request.body();
            String username = Validation.optionalString(body, "username", 80).toLowerCase(Locale.ROOT);
            String password = Validation.rawString(body.get("password"));
            AuthSession session = services.auth().login(username, password, request.remoteAddress());
            return new Response(200, session.user().toMap(),
                    ApiSupport.issueCookies(services.config(), session.tokens()));
        }
        if (path.equals(List.of("auth", "me")) && request.method().equals("GET")) {
            AuthUser user = requireUser(request, true);
            return ApiSupport.ok(user.toMap());
        }
        if (path.equals(List.of("auth", "logout")) && request.method().equals("POST")) {
            AuthUser user = requireUser(request, true);
            validateMutation(request, user);
            services.auth().logout(user,
                    request.cookies().getOrDefault("CLEANING_SESSION", ""),
                    request.remoteAddress());
            return new Response(200, Map.of("ok", true), ApiSupport.clearCookies(services.config()));
        }
        if (path.equals(List.of("auth", "change-password")) && request.method().equals("POST")) {
            AuthUser user = requireUser(request, true);
            validateMutation(request, user);
            Map<String, Object> body = request.body();
            services.auth().changePassword(user,
                    Validation.rawString(body.get("currentPassword")),
                    Validation.rawString(body.get("newPassword")),
                    Validation.rawString(body.get("confirmPassword")),
                    request.cookies().getOrDefault("CLEANING_SESSION", ""),
                    request.remoteAddress());
            return new Response(200, Map.of("ok", true), List.of());
        }
        if (path.equals(List.of("auth", "profile")) && request.method().equals("PATCH")) {
            AuthUser user = requireUser(request, false);
            validateMutation(request, user);
            String fullName = Validation.requiredString(request.body(), "fullName", 1, 160);
            services.auth().updateProfile(user, fullName, request.remoteAddress());
            return ApiSupport.ok(Map.of("fullName", fullName));
        }
        throw new ApiException(404, "Маршрут не найден");
    }
}
