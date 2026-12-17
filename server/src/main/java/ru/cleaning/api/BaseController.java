package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.model.AuthUser;
import ru.cleaning.service.ApplicationServices;

abstract class BaseController {
    protected final ApplicationServices services;

    protected BaseController(ApplicationServices services) {
        this.services = services;
    }

    protected AuthUser requireUser(Request request, boolean allowForcedPasswordChange) {
        return services.auth().authenticate(request.cookies().get("CLEANING_SESSION"), allowForcedPasswordChange);
    }

    protected void validateMutation(Request request, AuthUser user) {
        services.auth().validateMutation(
                request.cookies().getOrDefault("CLEANING_SESSION", ""),
                request.headers().getOrDefault("x-csrf-token", ""),
                request.cookies().getOrDefault("CSRF-TOKEN", ""),
                user);
    }

    protected static void requireRole(AuthUser user, String... roles) {
        for (String role : roles) {
            if (user.role().equals(role)) return;
        }
        throw new ApiException(403, "Недостаточно прав для выполнения операции");
    }
}
