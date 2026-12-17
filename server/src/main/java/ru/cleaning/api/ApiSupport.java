package ru.cleaning.api;

import ru.cleaning.api.ApiServer.Request;
import ru.cleaning.api.ApiServer.Response;
import ru.cleaning.config.AppConfig;
import ru.cleaning.model.SessionTokens;
import ru.cleaning.service.AuthService;

import java.util.List;
import java.util.Map;

final class ApiSupport {
    private ApiSupport() {}

    static Response ok(Object body) {
        return new Response(200, body);
    }

    static int integerQuery(Request request, String key, int fallback) {
        try {
            return Integer.parseInt(request.query().getOrDefault(key, Integer.toString(fallback)));
        } catch (NumberFormatException e) {
            throw new ApiException(400, "Некорректный параметр " + key);
        }
    }

    static long pathId(String value) {
        try {
            long id = Long.parseLong(value);
            if (id < 1) throw new NumberFormatException();
            return id;
        } catch (NumberFormatException e) {
            throw new ApiException(400, "Некорректный идентификатор");
        }
    }

    static void validateSameOrigin(AuthService authService, Request request) {
        authService.validateSameOrigin(
                request.headers().get("origin"),
                request.headers().get("x-forwarded-host"),
                request.headers().get("host"));
    }

    static List<String> issueCookies(AppConfig config, SessionTokens tokens) {
        return List.of(
                sessionCookie(config, "CLEANING_SESSION", tokens.sessionToken(), tokens.maxAgeSeconds(), true),
                sessionCookie(config, "CSRF-TOKEN", tokens.csrfToken(), tokens.maxAgeSeconds(), false));
    }

    static List<String> clearCookies(AppConfig config) {
        String flags = "; Path=/; Max-Age=0; SameSite=Strict" + (config.cookieSecure() ? "; Secure" : "");
        return List.of("CLEANING_SESSION=; HttpOnly" + flags, "CSRF-TOKEN=" + flags);
    }

    private static String sessionCookie(AppConfig config, String name, String value, long maxAge,
                                        boolean httpOnly) {
        StringBuilder cookie = new StringBuilder(name).append('=').append(value)
                .append("; Path=/; Max-Age=").append(maxAge).append("; SameSite=Strict");
        if (httpOnly) cookie.append("; HttpOnly");
        if (config.cookieSecure()) cookie.append("; Secure");
        return cookie.toString();
    }
}
