package ru.cleaning.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.cleaning.config.AppConfig;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;

public final class ApiServer implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(ApiServer.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_BODY_BYTES = 1_048_576;

    private final HttpServer server;
    private final ApiController controller;

    public ApiServer(AppConfig config, ApiController controller) throws IOException {
        this.controller = controller;
        this.server = HttpServer.create(
                new InetSocketAddress(config.serverHost(), config.serverPort()), 128);
        this.server.createContext("/api", this::handle);
        this.server.setExecutor(Executors.newFixedThreadPool(Math.max(8, config.dbPoolSize() + 4)));
    }

    public void start() {
        server.start();
    }

    private void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getRawPath();
        addSecurityHeaders(exchange);
        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return;
        }

        Request request = null;
        try {
            request = parseRequest(exchange);
            Response response = controller.handle(request);
            send(exchange, response);
        } catch (ApiException e) {
            if (request != null && e.status() >= 500) controller.recordServerError(request, e.getClass().getSimpleName());
            send(exchange, new Response(e.status(), Map.of("error", e.getMessage()), List.of()));
        } catch (Exception e) {
            LOG.error("Unhandled API error for {} {}", exchange.getRequestMethod(), path, e);
            if (request != null) controller.recordServerError(request, e.getClass().getSimpleName());
            send(exchange, new Response(500, Map.of("error", "Внутренняя ошибка сервера"), List.of()));
        }
    }

    private Request parseRequest(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod().toUpperCase();
        String rawPath = exchange.getRequestURI().getRawPath();
        if (!rawPath.startsWith("/api")) throw new ApiException(404, "Маршрут не найден");

        String pathWithoutPrefix = rawPath.substring(4);
        List<String> segments = new ArrayList<>();
        for (String part : pathWithoutPrefix.split("/")) {
            if (!part.isBlank()) segments.add(decode(part));
        }

        Map<String, String> query = new LinkedHashMap<>();
        String rawQuery = exchange.getRequestURI().getRawQuery();
        if (rawQuery != null && !rawQuery.isBlank()) {
            for (String pair : rawQuery.split("&")) {
                String[] parts = pair.split("=", 2);
                query.put(decode(parts[0]), parts.length == 2 ? decode(parts[1]) : "");
            }
        }

        Map<String, String> headers = new LinkedHashMap<>();
        exchange.getRequestHeaders().forEach((key, values) -> {
            if (!values.isEmpty()) headers.put(key.toLowerCase(), values.get(0));
        });

        byte[] bodyBytes = exchange.getRequestBody().readNBytes(MAX_BODY_BYTES + 1);
        if (bodyBytes.length > MAX_BODY_BYTES) throw new ApiException(413, "Тело запроса слишком большое");
        Map<String, Object> body = Map.of();
        if (bodyBytes.length > 0) {
            String contentType = headers.getOrDefault("content-type", "");
            if (!contentType.toLowerCase().startsWith("application/json")) {
                throw new ApiException(415, "Ожидается Content-Type: application/json");
            }
            try {
                body = JSON.readValue(bodyBytes, new TypeReference<>() {});
                if (body == null) body = Map.of();
            } catch (Exception e) {
                throw new ApiException(400, "Некорректный JSON");
            }
        }

        Map<String, String> cookies = new LinkedHashMap<>();
        String cookieHeader = headers.getOrDefault("cookie", "");
        for (String item : cookieHeader.split(";")) {
            int equals = item.indexOf('=');
            if (equals > 0) cookies.put(item.substring(0, equals).trim(), item.substring(equals + 1).trim());
        }

        String remoteAddress = headers.getOrDefault(
                "x-real-ip", exchange.getRemoteAddress().getAddress().getHostAddress());
        return new Request(method, List.copyOf(segments), query, headers, cookies, body, remoteAddress);
    }

    private String decode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    private void addSecurityHeaders(HttpExchange exchange) {
        var headers = exchange.getResponseHeaders();
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Referrer-Policy", "same-origin");
        headers.set("Cache-Control", "no-store");
        headers.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        headers.set("Cross-Origin-Resource-Policy", "same-origin");
    }

    private void send(HttpExchange exchange, Response response) throws IOException {
        for (String cookie : response.cookies()) {
            exchange.getResponseHeaders().add("Set-Cookie", cookie);
        }
        byte[] bytes = JSON.writeValueAsBytes(response.body());
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(response.status(), bytes.length);
        try (var output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    @Override
    public void close() {
        server.stop(2);
    }

    public record Request(
            String method,
            List<String> path,
            Map<String, String> query,
            Map<String, String> headers,
            Map<String, String> cookies,
            Map<String, Object> body,
            String remoteAddress) {}

    public record Response(int status, Object body, List<String> cookies) {
        public Response(int status, Object body) {
            this(status, body, List.of());
        }
    }
}
