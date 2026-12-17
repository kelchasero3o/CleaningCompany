package ru.cleaning.model;

import java.util.LinkedHashMap;
import java.util.Map;

public record AuthUser(
        long id,
        String username,
        String fullName,
        String role,
        boolean mustChangePassword,
        String requestedRole,
        String roleRequestStatus) {

    public Map<String, Object> toMap() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("id", id);
        result.put("username", username);
        result.put("fullName", fullName);
        result.put("role", role);
        result.put("mustChangePassword", mustChangePassword);
        result.put("requestedRole", requestedRole);
        result.put("roleRequestStatus", roleRequestStatus);
        return result;
    }
}
