package ru.cleaning.model;

public record UserAccount(
        long id,
        String username,
        String fullName,
        String passwordHash,
        String role,
        boolean active,
        boolean mustChangePassword,
        String requestedRole,
        String roleRequestStatus) {

    public AuthUser toAuthUser() {
        return new AuthUser(id, username, fullName, role, mustChangePassword, requestedRole, roleRequestStatus);
    }
}
