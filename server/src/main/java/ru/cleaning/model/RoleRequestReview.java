package ru.cleaning.model;

public record RoleRequestReview(long userId, String requestedRole, String status, boolean userActive) {}
