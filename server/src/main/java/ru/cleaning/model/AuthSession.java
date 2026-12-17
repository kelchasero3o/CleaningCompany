package ru.cleaning.model;

public record AuthSession(AuthUser user, SessionTokens tokens) {}
