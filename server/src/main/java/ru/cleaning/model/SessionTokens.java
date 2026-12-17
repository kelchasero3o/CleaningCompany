package ru.cleaning.model;

public record SessionTokens(String sessionToken, String csrfToken, long maxAgeSeconds) {}
