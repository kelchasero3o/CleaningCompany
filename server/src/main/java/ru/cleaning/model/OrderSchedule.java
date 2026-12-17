package ru.cleaning.model;

import java.time.Instant;

public record OrderSchedule(Instant scheduledAt, int durationMinutes, String status) {}
