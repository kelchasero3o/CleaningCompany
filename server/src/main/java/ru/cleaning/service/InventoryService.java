package ru.cleaning.service;

import ru.cleaning.api.ApiException;
import ru.cleaning.common.SecurityUtils;
import ru.cleaning.common.Validation;
import ru.cleaning.config.AppConfig;
import ru.cleaning.db.Database;
import ru.cleaning.model.AuthUser;
import ru.cleaning.repository.InventoryRepository;

import java.math.BigDecimal;
import java.time.DayOfWeek;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.temporal.TemporalAdjusters;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class InventoryService {
    public static final Set<String> CATEGORIES = Set.of("chemical", "equipment", "other");

    private final Database database;
    private final InventoryRepository inventoryRepository;
    private final AuditService auditService;
    private final AppConfig config;

    public InventoryService(Database database, InventoryRepository inventoryRepository,
                            AuditService auditService, AppConfig config) {
        this.database = database;
        this.inventoryRepository = inventoryRepository;
        this.auditService = auditService;
        this.config = config;
    }

    public List<Map<String, Object>> list() {
        return database.withConnection(inventoryRepository::listItems);
    }

    public long create(String name, String category, String unit, BigDecimal quantity, BigDecimal minQuantity,
                       AuthUser actor, String ip) {
        long id = database.inTransaction(connection -> {
            long itemId = inventoryRepository.insertItem(connection, name, category, unit, quantity, minQuantity);
            if (quantity.signum() > 0) {
                inventoryRepository.insertMovement(connection, itemId, actor.id(), null, quantity, "Начальный остаток");
            }
            return itemId;
        });
        auditService.record(actor.id(), "inventory_item_created", "inventory_item", id, ip, name);
        return id;
    }

    public void update(long id, String name, String category, String unit, BigDecimal minQuantity,
                       AuthUser actor, String ip) {
        int changed = database.withConnection(connection ->
                inventoryRepository.updateItem(connection, id, name, category, unit, minQuantity));
        if (changed == 0) throw new ApiException(404, "Позиция не найдена");
        auditService.record(actor.id(), "inventory_item_updated", "inventory_item", id, ip, name);
    }

    public void adjust(long itemId, BigDecimal delta, String reason, AuthUser actor, String ip) {
        if (delta.signum() == 0 || delta.abs().compareTo(new BigDecimal("100000")) > 0) {
            throw new ApiException(400, "Изменение должно быть ненулевым и не превышать 100000");
        }
        String itemName = database.inTransaction(connection -> {
            String found = inventoryRepository.adjust(connection, itemId, delta);
            if (found == null) {
                throw new ApiException(409, "Недостаточный остаток или позиция не найдена");
            }
            inventoryRepository.insertMovement(connection, itemId, actor.id(), null, delta, reason);
            return found;
        });
        auditService.record(actor.id(), "inventory_adjusted", "inventory_item", itemId, ip,
                SecurityUtils.safeText(itemName, 100) + ": " + delta);
    }

    public List<Map<String, Object>> movements(int limit) {
        int safeLimit = Math.min(200, Math.max(1, limit));
        return database.withConnection(connection -> inventoryRepository.listMovements(connection, safeLimit));
    }

    public Map<String, Object> analytics(String period, String anchorRaw, String itemIdsRaw) {
        String safePeriod = period == null ? "week" : period;
        if (!Set.of("day", "week", "month", "year").contains(safePeriod)) {
            throw new ApiException(400, "Период должен быть day, week, month или year");
        }
        ZoneId zone = ZoneId.of(config.timezone());
        LocalDate anchor;
        try {
            anchor = anchorRaw == null
                    ? LocalDate.now(zone)
                    : LocalDate.parse(anchorRaw);
        } catch (RuntimeException e) {
            throw new ApiException(400, "Дата периода должна быть в формате YYYY-MM-DD");
        }
        ZonedDateTime start;
        ZonedDateTime end;
        String bucket;
        switch (safePeriod) {
            case "day" -> {
                start = anchor.atStartOfDay(zone);
                end = start.plusDays(1);
                bucket = "hour";
            }
            case "week" -> {
                start = anchor.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY)).atStartOfDay(zone);
                end = start.plusWeeks(1);
                bucket = "day";
            }
            case "month" -> {
                start = anchor.withDayOfMonth(1).atStartOfDay(zone);
                end = start.plusMonths(1);
                bucket = "day";
            }
            case "year" -> {
                start = anchor.withDayOfYear(1).atStartOfDay(zone);
                end = start.plusYears(1);
                bucket = "month";
            }
            default -> throw new ApiException(400, "Некорректный период");
        }
        List<Long> itemIds = parseItemIds(itemIdsRaw);
        List<Map<String, Object>> rows = database.withConnection(connection ->
                inventoryRepository.analytics(connection, bucket, start.toInstant(), end.toInstant(), itemIds));
        return Validation.obj(
                "period", safePeriod,
                "anchor", anchor.toString(),
                "bucket", bucket,
                "start", start.toInstant().toString(),
                "end", end.toInstant().toString(),
                "rows", rows);
    }

    private List<Long> parseItemIds(String raw) {
        if (raw == null || raw.isBlank()) return List.of();
        String[] parts = raw.split(",");
        if (parts.length > 50) throw new ApiException(400, "Можно выбрать не более 50 позиций");
        LinkedHashSet<Long> ids = new LinkedHashSet<>();
        for (String part : parts) {
            try {
                long id = Long.parseLong(part.trim());
                if (id < 1) throw new NumberFormatException();
                ids.add(id);
            } catch (NumberFormatException e) {
                throw new ApiException(400, "Некорректный идентификатор");
            }
        }
        return List.copyOf(ids);
    }
}
