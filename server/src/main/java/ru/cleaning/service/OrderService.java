package ru.cleaning.service;

import ru.cleaning.api.ApiException;
import ru.cleaning.common.SecurityUtils;
import ru.cleaning.common.Validation;
import ru.cleaning.config.AppConfig;
import ru.cleaning.db.Database;
import ru.cleaning.model.AuthUser;
import ru.cleaning.model.OrderConsumptionInfo;
import ru.cleaning.model.OrderSchedule;
import ru.cleaning.repository.ClientRepository;
import ru.cleaning.repository.InventoryRepository;
import ru.cleaning.repository.OrderRepository;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class OrderService {
    public static final Set<String> SERVICE_TYPES = Set.of("standard", "deep", "after_repair");
    public static final Set<String> ORDER_STATUSES =
            Set.of("new", "assigned", "on_the_way", "in_progress", "completed", "cancelled");

    private final Database database;
    private final OrderRepository orderRepository;
    private final ClientRepository clientRepository;
    private final InventoryRepository inventoryRepository;
    private final AuditService auditService;
    private final AppConfig config;

    public OrderService(Database database, OrderRepository orderRepository, ClientRepository clientRepository,
                        InventoryRepository inventoryRepository, AuditService auditService, AppConfig config) {
        this.database = database;
        this.orderRepository = orderRepository;
        this.clientRepository = clientRepository;
        this.inventoryRepository = inventoryRepository;
        this.auditService = auditService;
        this.config = config;
    }

    public List<Map<String, Object>> list(AuthUser user, String status, String scope) {
        String statusFilter = status == null || status.isBlank() ? null : status;
        if (statusFilter != null && !ORDER_STATUSES.contains(statusFilter)) {
            throw new ApiException(400, "Некорректный статус заказа");
        }
        String resolvedScope = scope == null ? (user.role().equals("cleaner") ? "week" : "all") : scope;
        if (!Set.of("today", "week", "all").contains(resolvedScope)) {
            throw new ApiException(400, "Некорректный период");
        }
        Long cleanerId = user.role().equals("cleaner") ? user.id() : null;
        return database.withConnection(connection ->
                orderRepository.list(connection, cleanerId, statusFilter, resolvedScope));
    }

    public Map<String, Object> getOrder(long id) {
        Map<String, Object> order = database.withConnection(connection -> orderRepository.findById(connection, id));
        if (order == null) throw new ApiException(404, "Заказ не найден");
        return order;
    }

    public Map<String, Object> getAccessibleOrder(long id, AuthUser user) {
        Map<String, Object> order = getOrder(id);
        requireOrderAccess(user, order);
        return order;
    }

    public List<Map<String, Object>> notes(long orderId, AuthUser user) {
        getAccessibleOrder(orderId, user);
        return database.withConnection(connection -> orderRepository.listNotes(connection, orderId));
    }

    public long addNote(long orderId, AuthUser author, String rawContent, String ip) {
        Map<String, Object> order = getAccessibleOrder(orderId, author);
        if (!"completed".equals(order.get("status"))) {
            throw new ApiException(409, "Примечания можно добавлять после завершения уборки");
        }
        String kind;
        if (author.role().equals("cleaner")) {
            kind = "cleaner_report";
        } else {
            if (!Set.of("manager", "admin", "ceo").contains(author.role())) {
                throw new ApiException(403, "Недостаточно прав для выполнения операции");
            }
            kind = "quality_review";
        }
        String content = Validation.requireText(rawContent, "content", 2, 3000);
        long id = database.withConnection(connection ->
                orderRepository.insertNote(connection, orderId, author.id(), kind, content));
        auditService.record(author.id(), "order_note_added", "order", orderId, ip, kind);
        return id;
    }

    public CreatedOrder create(long clientId, String serviceType, Instant scheduledAt, long durationValue,
                               BigDecimal area, String specialRequests, BigDecimal requestedPrice,
                               Long cleanerId, String address, AuthUser actor, String ip) {
        if (!SERVICE_TYPES.contains(serviceType)) {
            throw new ApiException(400, "Некорректное значение поля «serviceType»");
        }
        if (durationValue < 30 || durationValue > 1440) {
            throw new ApiException(400, "Длительность должна быть от 30 до 1440 минут");
        }
        int duration = (int) durationValue;
        if (area.signum() <= 0 || area.compareTo(new BigDecimal("100000")) > 0) {
            throw new ApiException(400, "Площадь должна быть больше 0 и не превышать 100000 м²");
        }
        BigDecimal price = requestedPrice != null
                ? requestedPrice
                : area.multiply(BigDecimal.valueOf(config.pricePerSquareMeter(serviceType)))
                .setScale(2, RoundingMode.HALF_UP);
        if (price.signum() < 0 || price.compareTo(new BigDecimal("100000000")) > 0) {
            throw new ApiException(400, "Некорректная оценочная стоимость");
        }

        long id = database.inTransaction(connection -> {
            String clientAddress = clientRepository.findActiveAddress(connection, clientId);
            if (clientAddress == null) throw new ApiException(404, "Клиент не найден или архивирован");
            if (cleanerId != null) {
                lockActiveCleaner(connection, cleanerId);
                ensureNoScheduleConflict(connection, cleanerId, scheduledAt, duration, null);
            }
            return orderRepository.insert(connection, clientId, cleanerId, actor.id(), serviceType,
                    scheduledAt, duration, area, address.isBlank() ? clientAddress : address,
                    Validation.blankToNull(specialRequests), price, cleanerId == null ? "new" : "assigned");
        });
        auditService.record(actor.id(), "order_created", "order", id, ip, serviceType);
        return new CreatedOrder(id, price);
    }

    public void assign(long orderId, long cleanerId, AuthUser actor, String ip) {
        database.inTransaction(connection -> {
            lockActiveCleaner(connection, cleanerId);
            OrderSchedule order = orderRepository.lockSchedule(connection, orderId);
            if (order == null) throw new ApiException(404, "Заказ не найден");
            if (!Set.of("new", "assigned").contains(order.status())) {
                throw new ApiException(409, "Исполнителя можно менять только у нового или ещё не начатого заказа");
            }
            ensureNoScheduleConflict(connection, cleanerId, order.scheduledAt(), order.durationMinutes(), orderId);
            orderRepository.assign(connection, orderId, cleanerId);
            return null;
        });
        auditService.record(actor.id(), "order_assigned", "order", orderId, ip, "cleaner=" + cleanerId);
    }

    public void updateStatus(long orderId, String next, AuthUser actor, String ip) {
        if (!ORDER_STATUSES.contains(next)) {
            throw new ApiException(400, "Некорректное значение поля «status»");
        }
        Map<String, Object> order = getAccessibleOrder(orderId, actor);
        String current = (String) order.get("status");
        if (actor.role().equals("cleaner")) {
            String allowed = switch (current) {
                case "assigned" -> "on_the_way";
                case "on_the_way" -> "in_progress";
                case "in_progress" -> "completed";
                default -> "";
            };
            if (!next.equals(allowed)) throw new ApiException(409, "Недопустимый переход статуса заказа");
        } else {
            if (Set.of("completed", "cancelled").contains(current)) {
                throw new ApiException(409, "Закрытый заказ нельзя повторно открыть");
            }
            if (next.equals("assigned") && order.get("cleanerId") == null) {
                throw new ApiException(409, "Сначала назначьте клинера");
            }
        }
        Long cleanerFilter = actor.role().equals("cleaner") ? actor.id() : null;
        int changed = database.withConnection(connection ->
                orderRepository.updateStatus(connection, orderId, next, current, cleanerFilter));
        if (changed == 0) throw new ApiException(409, "Заказ уже изменён другим пользователем");
        auditService.record(actor.id(), "order_status_changed", "order", orderId, ip, current + " -> " + next);
    }

    public void reportConsumption(long orderId, Object rawItems, AuthUser actor, String ip) {
        if (!(rawItems instanceof List<?> items) || items.isEmpty() || items.size() > 50) {
            throw new ApiException(400, "Укажите от 1 до 50 позиций расходников");
        }
        List<ConsumedItem> consumed = database.inTransaction(connection -> {
            OrderConsumptionInfo info = orderRepository.lockForConsumption(connection, orderId);
            if (info == null) throw new ApiException(404, "Заказ не найден");
            if (actor.role().equals("cleaner")
                    && (info.cleanerId() == null || info.cleanerId() != actor.id())) {
                throw new ApiException(404, "Заказ не найден");
            }
            if (!Set.of("assigned", "on_the_way", "in_progress", "completed").contains(info.status())) {
                throw new ApiException(409, "Расходники можно списывать только по назначенному заказу");
            }
            List<ConsumedItem> result = new ArrayList<>();
            for (Object raw : items) {
                if (!(raw instanceof Map<?, ?> item)) {
                    throw new ApiException(400, "Некорректная позиция расходника");
                }
                long itemId = Validation.asLong(item.get("itemId"), "ID расходника");
                BigDecimal quantity = Validation.decimal(item.get("quantity"), "Количество");
                if (quantity.signum() <= 0 || quantity.compareTo(new BigDecimal("100000")) > 0) {
                    throw new ApiException(400, "Количество расходника должно быть больше 0");
                }
                String itemName = inventoryRepository.consume(connection, itemId, quantity);
                if (itemName == null) {
                    throw new ApiException(409, "Расходника нет в наличии или позиция не найдена");
                }
                inventoryRepository.insertMovement(connection, itemId, actor.id(), orderId,
                        quantity.negate(), "Расход по заказу #" + orderId);
                result.add(new ConsumedItem(itemName, quantity));
            }
            return result;
        });
        for (ConsumedItem item : consumed) {
            auditService.record(actor.id(), "inventory_consumed", "order", orderId, ip,
                    SecurityUtils.safeText(item.name(), 100) + ": " + item.quantity());
        }
    }

    private void requireOrderAccess(AuthUser user, Map<String, Object> order) {
        if (user.role().equals("cleaner")) {
            Object cleanerId = order.get("cleanerId");
            if (!(cleanerId instanceof Number number) || number.longValue() != user.id()) {
                throw new ApiException(404, "Заказ не найден");
            }
        }
    }

    private void lockActiveCleaner(java.sql.Connection connection, long cleanerId) throws java.sql.SQLException {
        if (!orderRepository.lockActiveCleaner(connection, cleanerId)) {
            throw new ApiException(400, "Исполнитель не найден или неактивен");
        }
    }

    private void ensureNoScheduleConflict(java.sql.Connection connection, long cleanerId, Instant scheduledAt,
                                          int duration, Long excludedOrderId) throws java.sql.SQLException {
        if (orderRepository.hasScheduleConflict(connection, cleanerId, scheduledAt, duration, excludedOrderId)) {
            throw new ApiException(409, "У клинера уже есть заказ на это время");
        }
    }

    public record CreatedOrder(long id, BigDecimal estimatedPrice) {}
    private record ConsumedItem(String name, BigDecimal quantity) {}
}
