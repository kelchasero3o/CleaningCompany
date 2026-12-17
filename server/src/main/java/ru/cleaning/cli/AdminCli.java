package ru.cleaning.cli;

import ru.cleaning.api.ApiException;
import ru.cleaning.service.ApplicationServices;

import java.io.PrintStream;
import java.util.List;
import java.util.Map;

public final class AdminCli {
    private final ApplicationServices services;

    public AdminCli(ApplicationServices services) {
        this.services = services;
    }

    public int run(String[] args) {
        return run(args, System.out, System.err);
    }

    public int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0) {
            printUsage(err);
            return 1;
        }
        String command = args[0].toLowerCase();
        try {
            switch (command) {
                case "help", "--help", "-h" -> {
                    printUsage(out);
                    return 0;
                }
                case "list-users" -> {
                    if (args.length != 1) {
                        throw new ApiException(400, "Команда list-users не принимает аргументов");
                    }
                    listUsers(out);
                    return 0;
                }
                case "block" -> {
                    String username = requireUsername(args, "block");
                    services.users().setActiveByUsername(username, false, "cli");
                    out.printf("Пользователь %s заблокирован, активные сессии отозваны.%n", username);
                    return 0;
                }
                case "unblock" -> {
                    String username = requireUsername(args, "unblock");
                    services.users().setActiveByUsername(username, true, "cli");
                    out.printf("Пользователь %s разблокирован.%n", username);
                    return 0;
                }
                case "reset-password" -> {
                    String username = requireUsername(args, "reset-password");
                    String password = services.users().resetPasswordByUsername(username, "cli");
                    out.printf("Временный пароль для %s: %s%n", username, password);
                    out.println("Пользователь обязан сменить пароль при следующем входе; активные сессии отозваны.");
                    return 0;
                }
                case "stats" -> {
                    if (args.length != 1) {
                        throw new ApiException(400, "Команда stats не принимает аргументов");
                    }
                    printStats(out);
                    return 0;
                }
                case "audit" -> {
                    int limit = 20;
                    if (args.length > 2) {
                        throw new ApiException(400, "Использование: admin audit [limit]");
                    }
                    if (args.length == 2) {
                        try {
                            limit = Integer.parseInt(args[1]);
                        } catch (NumberFormatException e) {
                            throw new ApiException(400, "Лимит должен быть целым числом");
                        }
                    }
                    printAudit(out, limit);
                    return 0;
                }
                default -> {
                    err.printf("Неизвестная команда: %s%n", args[0]);
                    printUsage(err);
                    return 1;
                }
            }
        } catch (ApiException e) {
            err.printf("Ошибка: %s%n", e.getMessage());
            return 1;
        } catch (RuntimeException e) {
            err.printf("Ошибка выполнения команды: %s%n", e.getMessage());
            return 1;
        }
    }

    private String requireUsername(String[] args, String command) {
        if (args.length != 2 || args[1].isBlank()) {
            throw new ApiException(400, "Использование: admin " + command + " <username>");
        }
        return args[1];
    }

    private void listUsers(PrintStream out) {
        List<Map<String, Object>> users = services.users().list();
        out.printf("%-5s %-20s %-28s %-10s %-9s %-14s%n",
                "ID", "LOGIN", "FULL NAME", "ROLE", "ACTIVE", "MUST CHANGE");
        for (Map<String, Object> user : users) {
            out.printf("%-5s %-20s %-28s %-10s %-9s %-14s%n",
                    user.get("id"),
                    user.get("username"),
                    user.get("fullName"),
                    user.get("role"),
                    user.get("active"),
                    user.get("mustChangePassword"));
        }
    }

    private void printStats(PrintStream out) {
        Map<String, Object> stats = services.reports().overview();
        out.println("Активных клиентов: " + stats.get("activeClients"));
        out.println("Активных клинеров: " + stats.get("activeCleaners"));
        out.println("Позиций с низким остатком: " + stats.get("lowStockItems"));
        out.println("Заказы по статусам:");
        Object byStatus = stats.get("ordersByStatus");
        if (byStatus instanceof List<?> rows) {
            for (Object raw : rows) {
                if (raw instanceof Map<?, ?> row) {
                    out.printf("  %s: %s%n", row.get("status"), row.get("count"));
                }
            }
        }
    }

    private void printAudit(PrintStream out, int limit) {
        List<Map<String, Object>> rows = services.reports().audit(limit);
        for (Map<String, Object> row : rows) {
            String actor = row.get("actorUsername") == null ? "-" : String.valueOf(row.get("actorUsername"));
            String entity = row.get("entityType") == null ? "-" : String.valueOf(row.get("entityType"));
            String entityId = row.get("entityId") == null ? "-" : String.valueOf(row.get("entityId"));
            out.printf("%s | %s | %s | %s#%s | %s | %s%n",
                    row.get("createdAt"),
                    actor,
                    row.get("action"),
                    entity,
                    entityId,
                    row.get("ipAddress"),
                    row.get("details") == null ? "" : row.get("details"));
        }
    }

    private void printUsage(PrintStream out) {
        out.println("Консольное администрирование CuperCleaner");
        out.println("Использование: java -jar app.jar admin <команда> [аргументы]");
        out.println();
        out.println("Команды:");
        out.println("  help                         Показать эту справку");
        out.println("  list-users                   Список пользователей");
        out.println("  block <username>             Заблокировать пользователя и отозвать сессии");
        out.println("  unblock <username>           Разблокировать пользователя");
        out.println("  reset-password <username>    Сбросить пароль на случайный временный");
        out.println("  stats                        Сводная статистика");
        out.println("  audit [limit]                Последние события аудита (по умолчанию 20)");
        out.println();
        out.println("В Docker: docker compose exec api java -jar /app/app.jar admin <команда>");
    }
}
