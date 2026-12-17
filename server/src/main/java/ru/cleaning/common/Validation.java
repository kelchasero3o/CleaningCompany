package ru.cleaning.common;

import ru.cleaning.api.ApiException;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

public final class Validation {
    private Validation() {}

    public static String rawString(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    public static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    public static String requiredString(Map<String, Object> body, String key, int min, int max) {
        return requireText(rawString(body.get(key)), key, min, max);
    }

    public static String requireText(String rawValue, String key, int min, int max) {
        String value = rawValue == null ? "" : rawValue.trim();
        if (value.length() < min || value.length() > max) {
            throw new ApiException(400, "Поле «" + key + "» обязательно и должно содержать от "
                    + min + " до " + max + " символов");
        }
        return value;
    }

    public static String optionalString(Map<String, Object> body, String key, int max) {
        String value = rawString(body.get(key)).trim();
        if (value.length() > max) throw new ApiException(400, "Поле «" + key + "» слишком длинное");
        return value;
    }

    public static String enumValue(Map<String, Object> body, String key, Set<String> allowed, String fallback) {
        String value = optionalString(body, key, 100);
        if (value.isBlank()) value = fallback;
        if (value == null || !allowed.contains(value)) {
            throw new ApiException(400, "Некорректное значение поля «" + key + "»");
        }
        return value;
    }

    public static long requiredLong(Map<String, Object> body, String key) {
        return asLong(body.get(key), key);
    }

    public static Long nullableLong(Object value, String label) {
        if (value == null || String.valueOf(value).isBlank()) return null;
        return asLong(value, label);
    }

    public static long asLong(Object value, String label) {
        try {
            if (value instanceof Number number) return new BigDecimal(number.toString()).longValueExact();
            return Long.parseLong(String.valueOf(value));
        } catch (RuntimeException e) {
            throw new ApiException(400, "Поле «" + label + "» должно быть целым числом");
        }
    }

    public static BigDecimal decimal(Object value, String label) {
        try {
            if (value == null) throw new NumberFormatException();
            BigDecimal result = new BigDecimal(String.valueOf(value));
            if (result.scale() > 3 || result.precision() > 15) throw new NumberFormatException();
            return result;
        } catch (NumberFormatException e) {
            throw new ApiException(400, "Поле «" + label + "» должно быть корректным числом");
        }
    }

    public static BigDecimal nonNegativeDecimal(Object value, String label) {
        BigDecimal result = decimal(value, label);
        if (result.signum() < 0) throw new ApiException(400, "Поле «" + label + "» не может быть отрицательным");
        return result;
    }

    public static boolean booleanValue(Object value, String label) {
        if (value instanceof Boolean result) return result;
        throw new ApiException(400, "Поле «" + label + "» должно быть логическим");
    }

    public static Instant parseInstant(String value) {
        try {
            return Instant.parse(value);
        } catch (RuntimeException e) {
            throw new ApiException(400, "Дата заказа должна передаваться в ISO-8601 UTC");
        }
    }

    public static void validateEmail(String email) {
        if (!email.isBlank() && !email.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$")) {
            throw new ApiException(400, "Некорректный адрес электронной почты");
        }
    }

    public static void validateNewPassword(String password) {
        if (password.length() < 12 || password.length() > 128) {
            throw new ApiException(400, "Пароль должен содержать от 12 до 128 символов");
        }
    }

    public static Map<String, Object> obj(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) result.put(String.valueOf(pairs[i]), pairs[i + 1]);
        return result;
    }
}
