package ru.cleaning.common;

import org.junit.jupiter.api.Test;
import ru.cleaning.api.ApiException;

import java.math.BigDecimal;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ValidationTest {
    @Test
    void requiredStringTrimsAndValidatesBounds() {
        assertEquals("Анна", Validation.requiredString(Map.of("name", "  Анна  "), "name", 1, 10));
        ApiException error = assertThrows(ApiException.class,
                () -> Validation.requiredString(Map.of("name", "x"), "name", 2, 10));
        assertEquals(400, error.status());
    }

    @Test
    void enumValueUsesFallbackAndRejectsUnknownValues() {
        assertEquals("cleaner", Validation.enumValue(Map.of(), "role", Set.of("cleaner", "admin"), "cleaner"));
        assertThrows(ApiException.class,
                () -> Validation.enumValue(Map.of("role", "root"), "role", Set.of("cleaner", "admin"), null));
    }

    @Test
    void decimalRejectsExcessScaleAndNegativeWhereNonNegativeRequired() {
        assertEquals(new BigDecimal("12.5"), Validation.decimal("12.5", "Количество"));
        assertThrows(ApiException.class, () -> Validation.decimal("1.0001", "Количество"));
        assertThrows(ApiException.class, () -> Validation.nonNegativeDecimal(-1, "Остаток"));
    }

    @Test
    void passwordAndEmailValidation() {
        Validation.validateNewPassword("long-enough-password");
        assertThrows(ApiException.class, () -> Validation.validateNewPassword("short"));
        Validation.validateEmail("user@example.com");
        assertThrows(ApiException.class, () -> Validation.validateEmail("not-an-email"));
    }

    @Test
    void securityUtilsProducesStableHashesAndTruncatesText() {
        assertEquals(64, SecurityUtils.sha256("value").length());
        assertEquals(24, SecurityUtils.randomToken(18).length());
        assertTrue(SecurityUtils.safeText("a\nb", 10).indexOf('\n') < 0);
        assertEquals("abc", SecurityUtils.safeText("abcdef", 3));
    }
}
