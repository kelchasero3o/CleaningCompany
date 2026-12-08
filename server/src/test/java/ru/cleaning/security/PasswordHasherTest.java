package ru.cleaning.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordHasherTest {
    @Test
    void hashesUseDifferentSaltsAndVerifyOnlyTheOriginalPassword() {
        String first = PasswordHasher.hash("correct horse battery staple");
        String second = PasswordHasher.hash("correct horse battery staple");

        assertNotEquals(first, second);
        assertTrue(PasswordHasher.verify("correct horse battery staple", first));
        assertFalse(PasswordHasher.verify("wrong password", first));
    }
}
