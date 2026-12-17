package ru.cleaning.cli;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdminCliTest {
    @Test
    void helpCommandPrintsUsageAndSucceeds() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = new AdminCli(null).run(new String[]{"help"}, new PrintStream(out), new PrintStream(err));
        assertEquals(0, code);
        assertTrue(out.toString().contains("list-users"));
        assertTrue(out.toString().contains("reset-password"));
    }

    @Test
    void missingCommandReturnsError() {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = new AdminCli(null).run(new String[0], new PrintStream(new ByteArrayOutputStream()), new PrintStream(err));
        assertEquals(1, code);
        assertTrue(err.toString().contains("Использование"));
    }

    @Test
    void unknownCommandReturnsError() {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = new AdminCli(null).run(new String[]{"unknown"}, new PrintStream(new ByteArrayOutputStream()), new PrintStream(err));
        assertEquals(1, code);
        assertTrue(err.toString().contains("Неизвестная команда"));
    }
}
