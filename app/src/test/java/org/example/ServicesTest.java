
package org.example;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ServicesTest {

    @Test
    void getServiceNamesTest(@TempDir Path tempDir) throws Exception {
        String previousFile = System.getProperty("vault.file");
        String testFile = tempDir.resolve("testVault.db").toString();

        System.setProperty("vault.file", testFile);

        try {
            // Create test data in a temporary database
            try (Connection connection =
                    DriverManager.getConnection("jdbc:sqlite:" + testFile);
                 Statement statement = connection.createStatement()) {

                statement.executeUpdate("""
                    CREATE TABLE credentials (
                        id INTEGER PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        service TEXT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    INSERT INTO credentials (id, user_id, service)
                    VALUES
                        (10, 1, 'GitHub'),
                        (11, 1, 'Amazon'),
                        (12, 2, 'Netflix')
                    """);
            }

            Services service = new Services();

            HashMap<Long, String> actual = service.getServiceNames(1L);

            Map<Long, String> expected = Map.of(
                10L, "GitHub",
                11L, "Amazon"
            );

            assertEquals(expected, actual);

        } finally {
            if (previousFile == null) {
                System.clearProperty("vault.file");
            } else {
                System.setProperty("vault.file", previousFile);
            }
        }
    }
}

