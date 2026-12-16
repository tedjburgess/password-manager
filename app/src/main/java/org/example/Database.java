
package org.example;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

public class Database {

    public static void initialize(String vaultName) {
        System.out.println("Initialization DB: " + new java.io.File(vaultName + ".db").getAbsolutePath());
        String fileName = System.getProperty("vault.file", "vault.db");
        String url = "jdbc:sqlite:" + fileName;

        String users = """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    salt BLOB NOT NULL UNIQUE,
                    encrypted_vault_key BLOB NOT NULL UNIQUE,
                    vault_key_nonce BLOB NOT NULL UNIQUE,
                    argon2_iterations INTEGER NOT NULL,
                    argon2_memory,
                    argon2_parallelism INTEGER NOT NULL
                )
                """;

        String credentials = """
                CREATE TABLE IF NOT EXISTS credentials (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    service TEXT NOT NULL,
                    encrypted_password BLOB NOT NULL,
                    nonce BLOB NOT NULL,

                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
                """;
                        
                    

        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {

            statement.executeUpdate(users);
            statement.executeUpdate(credentials);

            System.out.println("Database ready.");

        } catch (SQLException e) {
            throw new IllegalStateException("Database initialization failed", e);
        }
    }
}

