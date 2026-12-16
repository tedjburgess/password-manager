package org.example;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

public class Services {
    public HashMap<Long ,String> getServiceNames(long userId) {
        HashMap<Long,String> services = new HashMap<>();
        String url = "jdbc:sqlite:" + System.getProperty("vault.file", "vault.db");

        String sql = """
            SELECT service, id
            FROM credentials
            WHERE user_id = ?
            ORDER BY service ASC
            """;
        
        try (Connection connection = DriverManager.getConnection(url);
            PreparedStatement statement = connection.prepareStatement(sql);) {
            
            statement.setLong(1, userId);
            ResultSet result = statement.executeQuery();

            while (result.next()) {
                String service = result.getString("service");
                long serviceId = result.getLong("id");
                services.put(serviceId, service);
            }
            return services;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to retrieve service names", e);
        }
        
    }
}
