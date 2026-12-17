package org.example;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class UserServiceTest {
    
    @Test
    void addPasswordTest() throws NoSuchAlgorithmException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException, InvalidAlgorithmParameterException, NoSuchPaddingException {
        System.out.println(System.getProperty("user.dir"));
        Database.initialize("test_vault");
        // Aes key SecretKey
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        SecretKey secretKey = keyGen.generateKey();

        String serviceName = "test service";
        String servicePassword = "testPassword123";
        char[] servicePasswordCharArray = servicePassword.toCharArray();
        
        UserService userService = new UserService("test");
        long addPassword = userService.addPassword(secretKey, serviceName, 999, servicePasswordCharArray);

        assertNotNull(addPassword, "No ID was returned");
    
    }


    @Test
    void viewPasswordsTest() throws Exception {
        // Use the test database
        System.setProperty("vault.file", "testVault.db");
        Database.initialize("testVault");

        // Create and sign in a test user
        UserService user = new UserService(
            "testUser_" + UUID.randomUUID()
        );

        char[] masterPassword = "testPassword123".toCharArray();
        long userId = user.registerUser(masterPassword);

        user.signIn("testPassword123".toCharArray());

        // Create an AES key for the test passwords
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        SecretKey key = keyGen.generateKey();

        // Add two passwords and save their service IDs
        long githubId = user.addPassword(
            key, "GitHub", userId, "password1".toCharArray()
        );

        long amazonId = user.addPassword(
            key, "Amazon", userId, "password2".toCharArray()
        );

        // Run the method being tested
        HashMap<Long, Long> actual = user.viewPasswords(false);

        // Check the numbered entries and service IDs
        assertEquals(2, actual.size());
        assertEquals(Set.of(1L, 2L), actual.keySet());
        assertEquals(Set.of(githubId, amazonId),
                    new HashSet<>(actual.values()));
    }

    
    @Test
    void chooseAndDecryptTest(@TempDir Path tempDir) throws Exception {
        String previousFile = System.getProperty("vault.file");
        String dbName = tempDir.resolve("testVault").toString();

        System.setProperty("vault.file", dbName + ".db");

        try {
            Database.initialize(dbName);

            UserService user = new UserService("testUser");
            String masterPassword = "testMaster123";

            long userId = user.registerUser(masterPassword.toCharArray());
            assertTrue(user.signIn(masterPassword.toCharArray()));

            Field field = UserService.class.getDeclaredField("vaultKey");
            field.setAccessible(true);
            SecretKey vaultKey = (SecretKey) field.get(user);

            user.addPassword(
                vaultKey,
                "GitHub",
                userId,
                "secret123".toCharArray()
            );

            char[] actual = user.chooseAndDecrypt(1L);

            try {
                assertArrayEquals("secret123".toCharArray(), actual);
            } finally {
                Arrays.fill(actual, '\0');
            }
        } finally {
            if (previousFile == null) {
                System.clearProperty("vault.file");
            } else {
                System.setProperty("vault.file", previousFile);
            }
        }
    }


}
