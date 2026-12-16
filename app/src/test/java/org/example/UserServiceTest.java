package org.example;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;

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
}
