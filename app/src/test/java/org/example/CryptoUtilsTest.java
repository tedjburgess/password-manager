package org.example;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import org.example.CryptoUtils.EncryptedServicePassword;
import org.example.CryptoUtils.EncryptedVaultKey;
import org.junit.jupiter.api.Test;

class CryptoUtilsTest {
    
    @Test 
    void generateSaltReturns16Bytes() {
        byte[] salt = CryptoUtils.generateSalt();
        assertEquals(16, salt.length);
    }

    @Test 
    void deriveUnlockingKeySameKeyTest() {
        byte[] salt = CryptoUtils.generateSalt();
        char[] password = "randomPassword123".toCharArray();
        byte[] firstKey = CryptoUtils.deriveUnlockingKey(password, salt);
        byte[] secondKey = CryptoUtils.deriveUnlockingKey(password, salt);
        assertArrayEquals(firstKey, secondKey);
    }

    @Test 
    void deriveUnlockingKeyDifferingKeyTest() {
        byte[] key1Salt = CryptoUtils.generateSalt();
        byte[] key2Salt = CryptoUtils.generateSalt();
        
        char[] password1 = "randomPassword1".toCharArray();
        char[] password2 = "randomPassword2".toCharArray();

        byte[] key1 = CryptoUtils.deriveUnlockingKey(password1, key1Salt);
        byte[] key2 = CryptoUtils.deriveUnlockingKey(password2, key2Salt);
        
        assertFalse(Arrays.equals(key1, key2));
    }

    @Test 
    void decryptServicePasswordTest() throws GeneralSecurityException {
        // Encrypt service password
            //AES key
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        SecretKey secretKey = keyGen.generateKey();
        String servicePassword = "testPassword123";
        char[] servicePasswordCharArray = servicePassword.toCharArray();
        CryptoUtils.EncryptedServicePassword encryptedPasswordObject = CryptoUtils.encryptServicePassword(secretKey, servicePasswordCharArray);

        //Access values from object
        byte[] cipherText = encryptedPasswordObject.ciphertext();
        byte[] nonce = encryptedPasswordObject.nonce();
        // Decrypt password
        
        char[] expectedPassword = servicePassword.toCharArray();
        char[] decryptedPassword = CryptoUtils.decryptServicePassword(secretKey, cipherText, nonce);
        assertArrayEquals(expectedPassword, decryptedPassword);

    }
}
