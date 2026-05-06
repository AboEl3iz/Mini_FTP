package com.javaftp.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.GeneralSecurityException;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for the Stage 5 security layer:
 * ECDH handshake, HKDF key derivation, AES-256-GCM encrypt/decrypt.
 */
class EncryptionTest {

    // ── AESGCMCipher ─────────────────────────────────────────────────────

    private static final byte[] TEST_KEY = new byte[32]; // 256-bit all-zero key (test only)

    @Test
    void aesgcm_encryptThenDecrypt_recoversPlaintext() throws GeneralSecurityException {
        AESGCMCipher cipher = new AESGCMCipher(TEST_KEY);
        byte[] plain = "Hello, JavaFTP encryption!".getBytes();
        byte[] ct    = cipher.encrypt(plain, 1, 0, 0);
        byte[] pt    = cipher.decrypt(ct, 1, 0, 0);
        assertArrayEquals(plain, pt);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 512, 65536, 524288})
    void aesgcm_variousSizes_roundTrip(int size) throws GeneralSecurityException {
        AESGCMCipher cipher = new AESGCMCipher(TEST_KEY);
        byte[] plain = new byte[size];
        new java.util.Random(size).nextBytes(plain);
        byte[] ct = cipher.encrypt(plain, 99, size, 7);
        byte[] pt = cipher.decrypt(ct, 99, size, 7);
        assertArrayEquals(plain, pt);
    }

    @Test
    void aesgcm_ciphertextLongerThanPlaintext_byTagSize() throws GeneralSecurityException {
        AESGCMCipher cipher = new AESGCMCipher(TEST_KEY);
        byte[] plain = new byte[1024];
        byte[] ct    = cipher.encrypt(plain, 1, 0, 0);
        assertEquals(1024 + 16, ct.length); // 16-byte GCM tag
    }

    @Test
    void aesgcm_tampered_ciphertext_throwsException() throws GeneralSecurityException {
        AESGCMCipher cipher = new AESGCMCipher(TEST_KEY);
        byte[] ct = cipher.encrypt("secret".getBytes(), 1, 0, 0);
        ct[0] ^= 0xFF; // flip a bit → GCM tag verification fails
        assertThrows(GeneralSecurityException.class,
                () -> cipher.decrypt(ct, 1, 0, 0));
    }

    @Test
    void aesgcm_wrongIV_throwsException() throws GeneralSecurityException {
        AESGCMCipher cipher = new AESGCMCipher(TEST_KEY);
        byte[] ct = cipher.encrypt("secret".getBytes(), 1, 0, 0);
        // Decrypt with a different seq — different IV → GCM auth fail
        assertThrows(GeneralSecurityException.class,
                () -> cipher.decrypt(ct, 1, 99, 0)); // wrong seqNum
    }

    @Test
    void aesgcm_wrongKey_throwsException() throws GeneralSecurityException {
        AESGCMCipher encCipher = new AESGCMCipher(TEST_KEY);
        byte[] ct = encCipher.encrypt("secret".getBytes(), 1, 0, 0);

        byte[] wrongKey = new byte[32];
        wrongKey[0] = 0x01; // different key
        AESGCMCipher decCipher = new AESGCMCipher(wrongKey);
        assertThrows(GeneralSecurityException.class,
                () -> decCipher.decrypt(ct, 1, 0, 0));
    }

    @Test
    void aesgcm_ivConstruction_uniquePerChunk() {
        // IV uniqueness: each (sessionId, seqNum, chunkCounter) triple must differ
        byte[] iv1 = AESGCMCipher.buildIV(1, 0, 0);
        byte[] iv2 = AESGCMCipher.buildIV(1, 0, 1);
        byte[] iv3 = AESGCMCipher.buildIV(1, 1, 0);
        byte[] iv4 = AESGCMCipher.buildIV(2, 0, 0);

        assertFalse(Arrays.equals(iv1, iv2));
        assertFalse(Arrays.equals(iv1, iv3));
        assertFalse(Arrays.equals(iv1, iv4));
        assertEquals(12, iv1.length); // 96-bit
    }

    // ── KeyDerivation (HKDF) ─────────────────────────────────────────────

    @Test
    void hkdf_outputLength_correct() throws GeneralSecurityException {
        byte[] ikm = new byte[32]; // zero IKM
        byte[] key = KeyDerivation.deriveKey(ikm, "JavaFTP-test", 32);
        assertEquals(32, key.length);
    }

    @Test
    void hkdf_differentInfo_differentKeys() throws GeneralSecurityException {
        byte[] ikm  = new byte[32];
        byte[] key1 = KeyDerivation.deriveKey(ikm, "info-A", 32);
        byte[] key2 = KeyDerivation.deriveKey(ikm, "info-B", 32);
        assertFalse(Arrays.equals(key1, key2));
    }

    @Test
    void hkdf_sameInput_deterministicOutput() throws GeneralSecurityException {
        byte[] ikm  = "shared-secret".getBytes();
        byte[] key1 = KeyDerivation.deriveKey(ikm, "JavaFTP-AES-GCM", 32);
        byte[] key2 = KeyDerivation.deriveKey(ikm, "JavaFTP-AES-GCM", 32);
        assertArrayEquals(key1, key2);
    }

    // ── HandshakeHandler (ECDH) ───────────────────────────────────────────

    @Test
    void ecdh_handshake_bothSidesAgreeOnSecret() throws GeneralSecurityException {
        HandshakeHandler alice = new HandshakeHandler();
        HandshakeHandler bob   = new HandshakeHandler();

        byte[] alicePub = alice.getLocalPublicKeyBytes();
        byte[] bobPub   = bob.getLocalPublicKeyBytes();

        byte[] aliceSecret = alice.computeSharedSecret(bobPub);
        byte[] bobSecret   = bob.computeSharedSecret(alicePub);

        assertArrayEquals(aliceSecret, bobSecret,
                "ECDH shared secrets must match on both sides");
    }

    @Test
    void ecdh_publicKeyBytes_notEmpty() throws GeneralSecurityException {
        HandshakeHandler handler = new HandshakeHandler();
        byte[] pub = handler.getLocalPublicKeyBytes();
        assertNotNull(pub);
        assertTrue(pub.length > 0);
    }

    @Test
    void ecdh_full_pipeline_encryptDecrypt() throws GeneralSecurityException {
        // Simulate: Alice (client) and Bob (server) exchange keys, derive identical session keys
        HandshakeHandler alice = new HandshakeHandler();
        HandshakeHandler bob   = new HandshakeHandler();

        byte[] sharedA = alice.computeSharedSecret(bob.getLocalPublicKeyBytes());
        byte[] sharedB = bob.computeSharedSecret(alice.getLocalPublicKeyBytes());
        assertArrayEquals(sharedA, sharedB);

        byte[] keyA = KeyDerivation.deriveKey(sharedA, "JavaFTP-AES-GCM", 32);
        byte[] keyB = KeyDerivation.deriveKey(sharedB, "JavaFTP-AES-GCM", 32);
        assertArrayEquals(keyA, keyB);

        AESGCMCipher cipherA = new AESGCMCipher(keyA);
        AESGCMCipher cipherB = new AESGCMCipher(keyB);

        byte[] plain = "End-to-end encrypted JavaFTP payload!".getBytes();
        byte[] ct    = cipherA.encrypt(plain, 42, 7, 0);
        byte[] pt    = cipherB.decrypt(ct,    42, 7, 0);
        assertArrayEquals(plain, pt);
    }
}
