package com.javaftp.security;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;

/**
 * AES-256-GCM authenticated encryption/decryption for JavaFTP chunk payloads (PRD §6.5).
 *
 * <h3>IV construction (96-bit / 12 bytes)</h3>
 * <pre>
 *   [0-3]  session_id     (4 bytes, big-endian int)
 *   [4-7]  seq_num        (4 bytes, big-endian int)
 *   [8-11] chunk_counter  (4 bytes, big-endian int)
 * </pre>
 * This construction guarantees IV uniqueness as long as (session_id, seq_num)
 * pairs are never reused — which is enforced by the session lifecycle.
 *
 * <h3>Encrypted payload format</h3>
 * <pre>
 *   [ciphertext bytes][16-byte GCM auth tag]
 * </pre>
 * The auth tag is appended automatically by {@link Cipher#doFinal(byte[])} in
 * GCM mode when using the JCA provider.
 */
public final class AESGCMCipher {

    private static final String ALGORITHM     = "AES/GCM/NoPadding";
    private static final int    GCM_TAG_BITS  = 128;
    private static final int    IV_LENGTH     = 12;
    private static final int    KEY_LENGTH    = 32;  // AES-256

    private final SecretKeySpec sessionKey;

    /**
     * Constructs a cipher with a 256-bit (32-byte) AES key.
     *
     * @param keyBytes 32-byte AES-256 session key derived via HKDF
     * @throws IllegalArgumentException if key is not exactly 32 bytes
     */
    public AESGCMCipher(byte[] keyBytes) {
        if (keyBytes.length != KEY_LENGTH) {
            throw new IllegalArgumentException(
                    "AES-256 key must be 32 bytes, got: " + keyBytes.length);
        }
        this.sessionKey = new SecretKeySpec(keyBytes, "AES");
    }

    /**
     * Encrypts {@code plaintext} for the given chunk position.
     *
     * @param plaintext      raw (possibly compressed) chunk bytes
     * @param sessionId      current session ID
     * @param seqNum         frame sequence number
     * @param chunkCounter   chunk counter within the session
     * @return ciphertext + 16-byte GCM auth tag
     */
    public byte[] encrypt(byte[] plaintext, int sessionId, int seqNum, int chunkCounter)
            throws GeneralSecurityException {
        byte[] iv = buildIV(sessionId, seqNum, chunkCounter);
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, sessionKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return cipher.doFinal(plaintext);
    }

    /**
     * Decrypts and authenticates a chunk received from the peer.
     *
     * @param ciphertext     ciphertext + 16-byte GCM auth tag
     * @param sessionId      same session ID used during encryption
     * @param seqNum         same sequence number used during encryption
     * @param chunkCounter   same chunk counter used during encryption
     * @return original plaintext bytes
     * @throws GeneralSecurityException if the GCM tag verification fails (tamper detected)
     */
    public byte[] decrypt(byte[] ciphertext, int sessionId, int seqNum, int chunkCounter)
            throws GeneralSecurityException {
        byte[] iv = buildIV(sessionId, seqNum, chunkCounter);
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, sessionKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return cipher.doFinal(ciphertext);
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /**
     * Builds a 12-byte IV: sessionId(4) + seqNum(4) + chunkCounter(4).
     */
    static byte[] buildIV(int sessionId, int seqNum, int chunkCounter) {
        ByteBuffer buf = ByteBuffer.allocate(IV_LENGTH);
        buf.putInt(sessionId);
        buf.putInt(seqNum);
        buf.putInt(chunkCounter);
        return buf.array();
    }
}
