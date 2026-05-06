package com.javaftp.security;

import com.javaftp.util.Logger;

import javax.crypto.KeyAgreement;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

/**
 * ECDH handshake handler for JavaFTP session key establishment (PRD §6.5).
 *
 * <h3>Handshake sequence</h3>
 * <pre>
 *  Client                              Server
 *   │── CLIENT_HELLO (pubKey bytes) ──▶ │
 *   │◀── SERVER_HELLO (pubKey bytes) ── │
 *   │    [both derive session_key via ECDH + HKDF]
 * </pre>
 *
 * <p>Curve: P-256 ({@code secp256r1}). Key format: X.509 SubjectPublicKeyInfo
 * (the default for {@link PublicKey#getEncoded()} in JCA). No Bouncy Castle required.
 */
public class HandshakeHandler {

    private static final Logger log = Logger.forClass(HandshakeHandler.class);
    private static final String CURVE = "secp256r1";

    private final KeyPair localKeyPair;

    public HandshakeHandler() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec(CURVE), new SecureRandom());
        this.localKeyPair = kpg.generateKeyPair();
        log.debug("ECDH P-256 key pair generated");
    }

    /**
     * Returns the raw bytes of the local public key to be sent to the peer.
     * Encoding: X.509 SubjectPublicKeyInfo (91 bytes for P-256).
     */
    public byte[] getLocalPublicKeyBytes() {
        return localKeyPair.getPublic().getEncoded();
    }

    /**
     * Completes the ECDH exchange given the peer's raw public key bytes.
     *
     * @param peerPublicKeyBytes X.509-encoded peer public key
     * @return the raw ECDH shared secret (32 bytes for P-256)
     * @throws GeneralSecurityException on invalid key material
     */
    public byte[] computeSharedSecret(byte[] peerPublicKeyBytes) throws GeneralSecurityException {
        PublicKey peerKey = decodePublicKey(peerPublicKeyBytes);

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(localKeyPair.getPrivate());
        ka.doPhase(peerKey, true);

        byte[] secret = ka.generateSecret();
        log.debug("ECDH shared secret computed ({} bytes)", secret.length);
        return secret;
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static PublicKey decodePublicKey(byte[] encoded) throws GeneralSecurityException {
        java.security.spec.X509EncodedKeySpec spec =
                new java.security.spec.X509EncodedKeySpec(encoded);
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePublic(spec);
    }
}
