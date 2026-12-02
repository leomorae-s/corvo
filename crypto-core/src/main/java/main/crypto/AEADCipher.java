package main.crypto;


import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.util.Arrays;


public class AEADCipher {

    private static final short NONCE_BYTES = 12;
    private static final String ALGORITHM = "ChaCha20-Poly1305";
    private static final String PROVIDER = "BC";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    static {
        if (Security.getProvider(PROVIDER) == null)
            Security.addProvider(new BouncyCastleProvider());

    }

    private AEADCipher() {

    }

    public static byte[] encrypt(byte[] key, byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        byte[] nonce = new byte[NONCE_BYTES];
        SECURE_RANDOM.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance(ALGORITHM, PROVIDER);
        cipher.init(Cipher.ENCRYPT_MODE, generateKey(key), new GCMParameterSpec(128, nonce));

        cipher.updateAAD(aad);

        byte[] cipherVault = cipher.doFinal(plaintext);

        byte[] res = new byte[nonce.length + cipherVault.length];
        System.arraycopy(nonce, 0, res, 0, nonce.length);
        System.arraycopy(cipherVault, 0, res, nonce.length, cipherVault.length);

        return res;
    }

    public static byte[] decrypt(byte[] key, byte[] blob, byte[] aad) throws GeneralSecurityException {
        if (blob.length < NONCE_BYTES + 16) {
            throw new GeneralSecurityException("Blob is too short");
        }

        byte[] nonce = Arrays.copyOfRange(blob, 0, NONCE_BYTES);
        byte[] cipherText = Arrays.copyOfRange(blob, NONCE_BYTES, blob.length);

        Cipher cipher = Cipher.getInstance(ALGORITHM, PROVIDER);
        cipher.init(Cipher.DECRYPT_MODE, generateKey(key), new GCMParameterSpec(128,nonce));
        cipher.updateAAD(aad);

        return cipher.doFinal(cipherText);


    }


    private static SecretKey generateKey(byte[] key) {
        if (key == null || key.length != 32)
            throw new IllegalArgumentException("Key must have 32 bytes");

        return new SecretKeySpec(key, "ChaCha20");
    }

}
