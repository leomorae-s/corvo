package main.kdf;

import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.AlgorithmParameterSpec;

@Deprecated //for now
public class HKDF {

    private static final int KEY_LENGHT = 32;

    private static final byte[] INFO_MASTER = "master-key-v1".getBytes(StandardCharsets.UTF_8);

    public byte[] deriveKey(byte[] argon2DerivatedKey, byte[] salt) throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {

        KDF hkdf = KDF.getInstance("HKDF-SHA256");

        AlgorithmParameterSpec params = HKDFParameterSpec.ofExtract().addIKM(argon2DerivatedKey).addSalt(salt)
                .thenExpand(INFO_MASTER, KEY_LENGHT);

        return hkdf.deriveData(params);
    }

}
