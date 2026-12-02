package main.kdf;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

public class Argon2KeyDerivation implements AutoCloseable {

    private static final int ITERATIONS = 2;
    private static final int LANES = 1;
    private static final int MEMORY = 19;
    private final Argon2Parameters params;
    private static final int KEY_LENGTH = 32;
    private boolean closed = false;

    public Argon2KeyDerivation(
            byte[] additional,
            byte[] salt,
            byte[] secret
    ){
        this.params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withAdditional(additional)
                .withIterations(ITERATIONS)
                .withParallelism(LANES)
                .withMemoryAsKB(MEMORY * 1024)
                .withSalt(salt)
                .withSecret(secret)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .build();

    }



    public byte[] deriveKey(byte[] password) {

        if (closed) throw new IllegalStateException("Derivation class closed");

        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);


        byte[] res = new byte[KEY_LENGTH];

        generator.generateBytes(password, res);

        return res;

    }

    @Override
    public void close() {

        closed = true;
        params.clear();
    }
}
