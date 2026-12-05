import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;

// Synthetic signatures only. No TLS or external key custody claim.
public class IndependentMLDSA {
    static final String ALG = "ML-DSA-65";
    static byte[] read(String path) throws Exception {
        return Files.readAllBytes(Path.of(path));
    }
    public static void main(String[] args) throws Exception {
        var s = Signature.getInstance(ALG, "SUN");
        if (!s.getProvider().getName().equals("SUN")) throw new AssertionError();
        if (args[0].equals("sign") && args.length == 4) {
            var gen = KeyPairGenerator.getInstance(ALG, "SUN");
            var keys = gen.generateKeyPair();
            s.initSign(keys.getPrivate());
            s.update(read(args[1]));
            byte[] signature = s.sign();
            if (signature.length != 3309) throw new AssertionError("signature length");
            Files.write(Path.of(args[2]), keys.getPublic().getEncoded(), StandardOpenOption.CREATE_NEW);
            Files.write(Path.of(args[3]), signature, StandardOpenOption.CREATE_NEW);
        } else if (args[0].equals("verify") && args.length == 4) {
            var key = KeyFactory.getInstance(ALG, "SUN").generatePublic(new X509EncodedKeySpec(read(args[2])));
            s.initVerify(key);
            s.update(read(args[1]));
            boolean valid;
            try { valid = s.verify(read(args[3])); }
            catch (SignatureException invalidSignature) { valid = false; }
            System.out.println("SUN_MLDSA65_VERIFY " + valid);
            if (!valid) System.exit(1);
        } else throw new IllegalArgumentException("invalid laboratory operation");
    }
}
