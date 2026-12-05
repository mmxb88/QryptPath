import java.nio.file.*;
import java.security.cert.*;
import java.util.*;
import java.io.*;

// Lab-specific certificate profile, not a general TLS hostname verifier.
public class IndependentMLDSAPKI {
    static final String OID = "2.16.840.1.101.3.4.3.18";
    static X509Certificate read(String path) throws Exception {
        try (var stream = Files.newInputStream(Path.of(path))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509", "SUN").generateCertificate(stream);
        }
    }
    static void require(boolean ok, String reason) throws CertificateException {
        if (!ok) throw new CertificateException(reason);
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 4) throw new IllegalArgumentException("root intermediate-or-dash leaf host");
        var root = read(args[0]);
        var leaf = read(args[2]);
        var certs = new ArrayList<X509Certificate>();
        certs.add(leaf);
        if (!args[1].equals("-")) certs.add(read(args[1]));
        try {
            for (var cert : certs) {
                require(OID.equals(cert.getSigAlgOID()), "signature algorithm");
                java.security.KeyFactory.getInstance("ML-DSA-65", "SUN").generatePublic(
                    new java.security.spec.X509EncodedKeySpec(cert.getPublicKey().getEncoded()));
            }
            require(OID.equals(root.getSigAlgOID()), "root algorithm");
            java.security.KeyFactory.getInstance("ML-DSA-65", "SUN").generatePublic(
                new java.security.spec.X509EncodedKeySpec(root.getPublicKey().getEncoded()));
            require(root.getBasicConstraints() >= 0, "root CA");
            root.checkValidity();
            root.verify(root.getPublicKey(), "SUN");
            var params = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
            // Synthetic offline fixtures have no revocation service.
            params.setRevocationEnabled(false);
            params.setSigProvider("SUN");
            var path = CertificateFactory.getInstance("X.509", "SUN").generateCertPath(certs);
            CertPathValidator.getInstance("PKIX", "SUN").validate(path, params);
            require(leaf.getBasicConstraints() == -1, "leaf CA");
            var ku = leaf.getKeyUsage();
            require(ku != null && ku[0], "leaf digitalSignature");
            var eku = leaf.getExtendedKeyUsage();
            require(eku != null && eku.contains("1.3.6.1.5.5.7.3.1"), "leaf serverAuth");
            var names = leaf.getSubjectAlternativeNames();
            require(names != null && names.stream().anyMatch(n -> n.size()==2 &&
                Integer.valueOf(2).equals(n.get(0)) && args[3].equals(n.get(1))), "exact lab DNS SAN");
            System.out.println("SUN_PKIX_MLDSA65 ACCEPT");
        } catch (CertPathValidatorException | CertificateException | java.security.SignatureException rejected) {
            System.out.println("SUN_PKIX_MLDSA65 REJECT " + rejected.getClass().getSimpleName() + " " + rejected.getMessage());
            System.exit(1);
        }
    }
}
