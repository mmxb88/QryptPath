import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsFatalAlertReceived;

// Fixed synthetic laboratory only. No production service or trust-store changes.
public class IndependentBCMutualServer {
    public static void main(String[] args) throws Exception {
        if (args.length!=4) throw new IllegalArgumentException("key authorized-client group include-intermediate");
        if (!args[2].equals("X25519MLKEM768") && !args[2].equals("x25519")) throw new IllegalArgumentException("group");
        if (!args[3].equals("yes") && !args[3].equals("no")) throw new IllegalArgumentException("chain");
        System.setProperty("jdk.tls.namedGroups",args[2]);
        System.setProperty("jdk.tls.server.SignatureSchemes","mldsa65");
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastleJsseProvider("BC"));
        var cf=CertificateFactory.getInstance("X.509","BC");
        Certificate leaf, inter;
        try(var in=Files.newInputStream(Path.of("leaf.pem"))) {leaf=cf.generateCertificate(in);}
        try(var in=Files.newInputStream(Path.of("inter.pem"))) {inter=cf.generateCertificate(in);}
        var key=KeyFactory.getInstance("ML-DSA-65","BC").generatePrivate(
            new java.security.spec.PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[0]))));
        var store=KeyStore.getInstance("PKCS12","BC");
        store.load(null,null);
        char[] password="synthetic-lab-only".toCharArray();
        store.setKeyEntry("synthetic-server",key,password,args[3].equals("yes")?new Certificate[]{leaf,inter}:new Certificate[]{leaf});
        var km=KeyManagerFactory.getInstance("X.509","BCJSSE");
        km.init(store,password);
        var context=SSLContext.getInstance("TLSv1.3","BCJSSE");
        var trusted=KeyStore.getInstance("PKCS12","BC");
        trusted.load(null,null);
        try(var in=Files.newInputStream(Path.of("root.pem"))) {
            trusted.setCertificateEntry("synthetic-root",cf.generateCertificate(in));
        }
        Certificate authorized;
        try(var in=Files.newInputStream(Path.of(args[1]))) {authorized=cf.generateCertificate(in);}
        var tm=TrustManagerFactory.getInstance("PKIX","BCJSSE");
        tm.init(trusted);
        context.init(km.getKeyManagers(),tm.getTrustManagers(),new SecureRandom());
        try(var listener=(SSLServerSocket)context.getServerSocketFactory().createServerSocket()) {
            listener.bind(new InetSocketAddress("127.0.0.1",0));
            listener.setSoTimeout(10000);
            listener.setEnabledProtocols(new String[]{"TLSv1.3"});
            listener.setNeedClientAuth(true);
            System.out.println("BC_SERVER_READY "+listener.getLocalPort()+" "+context.getProvider().getName()+" "+Security.getProvider("BC").getVersionStr());
            System.out.flush();
            try(var tls=(SSLSocket)listener.accept()) {
                tls.setSoTimeout(5000);
                tls.startHandshake();
                if (!tls.getSession().getProtocol().equals("TLSv1.3")) throw new AssertionError("protocol");
                var client=(java.security.cert.X509Certificate)tls.getSession().getPeerCertificates()[0];
                if (!client.getSigAlgOID().equals("2.16.840.1.101.3.4.3.18")) throw new AssertionError("client signature OID");
                KeyFactory.getInstance("ML-DSA-65","BC").generatePublic(
                    new java.security.spec.X509EncodedKeySpec(client.getPublicKey().getEncoded()));
                if (!MessageDigest.isEqual(client.getEncoded(),authorized.getEncoded())) {
                    System.out.println("BC_CLIENT_IDENTITY_REJECT");
                    System.exit(2);
                }
                System.out.println("BC_CLIENT_IDENTITY_ACCEPT");
                var in=new java.io.BufferedReader(new java.io.InputStreamReader(tls.getInputStream(),StandardCharsets.US_ASCII));
                if (!"GET / HTTP/1.0".equals(in.readLine()) || !"".equals(in.readLine())) throw new AssertionError("unexpected request");
                tls.getOutputStream().write("HTTP/1.0 200 ok\r\nContent-Length: 2\r\n\r\nOK".getBytes(StandardCharsets.US_ASCII));
                tls.getOutputStream().flush();
                System.out.println("BC_MUTUAL_ACCEPT TLSv1.3 HTTP200");
            } catch(TlsFatalAlert rejected) {
                System.out.println("BC_SERVER_REJECT "+rejected.getAlertDescription()+" "+rejected.getMessage());
                System.exit(1);
            } catch(TlsFatalAlertReceived rejected) {
                System.out.println("BC_SERVER_REJECT "+rejected.getAlertDescription()+" "+rejected.getMessage());
                System.exit(1);
            }
        }
    }
}
