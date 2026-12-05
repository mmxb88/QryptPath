import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import javax.net.ssl.*;
import java.nio.charset.StandardCharsets;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsFatalAlertReceived;

public class IndependentBCMutualClient {
    public static void main(String[] args) throws Exception {
        if (args.length != 7) throw new IllegalArgumentException("port root host group signature credential chain");
        int port=Integer.parseInt(args[0]);
        if (port<1 || port>65535) throw new IllegalArgumentException("port");
        String host=args[2];
        if (!host.equals("qryptpath.local") && !host.equals("wrong.local")) throw new IllegalArgumentException("host");
        if (!args[3].equals("X25519MLKEM768") && !args[3].equals("x25519")) throw new IllegalArgumentException("group");
        if (!args[4].equals("mldsa65") && !args[4].equals("ecdsa_secp256r1_sha256")) throw new IllegalArgumentException("signature");
        System.setProperty("jdk.tls.namedGroups",args[3]);
        System.setProperty("jdk.tls.client.SignatureSchemes",args[4]);
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastleJsseProvider("BC"));
        var cf=CertificateFactory.getInstance("X.509","BC");
        var ks=KeyStore.getInstance("PKCS12");
        ks.load(null,null);
        try(var in=Files.newInputStream(Path.of(args[1]))) {
            ks.setCertificateEntry("synthetic-root",cf.generateCertificate(in));
        }
        var tm=TrustManagerFactory.getInstance("PKIX","BCJSSE");
        tm.init(ks);
        var context=SSLContext.getInstance("TLSv1.3","BCJSSE");
        KeyManager[] managers=null;
        if (!args[5].equals("none")) {
            if (!java.util.Set.of("client","wrong","foreign").contains(args[5])) throw new IllegalArgumentException("credential");
            var key=KeyFactory.getInstance("ML-DSA-65","BC").generatePrivate(
                new java.security.spec.PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[5]+".pk8"))));
            java.security.cert.Certificate leaf, inter;
            try(var in=Files.newInputStream(Path.of(args[5]+".pem"))) {leaf=cf.generateCertificate(in);}
            try(var in=Files.newInputStream(Path.of("inter.pem"))) {inter=cf.generateCertificate(in);}
            var store=KeyStore.getInstance("PKCS12","BC");
            store.load(null,null);
            char[] password="synthetic-lab-only".toCharArray();
            store.setKeyEntry("synthetic-client",key,password,args[6].equals("yes")?
                new java.security.cert.Certificate[]{leaf,inter}:new java.security.cert.Certificate[]{leaf});
            var km=KeyManagerFactory.getInstance("X.509","BCJSSE");
            km.init(store,password);
            managers=km.getKeyManagers();
        }
        context.init(managers,tm.getTrustManagers(),new SecureRandom());
        System.out.println("BC_TLS_PROVIDERS "+context.getProvider().getName()+" "+Security.getProvider("BC").getVersionStr());
        try(var raw=new Socket()) {
            raw.connect(new InetSocketAddress("127.0.0.1",port),5000);
            raw.setSoTimeout(5000);
            try(var tls=(SSLSocket)context.getSocketFactory().createSocket(raw,host,port,true)) {
                tls.setEnabledProtocols(new String[]{"TLSv1.3"});
                var p=tls.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(p);
                tls.startHandshake();
                var session=tls.getSession();
                if (!session.getProtocol().equals("TLSv1.3")) throw new AssertionError("TLS version");
                var peer=(X509Certificate)session.getPeerCertificates()[0];
                if (!peer.getSigAlgOID().equals("2.16.840.1.101.3.4.3.18")) throw new AssertionError("peer certificate signature");
                tls.getOutputStream().write("GET / HTTP/1.0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                tls.getOutputStream().flush();
                var in=new java.io.BufferedReader(new java.io.InputStreamReader(tls.getInputStream(),StandardCharsets.US_ASCII));
                String response=in.readLine();
                if (response==null) {System.out.println("BC_NO_APPLICATION_RESPONSE"); System.exit(2);}
                if (!"HTTP/1.0 200 ok".equals(response) || !"Content-Length: 2".equals(in.readLine()) || !"".equals(in.readLine()) || in.read()!='O' || in.read()!='K') throw new AssertionError("HTTP response");
                System.out.println("BC_MUTUAL_CLIENT_ACCEPT TLSv1.3 HTTP200");
            }
        } catch (TlsFatalAlert rejected) {
            System.out.println("BC_TLS_REJECT "+rejected.getAlertDescription()+" "+rejected.getMessage());
            System.exit(1);
        } catch (TlsFatalAlertReceived rejected) {
            System.out.println("BC_TLS_REJECT "+rejected.getAlertDescription()+" "+rejected.getMessage());
            System.exit(1);
        }
    }
}
