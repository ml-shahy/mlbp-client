package mls.mlbp.client;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.X509KeyManager;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Client keys that do not sit in a file: a JCA key store with several entries, a key handle
 * that cannot be exported (as from a PKCS#11 HSM), and a custom handshake signer.
 */
class MlbpClientSignerTest {

    private static final String SECRET = MlbpCrypto.b64(filled(32, 5));
    private static final String KID = "bp-hs-test";
    private static final char[] PW = "store-pw".toCharArray();

    private static PrivateKey clientKey;
    private static X509Certificate clientCert;
    private static final Provider HSM = new TestHsmProvider();

    private MindLabsSdkTest.FakeBp server;

    @BeforeAll
    static void loadIdentity() throws Exception {
        clientKey = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(MindLabsConfig.Builder.pem(
                Files.readString(fixture("client.key")), "PRIVATE KEY")));
        try (InputStream in = Files.newInputStream(fixture("client.crt"))) {
            clientCert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        Security.addProvider(HSM);
    }

    @AfterAll
    static void removeProvider() {
        Security.removeProvider(HSM.getName());
    }

    @BeforeEach
    void setUp() throws Exception {
        server = new MindLabsSdkTest.FakeBp();
    }

    @Test
    void keyStoreWithSeveralKeysNeedsAnAliasAndUsesThatEntry() throws Exception {
        KeyStore ks = twoKeyStore();
        assertThatThrownBy(() -> base().clientKeyStore(ks, PW, null))
                .hasMessageContaining("more than one private key");
        assertThatThrownBy(() -> base().clientKeyStore(ks, PW, "missing"))
                .hasMessageContaining("no private key under alias missing");
        assertThatThrownBy(() -> base().clientKeyStore(ks, PW, "other"))
                .hasMessageContaining("do not match");

        MindLabsConfig cfg = base().clientKeyStore(ks, PW, "mindlabs").build();
        try (MindLabsTransactionUnit unit = MindLabs.connect(cfg, "acme-api", "s3cret-password".toCharArray(),
                server, Clock.systemUTC())) {
            assertThat(unit.balance().success()).isTrue();
        }
    }

    @Test
    void nonExportableKeyHandleSignsThroughItsOwnProvider() throws Exception {
        OpaqueKey handle = new OpaqueKey(clientKey);
        MlbpClientSigner signer = MlbpClientSigner.of(handle, clientCert.getPublicKey());

        int before = TestHsmProvider.SIGNATURES.get();
        MindLabsConfig cfg = base().clientKeyStore(oneKeyStore(), PW, null).handshakeSigner(signer).build();
        try (MindLabsTransactionUnit unit = MindLabs.connect(cfg, "acme-api", "s3cret-password".toCharArray(),
                server, Clock.systemUTC())) {
            assertThat(unit.balance().success()).isTrue();
        }
        // build() self-test + one ClientHello: the key material was never handed to SunEC
        assertThat(TestHsmProvider.SIGNATURES.get() - before).isEqualTo(2);
        assertThat(handle.getEncoded()).isNull();
    }

    @Test
    void handshakeSignerMustHoldTheCertificateKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        var other = g.generateKeyPair();
        assertThatThrownBy(() -> base().clientKeyStore(oneKeyStore(), PW, null)
                .handshakeSigner(MlbpClientSigner.of(other.getPrivate(), other.getPublic())).build())
                .hasMessageContaining("not the client certificate's key");
        assertThatThrownBy(() -> base().clientKeyStore(oneKeyStore(), PW, null)
                .handshakeSigner(MlbpClientSigner.of(other.getPrivate(), clientCert.getPublicKey())).build())
                .hasMessageContaining("do not match");
    }

    @Test
    void mtlsOffersOnlyThePinnedAlias() throws Exception {
        KeyStore ks = twoKeyStore();
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PW);
        X509KeyManager km = new MlbpClientConfig.FixedAliasKeyManager((X509KeyManager) kmf.getKeyManagers()[0],
                "mindlabs");
        assertThat(km.chooseClientAlias(new String[]{"EC"}, null, null)).isEqualTo("mindlabs");
        assertThat(km.chooseClientAlias(new String[]{"RSA"}, null, null)).isNull();
        assertThat(km.getClientAliases("EC", null)).containsExactly("mindlabs");
        assertThat(km.getPrivateKey("other")).isNull();
        assertThat(km.getCertificateChain("mindlabs")).isNotNull();
        assertThat(MlbpClientConfig.mtlsContext(ks, PW, "mindlabs", null).getProtocol()).isEqualTo("TLSv1.3");
    }

    @Test
    void pkcs11WithoutAConfigFileFailsClearly() {
        assertThatThrownBy(() -> base().pkcs11(Path.of("/nonexistent/pkcs11.cfg"), "1234".toCharArray(), "mindlabs"))
                .isInstanceOf(RuntimeException.class);
    }

    // ------------------------------------------------------------------ helpers

    private MindLabsConfig.Builder base() throws Exception {
        return MindLabsConfig.builder()
                .baseUrl("https://bp.example.test")
                .environment("sandbox")
                .partnerId("agent-1010001064")
                .clientSecret(SECRET)
                .serverSigningKey(KID, Files.readString(fixture("server-signing.pub.pem")))
                .maxRetries(0);
    }

    private static KeyStore oneKeyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("mindlabs", clientKey, PW, new Certificate[]{clientCert});
        return ks;
    }

    /** The right entry plus a second key filed under the same certificate. */
    private static KeyStore twoKeyStore() throws Exception {
        KeyStore ks = oneKeyStore();
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        ks.setKeyEntry("other", g.generateKeyPair().getPrivate(), PW, new Certificate[]{clientCert});
        return ks;
    }

    private static Path fixture(String name) {
        try {
            return Path.of(MlbpClientSignerTest.class.getResource("/mindlabs/" + name).toURI());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] filled(int n, int v) {
        byte[] b = new byte[n];
        Arrays.fill(b, (byte) v);
        return b;
    }

    /** Stands in for an HSM key handle: EC by name, no ECKey interface, nothing to export. */
    static final class OpaqueKey implements PrivateKey {
        final transient PrivateKey inside;

        OpaqueKey(PrivateKey inside) {
            this.inside = inside;
        }

        @Override
        public String getAlgorithm() {
            return "EC";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }

    /** The "HSM": the only provider that accepts an OpaqueKey. */
    static final class TestHsmProvider extends Provider {
        static final AtomicInteger SIGNATURES = new AtomicInteger();

        TestHsmProvider() {
            super("MlbpTestHsm", "1.0", "test HSM");
            putService(new Service(this, "Signature", "SHA256withECDSA", OpaqueSignature.class.getName(), null,
                    java.util.Map.of("SupportedKeyClasses", OpaqueKey.class.getName())) {
                @Override
                public Object newInstance(Object ctr) {
                    return new OpaqueSignature();
                }
            });
        }
    }

    public static final class OpaqueSignature extends SignatureSpi {
        private Signature real;

        @Override
        protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
            if (!(key instanceof OpaqueKey k)) {
                throw new InvalidKeyException("not an HSM key");
            }
            try {
                real = Signature.getInstance("SHA256withECDSA", "SunEC");
                real.initSign(k.inside);
            } catch (Exception e) {
                throw new InvalidKeyException(e);
            }
        }

        @Override
        protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
            throw new InvalidKeyException("sign only");
        }

        @Override
        protected void engineUpdate(byte b) throws SignatureException {
            real.update(b);
        }

        @Override
        protected void engineUpdate(byte[] b, int off, int len) throws SignatureException {
            real.update(b, off, len);
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            TestHsmProvider.SIGNATURES.incrementAndGet();
            return real.sign();
        }

        @Override
        protected boolean engineVerify(byte[] sigBytes) {
            throw new UnsupportedOperationException();
        }

        @Override
        @Deprecated
        protected void engineSetParameter(String param, Object value) {
            throw new InvalidParameterException();
        }

        @Override
        @Deprecated
        protected Object engineGetParameter(String param) {
            return null;
        }
    }
}
