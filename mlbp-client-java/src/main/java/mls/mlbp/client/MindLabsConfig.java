package mls.mlbp.client;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Everything {@link MindLabs#connect} needs. All of it comes from the MindLabs BP admin
 * except your private key, which never leaves your server.
 *
 * <pre>{@code
 * MindLabsConfig config = MindLabsConfig.builder()
 *         .baseUrl("https://tapi.example.com")
 *         .environment("sandbox")
 *         .partnerId("agent-1010001064")
 *         .clientCertificatePem(Path.of("client.crt"), Path.of("client.key"))  // or clientCertificateP12(...)
 *         .trustedCaPem(Path.of("server-ca.pem"))                             // optional
 *         .clientSecret(System.getenv("MINDLABS_CLIENT_SECRET"))
 *         .serverSigningKey("bp-hs-2026-01", Files.readString(Path.of("bp-server-signing.pem")))
 *         .build();
 * }</pre>
 */
public final class MindLabsConfig {

    private static final Pattern PARTNER = Pattern.compile("agent-[1-9][0-9]{0,18}");
    private static final Pattern KID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    private final MlbpClientConfig client;
    private final String partnerId;
    private final MlbpClientSigner signer;
    private final byte[] certificateThumbprint;
    private final byte[] clientSecret;
    private final Map<String, PublicKey> serverSigningKeys;

    private MindLabsConfig(Builder b) {
        this.partnerId = b.partnerId;
        this.signer = b.signer;
        this.certificateThumbprint = b.thumbprint;
        this.clientSecret = b.secret;
        this.serverSigningKeys = Collections.unmodifiableMap(new LinkedHashMap<>(b.serverKeys));
        SSLContext ssl = MlbpClientConfig.mtlsContext(b.keyStore, b.keyStorePassword, b.keyAlias, b.trustStore);
        this.client = new MlbpClientConfig(URI.create(b.baseUrl), b.environment, ssl, b.connectTimeout,
                b.requestTimeout, b.maxRetries, null, b.clockSkew);
    }

    public static Builder builder() {
        return new Builder();
    }

    public MlbpClientConfig clientConfig() {
        return client;
    }

    public String partnerId() {
        return partnerId;
    }

    MlbpClientSigner signer() {
        return signer;
    }

    byte[] certificateThumbprint() {
        return certificateThumbprint.clone();
    }

    byte[] clientSecret() {
        return clientSecret.clone();
    }

    PublicKey serverSigningKey(String kid) {
        return kid == null ? null : serverSigningKeys.get(kid);
    }

    @Override
    public String toString() {
        return "MindLabsConfig[" + client.baseUrl() + ", " + client.environment() + ", " + partnerId
                + ", serverKids=" + serverSigningKeys.keySet() + "]";
    }

    public static final class Builder {
        private String baseUrl;
        private String environment;
        private String partnerId;
        private KeyStore keyStore;
        private char[] keyStorePassword;
        private String keyAlias;
        private MlbpClientSigner signer;
        private MlbpClientSigner customSigner;
        private byte[] thumbprint;
        private KeyStore trustStore;
        private byte[] secret;
        private final Map<String, PublicKey> serverKeys = new LinkedHashMap<>();
        private Duration connectTimeout;
        private Duration requestTimeout;
        private Duration clockSkew;
        private int maxRetries = 2;

        private Builder() {
        }

        public Builder baseUrl(String v) {
            baseUrl = v;
            return this;
        }

        /** sandbox | uat | production */
        public Builder environment(String v) {
            environment = v;
            return this;
        }

        /** {@code agent-<id>}, given with the client secret. */
        public Builder partnerId(String v) {
            partnerId = v;
            return this;
        }

        /** PKCS12 bundle holding the MindLabs-issued certificate and its private key. */
        public Builder clientCertificateP12(Path p12, char[] password) {
            try (InputStream in = Files.newInputStream(p12)) {
                KeyStore ks = KeyStore.getInstance("PKCS12");
                ks.load(in, password);
                return identity(ks, password);
            } catch (IOException | GeneralSecurityException e) {
                throw new IllegalArgumentException("cannot read client PKCS12 " + p12, e);
            }
        }

        /**
         * PEM certificate (chain) issued by MindLabs + the unencrypted PKCS#8 private key
         * written by {@link MindLabs#createCrfRequest}.
         */
        public Builder clientCertificatePem(Path certificatePem, Path privateKeyPem) {
            try {
                Collection<? extends Certificate> chain = certificates(certificatePem);
                if (chain.isEmpty()) {
                    throw new IllegalArgumentException("no certificate in " + certificatePem);
                }
                PrivateKey key = privateKey(Files.readString(privateKeyPem, StandardCharsets.US_ASCII));
                char[] pw = Base64.getEncoder().encodeToString(MlbpCrypto.newNonce()).toCharArray();
                KeyStore ks = KeyStore.getInstance("PKCS12");
                ks.load(null, null);
                ks.setKeyEntry("client", key, pw, chain.toArray(new Certificate[0]));
                return identity(ks, pw);
            } catch (IOException | GeneralSecurityException e) {
                throw new IllegalArgumentException("cannot load client certificate / key", e);
            }
        }

        /**
         * Client certificate and key from any loaded JCA key store: a PKCS#11 HSM token,
         * Windows-MY, a PKCS12 you loaded yourself. The key is used where it lives (mTLS
         * and the ClientHello signature both go through its provider), so a
         * non-extractable HSM key works.
         *
         * @param alias the key entry to use; null if the store holds exactly one key
         */
        public Builder clientKeyStore(KeyStore ks, char[] password, String alias) {
            try {
                return identity(ks, password, alias);
            } catch (GeneralSecurityException e) {
                throw new IllegalArgumentException("cannot use client key store", e);
            }
        }

        /**
         * Client key on a PKCS#11 token (HSM, smart card, SoftHSM) through the JDK's SunPKCS11
         * provider. {@code providerConfig} is a SunPKCS11 config file, e.g.
         * <pre>
         * name = mindlabs
         * library = /usr/lib/softhsm/libsofthsm2.so
         * slot = 0
         * </pre>
         * The certificate issued by MindLabs must be stored on the token next to the key,
         * under {@code alias}.
         */
        public Builder pkcs11(Path providerConfig, char[] pin, String alias) {
            try {
                java.security.Provider base = java.security.Security.getProvider("SunPKCS11");
                if (base == null) {
                    throw new IllegalStateException("SunPKCS11 provider not available in this JVM");
                }
                java.security.Provider p = base.configure(providerConfig.toAbsolutePath().toString());
                java.security.Security.addProvider(p);
                KeyStore ks = KeyStore.getInstance("PKCS11", p);
                ks.load(null, pin);
                return identity(ks, pin, alias);
            } catch (IOException | GeneralSecurityException e) {
                throw new IllegalArgumentException("cannot open PKCS#11 token from " + providerConfig, e);
            }
        }

        /**
         * Replaces the ClientHello signer, for a key JCA cannot reach (a cloud KMS, a signing
         * service). Its public key must be the client certificate's. The client certificate
         * and a key for mTLS are still needed from one of the other identity methods.
         */
        public Builder handshakeSigner(MlbpClientSigner signer) {
            customSigner = Objects.requireNonNull(signer, "signer");
            return this;
        }

        /** CA (PEM) that signed the server's TLS certificate; default: the JVM trust store. */
        public Builder trustedCaPem(Path caPem) {
            try {
                KeyStore ts = KeyStore.getInstance("PKCS12");
                ts.load(null, null);
                int i = 0;
                for (Certificate c : certificates(caPem)) {
                    ts.setCertificateEntry("ca-" + i++, c);
                }
                if (i == 0) {
                    throw new IllegalArgumentException("no certificate in " + caPem);
                }
                trustStore = ts;
                return this;
            } catch (IOException | GeneralSecurityException e) {
                throw new IllegalArgumentException("cannot load CA " + caPem, e);
            }
        }

        public Builder trustStoreP12(Path p12, char[] password) {
            try (InputStream in = Files.newInputStream(p12)) {
                KeyStore ts = KeyStore.getInstance("PKCS12");
                ts.load(in, password);
                trustStore = ts;
                return this;
            } catch (IOException | GeneralSecurityException e) {
                throw new IllegalArgumentException("cannot read trust store " + p12, e);
            }
        }

        /** base64url, 32 bytes; shown once to the BP admin when issued. */
        public Builder clientSecret(String base64Url) {
            byte[] raw;
            try {
                raw = Base64.getUrlDecoder().decode(Objects.requireNonNull(base64Url, "clientSecret").trim());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("clientSecret is not base64url");
            }
            if (raw.length != 32) {
                throw new IllegalArgumentException("clientSecret must be 32 bytes");
            }
            secret = raw;
            return this;
        }

        /** Pins a BP server signing key (EC P-256 "PUBLIC KEY" PEM). Add the next kid before a rotation. */
        public Builder serverSigningKey(String kid, String publicKeyPem) {
            if (kid == null || !KID.matcher(kid).matches()) {
                throw new IllegalArgumentException("bad server key id");
            }
            try {
                PublicKey k = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(pem(publicKeyPem,
                        "PUBLIC KEY")));
                if (((ECPublicKey) k).getParams().getCurve().getField().getFieldSize() != 256) {
                    throw new IllegalArgumentException("server signing key must be P-256");
                }
                serverKeys.put(kid, k);
                return this;
            } catch (GeneralSecurityException e) {
                throw new IllegalArgumentException("server signing key is not an EC public key PEM", e);
            }
        }

        public Builder connectTimeout(Duration v) {
            connectTimeout = v;
            return this;
        }

        public Builder requestTimeout(Duration v) {
            requestTimeout = v;
            return this;
        }

        public Builder clockSkew(Duration v) {
            clockSkew = v;
            return this;
        }

        public Builder maxRetries(int v) {
            maxRetries = v;
            return this;
        }

        public MindLabsConfig build() {
            if (partnerId == null || !PARTNER.matcher(partnerId).matches()) {
                throw new IllegalArgumentException("partnerId must look like agent-<id>");
            }
            if (keyStore == null) {
                throw new IllegalArgumentException("client certificate is required (clientCertificateP12 or -Pem)");
            }
            if (secret == null) {
                throw new IllegalArgumentException("clientSecret is required");
            }
            if (serverKeys.isEmpty()) {
                throw new IllegalArgumentException("pin at least one serverSigningKey");
            }
            Objects.requireNonNull(baseUrl, "baseUrl");
            if (customSigner != null) {
                if (!java.util.Arrays.equals(customSigner.publicKey().getEncoded(), signer.publicKey().getEncoded())) {
                    throw new IllegalArgumentException("handshakeSigner key is not the client certificate's key");
                }
                try {
                    MlbpClientSigner.probe(customSigner);
                } catch (GeneralSecurityException e) {
                    throw new IllegalArgumentException("handshakeSigner failed its self-test", e);
                }
                signer = customSigner;
            }
            return new MindLabsConfig(this);
        }

        private Builder identity(KeyStore ks, char[] password) throws GeneralSecurityException {
            return identity(ks, password, null);
        }

        private Builder identity(KeyStore ks, char[] password, String wanted) throws GeneralSecurityException {
            String alias = wanted;
            if (alias == null) {
                for (Enumeration<String> e = ks.aliases(); e.hasMoreElements(); ) {
                    String a = e.nextElement();
                    if (ks.isKeyEntry(a)) {
                        if (alias != null) {
                            throw new IllegalArgumentException(
                                    "client key store holds more than one private key: name the alias");
                        }
                        alias = a;
                    }
                }
                if (alias == null) {
                    throw new IllegalArgumentException("client key store holds no private key");
                }
            } else if (!ks.isKeyEntry(alias)) {
                throw new IllegalArgumentException("client key store has no private key under alias " + alias);
            }
            Key key = ks.getKey(alias, password);
            Certificate cert = ks.getCertificate(alias);
            if (!(key instanceof PrivateKey pk) || !(cert instanceof X509Certificate x509)) {
                throw new IllegalArgumentException("client key store entry is not a private key + X.509 certificate");
            }
            MlbpClientSigner s = MlbpClientSigner.of(pk, x509.getPublicKey());
            MlbpClientSigner.probe(s);
            keyStore = ks;
            keyStorePassword = password;
            keyAlias = alias;
            signer = s;
            thumbprint = MlbpHandshake.sha256(x509.getEncoded());
            return this;
        }

        private static Collection<? extends Certificate> certificates(Path pem) throws IOException, GeneralSecurityException {
            try (InputStream in = Files.newInputStream(pem)) {
                return CertificateFactory.getInstance("X.509").generateCertificates(in);
            }
        }

        private static PrivateKey privateKey(String text) throws GeneralSecurityException {
            if (text.contains("ENCRYPTED PRIVATE KEY") || text.contains("BEGIN EC PRIVATE KEY")
                    || text.contains("BEGIN RSA PRIVATE KEY")) {
                throw new IllegalArgumentException("private key must be unencrypted PKCS#8 (BEGIN PRIVATE KEY); "
                        + "or use clientCertificateP12");
            }
            byte[] der = pem(text, "PRIVATE KEY");
            try {
                for (String alg : new String[]{"EC", "RSA"}) {
                    try {
                        return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
                    } catch (GeneralSecurityException ignored) {
                        // try the next algorithm
                    }
                }
                throw new GeneralSecurityException("private key is neither EC nor RSA PKCS#8");
            } finally {
                Arrays.fill(der, (byte) 0);
            }
        }

        static byte[] pem(String text, String type) {
            String begin = "-----BEGIN " + type + "-----", end = "-----END " + type + "-----";
            int a = text == null ? -1 : text.indexOf(begin);
            int z = a < 0 ? -1 : text.indexOf(end, a);
            if (a < 0 || z < 0) {
                throw new IllegalArgumentException("not a PEM " + type);
            }
            return Base64.getMimeDecoder().decode(text.substring(a + begin.length(), z));
        }
    }
}
