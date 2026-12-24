package mls.mlbp.client;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Objects;
import java.util.Set;

/**
 * Connection settings.
 *
 * @param baseUrl     scheme + host (+ port) only, e.g. {@code https://tapi.example.com}; no path
 * @param environment sandbox | uat | production (bound into every message)
 * @param sslContext  TLS 1.3 context holding the partner's client certificate (mTLS)
 * @param maxRetries  extra attempts after a transport failure or 5xx (same idempotency key,
 *                    fresh message id)
 */
public record MlbpClientConfig(URI baseUrl, String environment, SSLContext sslContext,
                               Duration connectTimeout, Duration requestTimeout,
                               int maxRetries, Duration retryBackoff, Duration clockSkew) {

    public static final Set<String> ENVIRONMENTS = Set.of("sandbox", "uat", "production");

    public MlbpClientConfig {
        Objects.requireNonNull(baseUrl, "baseUrl");
        Objects.requireNonNull(sslContext, "sslContext");
        if (!"https".equals(baseUrl.getScheme())) {
            throw new IllegalArgumentException("baseUrl must be https");
        }
        if (baseUrl.getRawPath() != null && !baseUrl.getRawPath().isEmpty() && !"/".equals(baseUrl.getRawPath())
                || baseUrl.getRawQuery() != null) {
            throw new IllegalArgumentException("baseUrl must not contain a path or query (the path is bound into the AAD)");
        }
        if (!ENVIRONMENTS.contains(environment)) {
            throw new IllegalArgumentException("environment must be one of " + ENVIRONMENTS);
        }
        if (maxRetries < 0 || maxRetries > 5) {
            throw new IllegalArgumentException("maxRetries must be 0..5");
        }
        connectTimeout = connectTimeout == null ? Duration.ofSeconds(5) : connectTimeout;
        requestTimeout = requestTimeout == null ? Duration.ofSeconds(30) : requestTimeout;
        retryBackoff = retryBackoff == null ? Duration.ofMillis(500) : retryBackoff;
        clockSkew = clockSkew == null ? Duration.ofSeconds(120) : clockSkew;
    }

    public static MlbpClientConfig of(String baseUrl, String environment, SSLContext sslContext) {
        return new MlbpClientConfig(URI.create(baseUrl), environment, sslContext, null, null, 2, null, null);
    }

    /**
     * TLS 1.3 context for mTLS.
     *
     * @param keyStore   PKCS12 with the partner's client certificate and private key
     * @param trustStore PKCS12 with the server CA, or null for the JVM default trust store
     */
    public static SSLContext mtlsContext(Path keyStore, char[] keyStorePassword,
                                         Path trustStore, char[] trustStorePassword) {
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(keyStore)) {
                ks.load(in, keyStorePassword);
            }
            KeyStore ts = null;
            if (trustStore != null) {
                ts = KeyStore.getInstance("PKCS12");
                try (InputStream in = Files.newInputStream(trustStore)) {
                    ts.load(in, trustStorePassword);
                }
            }
            return mtlsContext(ks, keyStorePassword, ts);
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("could not build mTLS context", e);
        }
    }

    /** TLS 1.3 context from loaded key stores; trustStore null means the JVM default trust store. */
    public static SSLContext mtlsContext(KeyStore ks, char[] keyStorePassword, KeyStore trustStore) {
        return mtlsContext(ks, keyStorePassword, null, trustStore);
    }

    /**
     * As above, presenting only the key entry {@code alias} (null: let JSSE choose), so a
     * token or store holding other keys never offers the wrong certificate.
     */
    public static SSLContext mtlsContext(KeyStore ks, char[] keyStorePassword, String alias, KeyStore trustStore) {
        try {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, keyStorePassword);
            javax.net.ssl.KeyManager[] kms = kmf.getKeyManagers();
            if (alias != null) {
                for (int i = 0; i < kms.length; i++) {
                    if (kms[i] instanceof javax.net.ssl.X509KeyManager x) {
                        kms[i] = new FixedAliasKeyManager(x, alias);
                    }
                }
            }

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            if (trustStore != null) {
                tmf.init(trustStore);
            } else {
                tmf.init((KeyStore) null);
            }
            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(kms, tmf.getTrustManagers(), null);
            return ctx;
        } catch (Exception e) {
            throw new IllegalStateException("could not build mTLS context", e);
        }
    }

    /** Offers one key entry only. */
    static final class FixedAliasKeyManager extends javax.net.ssl.X509ExtendedKeyManager {
        private final javax.net.ssl.X509KeyManager delegate;
        private final String alias;

        FixedAliasKeyManager(javax.net.ssl.X509KeyManager delegate, String alias) {
            this.delegate = delegate;
            this.alias = alias;
        }

        private String pick(String[] keyTypes) {
            java.security.PrivateKey k = delegate.getPrivateKey(alias);
            if (k == null) {
                return null;
            }
            if (keyTypes == null) {
                return alias;
            }
            for (String t : keyTypes) {
                if (t.equals(k.getAlgorithm()) || t.startsWith(k.getAlgorithm() + "_")) {
                    return alias;
                }
            }
            return null;
        }

        @Override
        public String chooseClientAlias(String[] keyType, java.security.Principal[] issuers, java.net.Socket socket) {
            return pick(keyType);
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, java.security.Principal[] issuers,
                                              javax.net.ssl.SSLEngine engine) {
            return pick(keyType);
        }

        @Override
        public String[] getClientAliases(String keyType, java.security.Principal[] issuers) {
            return pick(new String[]{keyType}) == null ? null : new String[]{alias};
        }

        @Override
        public String chooseServerAlias(String keyType, java.security.Principal[] issuers, java.net.Socket socket) {
            return null;
        }

        @Override
        public String[] getServerAliases(String keyType, java.security.Principal[] issuers) {
            return null;
        }

        @Override
        public java.security.cert.X509Certificate[] getCertificateChain(String a) {
            return alias.equals(a) ? delegate.getCertificateChain(a) : null;
        }

        @Override
        public java.security.PrivateKey getPrivateKey(String a) {
            return alias.equals(a) ? delegate.getPrivateKey(a) : null;
        }
    }
}
