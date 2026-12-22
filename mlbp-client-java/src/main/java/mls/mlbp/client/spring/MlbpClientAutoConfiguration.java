package mls.mlbp.client.spring;

import mls.mlbp.client.MindLabs;
import mls.mlbp.client.MindLabsConfig;
import mls.mlbp.client.MindLabsTransactionUnit;
import mls.mlbp.client.MlbpClient;
import mls.mlbp.client.MlbpClientConfig;
import mls.mlbp.client.MlbpSession;
import mls.mlbp.client.MlbpSessionProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Two modes, both off unless {@code mlbp.client.base-url} is set:
 * <ul>
 *   <li>{@code mlbp.client.handshake.username} set: a {@link MindLabsTransactionUnit} bean
 *       (handshake + login on first use, logout on shutdown);</li>
 *   <li>otherwise: an {@link MlbpClient} over a pre-provisioned session
 *       ({@code mlbp.client.session.*}).</li>
 * </ul>
 * Every bean backs off if the application defines its own.
 */
@AutoConfiguration
@ConditionalOnProperty(prefix = "mlbp.client", name = "base-url")
@EnableConfigurationProperties(MlbpClientProperties.class)
public class MlbpClientAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "mlbp.client.handshake", name = "username")
    static class HandshakeMode {

        @Bean
        @ConditionalOnMissingBean
        public MindLabsConfig mindLabsConfig(MlbpClientProperties p) {
            MlbpClientProperties.Handshake h = p.getHandshake();
            MindLabsConfig.Builder b = MindLabsConfig.builder()
                    .baseUrl(p.getBaseUrl())
                    .environment(p.getEnvironment())
                    .partnerId(h.getPartnerId())
                    .clientSecret(h.getClientSecret())
                    .connectTimeout(p.getConnectTimeout())
                    .requestTimeout(p.getRequestTimeout())
                    .clockSkew(p.getClockSkew())
                    .maxRetries(p.getMaxRetries());
            if (h.getCertificatePem() != null) {
                if (h.getPrivateKeyPem() == null) {
                    throw new IllegalStateException("mlbp.client.handshake.private-key-pem is required with certificate-pem");
                }
                b.clientCertificatePem(Path.of(h.getCertificatePem()), Path.of(h.getPrivateKeyPem()));
            } else if (p.getKeyStore() != null) {
                b.clientCertificateP12(Path.of(p.getKeyStore()), chars(p.getKeyStorePassword()));
            } else {
                throw new IllegalStateException("set mlbp.client.handshake.certificate-pem + private-key-pem "
                        + "or mlbp.client.key-store");
            }
            if (h.getTrustedCaPem() != null) {
                b.trustedCaPem(Path.of(h.getTrustedCaPem()));
            } else if (p.getTrustStore() != null) {
                b.trustStoreP12(Path.of(p.getTrustStore()), chars(p.getTrustStorePassword()));
            }
            if (h.getServerSigningKeyFile() == null) {
                throw new IllegalStateException("mlbp.client.handshake.server-signing-key-file is required");
            }
            try {
                b.serverSigningKey(h.getServerSigningKid(), Files.readString(Path.of(h.getServerSigningKeyFile())));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return b.build();
        }

        /** Lazy: the first use connects, so a MindLabs outage does not stop the application starting. */
        @Bean(destroyMethod = "close")
        @Lazy
        @ConditionalOnMissingBean
        public MindLabsTransactionUnit mindLabsTransactionUnit(MindLabsConfig config, MlbpClientProperties p) {
            MlbpClientProperties.Handshake h = p.getHandshake();
            if (h.getPassword() == null) {
                throw new IllegalStateException("mlbp.client.handshake.password is required");
            }
            return MindLabs.connect(config, h.getUsername(), h.getPassword().toCharArray());
        }
    }

    /** Matches only while mlbp.client.handshake.username is absent (the sentinel value never occurs). */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "mlbp.client.handshake", name = "username", matchIfMissing = true,
            havingValue = "__static_session_mode__")
    static class StaticSessionMode {

        @Bean
        @ConditionalOnMissingBean(name = "mlbpSslContext")
        public SSLContext mlbpSslContext(MlbpClientProperties p) {
            if (p.getKeyStore() == null) {
                throw new IllegalStateException("mlbp.client.key-store (PKCS12 client certificate) is required for mTLS");
            }
            return MlbpClientConfig.mtlsContext(Path.of(p.getKeyStore()), chars(p.getKeyStorePassword()),
                    p.getTrustStore() == null ? null : Path.of(p.getTrustStore()), chars(p.getTrustStorePassword()));
        }

        @Bean
        @ConditionalOnMissingBean
        public MlbpSessionProvider mlbpSessionProvider(MlbpClientProperties p) {
            MlbpClientProperties.Session s = p.getSession();
            return new MlbpSessionProvider.Static(MlbpSession.of(s.getPartnerId(), s.getSessionId(), s.getKeyId(),
                    s.getAccessToken(), s.getC2sKey(), s.getS2cKey()));
        }

        @Bean
        @ConditionalOnMissingBean
        public MlbpClient mlbpClient(MlbpClientProperties p, MlbpSessionProvider sessions,
                                     @Qualifier("mlbpSslContext") SSLContext ssl) {
            MlbpClientConfig config = new MlbpClientConfig(URI.create(p.getBaseUrl()), p.getEnvironment(), ssl,
                    p.getConnectTimeout(), p.getRequestTimeout(), p.getMaxRetries(), p.getRetryBackoff(),
                    p.getClockSkew());
            return new MlbpClient(config, sessions);
        }
    }

    private static char[] chars(String s) {
        return s == null ? new char[0] : s.toCharArray();
    }
}
