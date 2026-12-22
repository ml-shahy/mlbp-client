package mls.mlbp.client.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * <pre>
 * mlbp.client.base-url=https://tapi.example.com
 * mlbp.client.environment=sandbox
 * mlbp.client.key-store=/etc/partner/client.p12
 * mlbp.client.key-store-password=${MLBP_KEYSTORE_PASSWORD}
 * mlbp.client.trust-store=/etc/partner/server-ca.p12        # optional
 * mlbp.client.trust-store-password=${MLBP_TRUSTSTORE_PASSWORD}
 * mlbp.client.session.partner-id=partner-1
 * mlbp.client.session.session-id=...
 * mlbp.client.session.key-id=...
 * mlbp.client.session.access-token=${MLBP_ACCESS_TOKEN}
 * mlbp.client.session.c2s-key=${MLBP_C2S_KEY}
 * mlbp.client.session.s2c-key=${MLBP_S2C_KEY}
 * </pre>
 * or, with the handshake (recommended; gives a {@code MindLabsTransactionUnit} bean):
 * <pre>
 * mlbp.client.base-url=https://tapi.example.com
 * mlbp.client.environment=sandbox
 * mlbp.client.handshake.partner-id=agent-1010001064
 * mlbp.client.handshake.certificate-pem=/etc/partner/client.crt   # or mlbp.client.key-store (PKCS12)
 * mlbp.client.handshake.private-key-pem=/etc/partner/client.key
 * mlbp.client.handshake.trusted-ca-pem=/etc/partner/server-ca.pem # optional
 * mlbp.client.handshake.client-secret=${MINDLABS_CLIENT_SECRET}
 * mlbp.client.handshake.server-signing-kid=bp-hs-2026-01
 * mlbp.client.handshake.server-signing-key-file=/etc/partner/bp-server-signing.pem
 * mlbp.client.handshake.username=${MINDLABS_API_USER}
 * mlbp.client.handshake.password=${MINDLABS_API_PASSWORD}
 * </pre>
 * Keep passwords, tokens and keys in environment variables or a secret store, never in
 * a committed properties file.
 */
@ConfigurationProperties(prefix = "mlbp.client")
public class MlbpClientProperties {

    private String baseUrl;
    private String environment;
    private String keyStore;
    private String keyStorePassword;
    private String trustStore;
    private String trustStorePassword;
    private Duration connectTimeout = Duration.ofSeconds(5);
    private Duration requestTimeout = Duration.ofSeconds(30);
    private int maxRetries = 2;
    private Duration retryBackoff = Duration.ofMillis(500);
    private Duration clockSkew = Duration.ofSeconds(120);
    private final Session session = new Session();
    private final Handshake handshake = new Handshake();

    /**
     * MLBP-4.1 handshake + login (the {@code MindLabsTransactionUnit} bean). Uses
     * {@code key-store} (PKCS12) or {@code certificate-pem} + {@code private-key-pem}.
     */
    public static class Handshake {
        private String partnerId;
        private String clientSecret;
        private String serverSigningKid;
        private String serverSigningKeyFile;
        private String certificatePem;
        private String privateKeyPem;
        private String trustedCaPem;
        private String username;
        private String password;

        public String getPartnerId() { return partnerId; }
        public void setPartnerId(String v) { partnerId = v; }
        public String getClientSecret() { return clientSecret; }
        public void setClientSecret(String v) { clientSecret = v; }
        public String getServerSigningKid() { return serverSigningKid; }
        public void setServerSigningKid(String v) { serverSigningKid = v; }
        public String getServerSigningKeyFile() { return serverSigningKeyFile; }
        public void setServerSigningKeyFile(String v) { serverSigningKeyFile = v; }
        public String getCertificatePem() { return certificatePem; }
        public void setCertificatePem(String v) { certificatePem = v; }
        public String getPrivateKeyPem() { return privateKeyPem; }
        public void setPrivateKeyPem(String v) { privateKeyPem = v; }
        public String getTrustedCaPem() { return trustedCaPem; }
        public void setTrustedCaPem(String v) { trustedCaPem = v; }
        public String getUsername() { return username; }
        public void setUsername(String v) { username = v; }
        public String getPassword() { return password; }
        public void setPassword(String v) { password = v; }
    }

    /** Pre-provisioned session (until the MLBP-4.1 handshake is available). */
    public static class Session {
        private String partnerId;
        private String sessionId;
        private String keyId;
        private String accessToken;
        private String c2sKey;
        private String s2cKey;

        public String getPartnerId() { return partnerId; }
        public void setPartnerId(String v) { partnerId = v; }
        public String getSessionId() { return sessionId; }
        public void setSessionId(String v) { sessionId = v; }
        public String getKeyId() { return keyId; }
        public void setKeyId(String v) { keyId = v; }
        public String getAccessToken() { return accessToken; }
        public void setAccessToken(String v) { accessToken = v; }
        public String getC2sKey() { return c2sKey; }
        public void setC2sKey(String v) { c2sKey = v; }
        public String getS2cKey() { return s2cKey; }
        public void setS2cKey(String v) { s2cKey = v; }
    }

    public String getBaseUrl() { return baseUrl; }
    public void setBaseUrl(String v) { baseUrl = v; }
    public String getEnvironment() { return environment; }
    public void setEnvironment(String v) { environment = v; }
    public String getKeyStore() { return keyStore; }
    public void setKeyStore(String v) { keyStore = v; }
    public String getKeyStorePassword() { return keyStorePassword; }
    public void setKeyStorePassword(String v) { keyStorePassword = v; }
    public String getTrustStore() { return trustStore; }
    public void setTrustStore(String v) { trustStore = v; }
    public String getTrustStorePassword() { return trustStorePassword; }
    public void setTrustStorePassword(String v) { trustStorePassword = v; }
    public Duration getConnectTimeout() { return connectTimeout; }
    public void setConnectTimeout(Duration v) { connectTimeout = v; }
    public Duration getRequestTimeout() { return requestTimeout; }
    public void setRequestTimeout(Duration v) { requestTimeout = v; }
    public int getMaxRetries() { return maxRetries; }
    public void setMaxRetries(int v) { maxRetries = v; }
    public Duration getRetryBackoff() { return retryBackoff; }
    public void setRetryBackoff(Duration v) { retryBackoff = v; }
    public Duration getClockSkew() { return clockSkew; }
    public void setClockSkew(Duration v) { clockSkew = v; }
    public Session getSession() { return session; }
    public Handshake getHandshake() { return handshake; }
}
