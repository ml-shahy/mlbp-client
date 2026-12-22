package mls.mlbp.client.spring;

import mls.mlbp.client.MlbpClient;
import mls.mlbp.client.MlbpCrypto;
import mls.mlbp.client.MlbpSessionProvider;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import javax.net.ssl.SSLContext;

import static org.assertj.core.api.Assertions.assertThat;

class MlbpClientAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MlbpClientAutoConfiguration.class));

    @Test
    void backsOffWithoutBaseUrl() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(MlbpClient.class));
    }

    @Test
    void createsClientFromProperties() {
        runner.withBean("mlbpSslContext", SSLContext.class, MlbpClientAutoConfigurationTest::defaultSsl)
                .withPropertyValues(
                        "mlbp.client.base-url=https://bp.example.test",
                        "mlbp.client.environment=sandbox",
                        "mlbp.client.session.partner-id=partner-1",
                        "mlbp.client.session.session-id=sess-0001-abcdef",
                        "mlbp.client.session.key-id=key-0001",
                        "mlbp.client.session.access-token=token-token-token-token-token-token",
                        "mlbp.client.session.c2s-key=" + MlbpCrypto.b64(new byte[32]),
                        "mlbp.client.session.s2c-key=" + MlbpCrypto.b64(new byte[]{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(MlbpClient.class);
                    assertThat(ctx).hasSingleBean(MlbpSessionProvider.class);
                });
    }

    private static SSLContext defaultSsl() {
        try {
            return SSLContext.getDefault();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void failsFastWithoutKeyStore() {
        runner.withPropertyValues("mlbp.client.base-url=https://bp.example.test", "mlbp.client.environment=sandbox")
                .run(ctx -> assertThat(ctx).hasFailed());
    }
}
