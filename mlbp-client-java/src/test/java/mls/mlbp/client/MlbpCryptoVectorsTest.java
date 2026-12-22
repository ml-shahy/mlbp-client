package mls.mlbp.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HexFormat;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MlbpCryptoVectorsTest {

    private static JsonNode vectors() throws Exception {
        return new ObjectMapper().readTree(Path.of(System.getProperty("mlbp.vectors")).toFile());
    }

    @Test
    void matchesSharedVectors() throws Exception {
        for (JsonNode v : vectors().get("vectors")) {
            JsonNode c = v.get("context");
            MlbpCrypto.AadContext ctx = new MlbpCrypto.AadContext(c.get("environment").asText(),
                    c.get("partner_id").asText(), c.get("session_id").asText(), c.get("key_id").asText(),
                    c.get("http_method").asText(), c.get("external_path").asText());
            JsonNode rq = v.get("request");
            JsonNode rs = v.get("response");

            byte[] aad = MlbpCrypto.requestAad(ctx, rq.get("message_id").asText(), rq.get("timestamp").asLong());
            assertThat(HexFormat.of().formatHex(aad)).isEqualTo(rq.get("aad_hex").asText());
            MlbpCrypto.Sealed s = MlbpCrypto.encrypt(key(v, "c2s_key"), MlbpCrypto.unb64(rq.get("nonce").asText()),
                    aad, rq.get("plaintext").asText().getBytes(StandardCharsets.UTF_8));
            assertThat(MlbpCrypto.b64(s.ciphertext())).isEqualTo(rq.get("ciphertext").asText());
            assertThat(MlbpCrypto.b64(s.tag())).isEqualTo(rq.get("tag").asText());

            byte[] raad = MlbpCrypto.responseAad(ctx, rs.get("message_id").asText(), rs.get("timestamp").asLong(),
                    rs.get("status").asInt(), rq.get("message_id").asText());
            assertThat(HexFormat.of().formatHex(raad)).isEqualTo(rs.get("aad_hex").asText());
            byte[] plain = MlbpCrypto.decrypt(key(v, "s2c_key"), MlbpCrypto.unb64(rs.get("nonce").asText()), raad,
                    MlbpCrypto.unb64(rs.get("ciphertext").asText()), MlbpCrypto.unb64(rs.get("tag").asText()));
            assertThat(new String(plain, StandardCharsets.UTF_8)).isEqualTo(rs.get("plaintext").asText());

            // A response AAD with a different status must not verify.
            byte[] wrongStatus = MlbpCrypto.responseAad(ctx, rs.get("message_id").asText(),
                    rs.get("timestamp").asLong(), 299, rq.get("message_id").asText());
            assertThatThrownBy(() -> MlbpCrypto.decrypt(key(v, "s2c_key"), MlbpCrypto.unb64(rs.get("nonce").asText()),
                    wrongStatus, MlbpCrypto.unb64(rs.get("ciphertext").asText()),
                    MlbpCrypto.unb64(rs.get("tag").asText()))).isInstanceOf(AEADBadTagException.class);
        }
    }

    @Test
    void rejectsPaddedBase64AndNonCanonicalIds() {
        assertThatThrownBy(() -> MlbpCrypto.unb64("AA==")).isInstanceOf(IllegalArgumentException.class);
        MlbpCrypto.AadContext bad = new MlbpCrypto.AadContext("sandbox", "partner 1", "sess-0001", "key-0001", "POST", "/x");
        assertThatThrownBy(() -> MlbpCrypto.requestAad(bad, "m", 1)).isInstanceOf(IllegalArgumentException.class);
    }

    private static SecretKey key(JsonNode v, String f) {
        return new SecretKeySpec(MlbpCrypto.unb64(v.get(f).asText()), "AES");
    }

    /** Client side of the handshake vector: client private key x server public key. */
    @Test
    void matchesSharedHandshakeVector() throws Exception {
        JsonNode v = vectors().get("handshake");
        JsonNode e = v.get("expected");
        HexFormat hex = HexFormat.of();
        String env = v.get("environment").asText(), partner = v.get("partner_id").asText();
        String hsId = v.get("client_handshake_id").asText();
        String sid = v.get("session_id").asText(), kid = v.get("key_id").asText();
        byte[] cn = hex.parseHex(v.get("client_nonce_hex").asText());
        byte[] sn = hex.parseHex(v.get("server_nonce_hex").asText());
        byte[] thumb = hex.parseHex(v.get("client_certificate_thumbprint_hex").asText());
        java.security.PrivateKey csk = MlbpHandshake.x25519Private(hex.parseHex(v.get("client_x25519_private_hex").asText()));
        byte[] cepk = MlbpHandshake.rawPublicOf(csk);
        byte[] sepk = hex.parseHex(e.get("server_ephemeral_public_key_hex").asText());
        assertThat(hex.formatHex(cepk)).isEqualTo(e.get("client_ephemeral_public_key_hex").asText());

        assertThat(hex.formatHex(MlbpHandshake.clientHelloSignedBytes(env, partner, hsId, cn, cepk, thumb,
                MlbpHandshake.SUITE, v.get("issued_at").asLong()))).isEqualTo(e.get("client_hello_signed_bytes_hex").asText());
        byte[] tb = MlbpHandshake.transcriptBytes(env, partner, hsId, thumb, cn, cepk, sn, sepk, sid, kid,
                MlbpHandshake.SUITE, v.get("server_identity").asText(), v.get("server_signing_kid").asText(),
                v.get("transcript_time").asLong());
        assertThat(hex.formatHex(tb)).isEqualTo(e.get("transcript_bytes_hex").asText());
        byte[] th = MlbpHandshake.sha256(tb);
        assertThat(hex.formatHex(th)).isEqualTo(e.get("transcript_hash_hex").asText());
        assertThat(hex.formatHex(MlbpHandshake.serverSignedBytes(th))).isEqualTo(e.get("server_signed_bytes_hex").asText());

        byte[] z = MlbpHandshake.agree(csk, sepk);
        assertThat(hex.formatHex(z)).isEqualTo(e.get("shared_secret_hex").asText());
        MlbpHandshake.SessionKeys k = MlbpHandshake.deriveSessionKeys(z, cn, sn, th, env, partner, sid, kid);
        assertThat(hex.formatHex(k.c2s())).isEqualTo(e.get("c2s_key_hex").asText());
        assertThat(hex.formatHex(k.s2c())).isEqualTo(e.get("s2c_key_hex").asText());
        assertThat(hex.formatHex(k.confirmClient())).isEqualTo(e.get("confirm_client_key_hex").asText());
        assertThat(hex.formatHex(k.confirmServer())).isEqualTo(e.get("confirm_server_key_hex").asText());
        assertThat(hex.formatHex(k.control())).isEqualTo(e.get("control_key_hex").asText());
        assertThat(hex.formatHex(MlbpHandshake.credentialProof(MlbpCrypto.unb64(v.get("client_secret").asText()), th)))
                .isEqualTo(e.get("credential_proof_hex").asText());
        byte[] cf = MlbpHandshake.clientFinish(k.confirmClient(), th);
        assertThat(hex.formatHex(cf)).isEqualTo(e.get("client_finish_hex").asText());
        assertThat(hex.formatHex(MlbpHandshake.serverFinish(k.confirmServer(), th, cf)))
                .isEqualTo(e.get("server_finish_hex").asText());
    }
}
