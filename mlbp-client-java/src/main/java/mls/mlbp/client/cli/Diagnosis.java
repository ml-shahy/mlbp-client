package mls.mlbp.client.cli;

import mls.mlbp.client.MindLabsLoginException;
import mls.mlbp.client.MlbpException;

import javax.net.ssl.SSLHandshakeException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.util.ArrayList;
import java.util.List;

/** Turns a failure in a given phase into a plain explanation and what to try. */
final class Diagnosis {

    /** Where the CLI was when it failed. Handshake steps use the SDK's step names. */
    enum Phase {
        CONFIG, CERTIFICATE, IDENTITY, DNS, TLS, EPHEMERAL_KEY, SIGN_HELLO, SERVER_HELLO, VERIFY_SERVER,
        DERIVE_KEYS, CLIENT_SECRET, SERVER_FINISH, LOGIN, BALANCE, CSR
    }

    record Problem(String title, List<String> hints) {
    }

    /** A problem the code already explains in plain words: shown as is, with no technical hints. */
    static final class Plain extends RuntimeException {
        final List<String> hints;

        Plain(String title, String... hints) {
            super(title);
            this.hints = List.of(hints);
        }
    }

    private Diagnosis() {
    }

    static Problem explain(Phase phase, Throwable e) {
        if (e instanceof Plain p) {
            return new Problem(p.getMessage(), p.hints);
        }
        Throwable root = root(e);
        String msg = String.valueOf(e.getMessage());
        List<String> h = new ArrayList<>();

        if (e instanceof Term.Abort) {
            return new Problem("Cancelled (" + e.getMessage() + ")", h);
        }
        if (root instanceof NoSuchFileException nf) {
            h.add("Check the path in your settings file, or run: mlbpsdk --setup");
            return new Problem("File not found: " + nf.getFile(), h);
        }
        if (root instanceof AccessDeniedException ad) {
            h.add("Run as the user that owns the file, or fix its permissions.");
            return new Problem("Permission denied: " + ad.getFile(), h);
        }
        if (e instanceof MindLabsLoginException le) {
            switch (le.code()) {
                case "INVALID_LOGIN" -> h.add("Check the user name and password. Capital letters matter.");
                case "SESSION_REVOKED" -> h.add("Too many wrong passwords in one session. Wait, then try again "
                        + "with the right password.");
                default -> h.add("MindLabs said: " + le.code());
            }
            h.add("After several wrong tries the login is locked; MindLabs can then give you a new password.");
            return new Problem("Wrong user name or password", h);
        }
        if (e instanceof MlbpException.Protocol p) {
            return protocol(phase, p, h);
        }
        if (e instanceof MlbpException.Security) {
            return security(msg, h);
        }
        if (e instanceof MlbpException.OutcomeUnknown) {
            h.add("No verified answer after retries (timeout, connection reset or server error).");
            h.add("Check your network and try again in a minute.");
            return new Problem("MindLabs did not answer in time", h);
        }
        if (e instanceof TlsProbe.ClientCertificateRejected) {
            h.add("Your certificate may be expired, revoked, or issued for another environment.");
            h.add("Make sure it is the certificate MindLabs e-mailed for THIS environment, with its own key.");
            h.add("Ask MindLabs whether your certificate is active.");
            return new Problem("The server refused your client certificate", h);
        }
        if (root instanceof UnknownHostException) {
            h.add("Check base-url in the settings (scheme + host only, e.g. https://mlbp.example.com).");
            h.add("Check DNS / internet access from this machine.");
            return new Problem("Cannot find host " + root.getMessage(), h);
        }
        if (root instanceof ConnectException || root instanceof NoRouteToHostException
                || root instanceof HttpConnectTimeoutException
                || root instanceof SocketTimeoutException && phase == Phase.TLS && msg.contains("connect")) {
            if (msg.toLowerCase().contains("refused")) {
                h.add("Nothing answered at that address: the server may be down, or base-url has the wrong host/port.");
            }
            h.add("A firewall may block outbound HTTPS to MindLabs.");
            h.add("If you use a proxy, the MindLabs host must be reachable directly (mTLS cannot pass "
                    + "TLS-inspecting proxies).");
            return new Problem("Cannot connect to the MindLabs server", h);
        }
        if (root instanceof SocketTimeoutException || root instanceof HttpTimeoutException) {
            h.add("The network or the server is slow. Try again; if it persists, contact MindLabs.");
            return new Problem("Timed out waiting for the server", h);
        }
        if (e instanceof SSLHandshakeException || root instanceof SSLHandshakeException
                || root instanceof java.security.cert.CertificateException) {
            return tls(root.getMessage() == null ? msg : root.getMessage(), h);
        }
        if (e instanceof IllegalArgumentException || e instanceof IllegalStateException && phase == Phase.CONFIG) {
            return config(msg, h);
        }
        if (phase == Phase.CERTIFICATE) {
            h.add("Point 'certificate' at the .crt.pem file MindLabs e-mailed (or 'p12' at your bundle).");
            return new Problem("Cannot read the client certificate: " + msg, h);
        }
        h.add("Run again with --verbose for the technical details.");
        return new Problem(e.getClass().getSimpleName() + ": " + msg, h);
    }

    private static Problem protocol(Phase phase, MlbpException.Protocol p, List<String> h) {
        String code = p.code();
        switch (code) {
            case "UNAUTHORIZED", "FORBIDDEN" -> {
                if (phase == Phase.CLIENT_SECRET || phase == Phase.SERVER_FINISH) {
                    h.add("The secret code is wrong or no longer valid. Run mlbpsdk --setup and enter the code "
                            + "MindLabs sent you, or ask MindLabs for a new one.");
                } else {
                    h.add("MindLabs did not accept this partner id + certificate + environment.");
                    h.add("Check partner-id (agent-<digits>) and environment (sandbox | uat | production).");
                    h.add("The certificate must be registered for this partner and still ACTIVE.");
                }
            }
            case "SESSION_LIMIT_REACHED" -> h.add("Too many open sessions for this partner. Close other "
                    + "clients or wait for idle sessions to expire (15 min).");
            case "REPLAY_REJECTED", "HANDSHAKE_TIMEOUT" -> h.add("Check this machine's clock (NTP); it must be "
                    + "within 2 minutes of real time.");
            case "SESSION_RENEWAL_REQUIRED", "LOGIN_REQUIRED" -> h.add("The session ended. Run the command again.");
            case "INVALID_REQUEST", "INVALID_PAYLOAD" -> h.add("The server rejected the request format. Make sure "
                    + "this SDK version matches the server (see --version).");
            default -> h.add("Run again with --verbose for details, and share the time of the attempt with MindLabs.");
        }
        return new Problem("MindLabs rejected the request: " + code + " (HTTP " + p.httpStatus() + ")", h);
    }

    private static Problem security(String msg, List<String> h) {
        if (msg.contains("not pinned")) {
            h.add("server-signing-kid does not match the key the server uses. MindLabs may have rotated it:");
            h.add("ask for the current kid + public key and update server-signing-kid / server-signing-key.");
            return new Problem("Server signing key is not the one you pinned", h);
        }
        if (msg.contains("transcript_time") || msg.contains("timestamp") || msg.contains("skew")) {
            h.add("This machine's clock is off by more than 2 minutes. Enable NTP / time sync.");
            return new Problem("Clock difference with the server is too large", h);
        }
        h.add("The server could not prove it is MindLabs. Nothing secret was sent past this point.");
        h.add("Check server-signing-key / server-signing-kid against what MindLabs gave you.");
        h.add("If they are right, the connection may be intercepted: do not continue; contact MindLabs.");
        return new Problem("Security check failed: " + msg, h);
    }

    private static Problem tls(String msg, List<String> h) {
        if (msg.contains("PKIX") || msg.contains("unable to find valid certification path")) {
            h.add("Your machine does not trust the SERVER's certificate.");
            h.add("Leave 'trusted-ca' empty (the server uses a public CA) - do NOT put mlbp-issuing-ca.pem there.");
            h.add("A TLS-inspecting proxy or antivirus can cause this too: bypass it for the MindLabs host.");
            return new Problem("Server certificate is not trusted", h);
        }
        if (msg.contains("No subject alternative") || msg.contains("No name matching")) {
            h.add("base-url must use the exact host name MindLabs gave you (not an IP address).");
            return new Problem("Server certificate does not match the host name", h);
        }
        if (msg.contains("protocol_version") || msg.contains("No appropriate protocol")) {
            h.add("TLS 1.3 is required. Use Java 17+ and connect without a TLS-downgrading proxy.");
            return new Problem("TLS 1.3 could not be negotiated", h);
        }
        if (msg.contains("certificate_required") || msg.contains("bad_certificate") || msg.contains("unknown_ca")
                || msg.contains("certificate_expired") || msg.contains("certificate_revoked")) {
            h.add("Your certificate may be expired, revoked, or issued for another environment.");
            return new Problem("The server refused your client certificate (" + msg + ")", h);
        }
        h.add("Run again with --verbose for the TLS details.");
        return new Problem("Secure connection failed: " + msg, h);
    }

    private static Problem config(String msg, List<String> h) {
        if (msg.contains("PKCS#8") || msg.contains("PRIVATE KEY")) {
            h.add("Convert the key: openssl pkcs8 -topk8 -nocrypt -in old.key -out client.key");
            h.add("or bundle certificate + key into a .p12 and set 'p12' instead.");
        } else if (msg.contains("do not match")) {
            h.add("Use the private key that was created together with the CSR for this certificate.");
        } else if (msg.contains("clientSecret") || msg.contains("client secret")) {
            h.add("The secret code is the 43-character code MindLabs sent you. Run mlbpsdk --setup to enter it again.");
        } else if (msg.contains("partnerId")) {
            h.add("partner-id looks like agent-1010001064.");
        } else if (msg.contains("server signing key") || msg.contains("serverSigningKey") || msg.contains("server key")) {
            h.add("server-signing-key must be the 'BEGIN PUBLIC KEY' PEM file from MindLabs.");
        } else if (msg.contains("PKCS12") || msg.contains("keystore") || msg.contains("password")) {
            h.add("Check the p12 path and password (" + SdkSettings.ENV_P12_PASSWORD + ").");
        } else {
            h.add("Fix the settings file, or run: mlbpsdk --setup");
        }
        return new Problem("Settings problem: " + msg, h);
    }

    private static Throwable root(Throwable e) {
        Throwable t = e;
        while (t.getCause() != null && t.getCause() != t) {
            t = t.getCause();
        }
        return t;
    }
}
