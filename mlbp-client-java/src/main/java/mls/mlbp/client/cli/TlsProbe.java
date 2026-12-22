package mls.mlbp.client.cli;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks the transport on its own before the MLBP handshake, so a failure is reported as
 * DNS, network, server-trust or client-certificate trouble rather than a generic error:
 * TLS 1.3 with the partner certificate, hostname verification, then GET of the public
 * health endpoint over that channel.
 */
final class TlsProbe {

    static final String HEALTH_PATH = "/bp/api/v3/business-partners/health";
    private static final Pattern CN = Pattern.compile("(?:^|,\\s*)CN=([^,]+)");
    private static final Pattern O = Pattern.compile("(?:^|,\\s*)O=([^,]+)");

    private TlsProbe() {
    }

    record Channel(String protocol, String cipher, String serverName, String serverIssuer, int healthStatus) {
    }

    /** The server refused the client certificate (TLS alert, or the gateway's 400/403 page). */
    static final class ClientCertificateRejected extends IOException {
        ClientCertificateRejected(String message, Throwable cause) {
            super(message, cause);
        }
    }

    static String host(URI baseUrl) {
        return baseUrl.getHost();
    }

    static int port(URI baseUrl) {
        return baseUrl.getPort() < 0 ? 443 : baseUrl.getPort();
    }

    static InetAddress[] resolve(URI baseUrl) throws UnknownHostException {
        return InetAddress.getAllByName(host(baseUrl));
    }

    static Channel open(URI baseUrl, SSLContext tls, Duration connectTimeout, Duration readTimeout)
            throws IOException {
        String host = host(baseUrl);
        int port = port(baseUrl);
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(host, port), (int) connectTimeout.toMillis());
        raw.setSoTimeout((int) readTimeout.toMillis());
        try (SSLSocket s = (SSLSocket) tls.getSocketFactory().createSocket(raw, host, port, true)) {
            SSLParameters p = s.getSSLParameters();
            p.setProtocols(new String[]{"TLSv1.3"});
            p.setEndpointIdentificationAlgorithm("HTTPS"); // the certificate must name this host
            s.setSSLParameters(p);
            s.startHandshake();
            SSLSession session = s.getSession();
            String name = null, issuer = null;
            Certificate[] chain = session.getPeerCertificates();
            if (chain.length > 0 && chain[0] instanceof X509Certificate x) {
                name = first(CN, x.getSubjectX500Principal().getName());
                issuer = first(O, x.getIssuerX500Principal().getName());
                if (issuer == null) {
                    issuer = first(CN, x.getIssuerX500Principal().getName());
                }
            }

            // In TLS 1.3 the server judges the client certificate after the handshake, so its
            // verdict (an alert) only shows up on the first read.
            int status;
            String body;
            try {
                OutputStream out = s.getOutputStream();
                out.write(("GET " + HEALTH_PATH + " HTTP/1.1\r\nHost: " + host + (baseUrl.getPort() < 0 ? "" : ":" + port)
                        + "\r\nUser-Agent: mlbpsdk\r\nAccept: application/json\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String response = readSome(s.getInputStream(), 8192);
                status = statusOf(response);
                body = response;
            } catch (SSLException e) {
                throw new ClientCertificateRejected("server rejected the client certificate (" + e.getMessage() + ")", e);
            }
            if (status == 400 && body.contains("SSL certificate") || status == 403 || status == 495 || status == 496) {
                throw new ClientCertificateRejected("server rejected the client certificate (HTTP " + status + ")", null);
            }
            return new Channel(session.getProtocol(), session.getCipherSuite(), name, issuer, status);
        }
    }

    private static String readSome(InputStream in, int max) throws IOException {
        byte[] buf = new byte[max];
        int n = 0;
        while (n < max) {
            int r = in.read(buf, n, max - n);
            if (r < 0) {
                break;
            }
            n += r;
            String sofar = new String(buf, 0, n, StandardCharsets.ISO_8859_1);
            if (sofar.contains("\r\n\r\n") && sofar.length() > sofar.indexOf("\r\n\r\n") + 4) {
                break; // headers plus the start of the body is enough
            }
        }
        if (n == 0) {
            throw new IOException("server closed the connection without a response");
        }
        return new String(buf, 0, n, StandardCharsets.ISO_8859_1);
    }

    static int statusOf(String response) throws IOException {
        Matcher m = Pattern.compile("^HTTP/\\d(?:\\.\\d)? (\\d{3})").matcher(response);
        if (!m.find()) {
            throw new IOException("not an HTTP response from the server");
        }
        return Integer.parseInt(m.group(1));
    }

    private static String first(Pattern p, String dn) {
        Matcher m = p.matcher(dn);
        return m.find() ? m.group(1) : null;
    }
}
