package mls.mlbp.client.cli;

import mls.mlbp.client.MindLabs;
import mls.mlbp.client.MindLabsConfig;
import mls.mlbp.client.MindLabsTransactionUnit;
import mls.mlbp.client.MlbpModels.BalanceResult;
import mls.mlbp.client.MlbpModels.Response;

import java.io.InputStream;
import java.math.BigDecimal;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * MindLabs MLBP SDK command line.
 *
 * <pre>
 * java -jar mlbpsdk.jar --csr                 create your key + certificate request
 * java -jar mlbpsdk.jar --setup               record what MindLabs sent you (once)
 * java -jar mlbpsdk.jar --userName=acme-api   connect, log in, show the balance
 * </pre>
 */
public final class MlbpSdk {

    static final int OK = 0, FAILED = 1, USAGE = 2;

    private static final Pattern EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");
    /** The MindLabs agent number; the protocol's partner id is "agent-" + this. */
    private static final Pattern AGENT_NUMBER = Pattern.compile("[1-9][0-9]{8,12}");
    private static final Pattern KID = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Pattern FILE_NAME = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Pattern CN = Pattern.compile("(?:^|,\\s*)CN=([^,]+)");
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);
    private static final int RENEW_WARNING_DAYS = 30;
    static final String DEFAULT_FOLDER = "mindlabs-cert";
    static final String SUPPORT_EMAIL = "tech.support@mindlabssolutions.com";
    private static final Pattern AGENT_CN = Pattern.compile("mlbp-agent-([1-9][0-9]*)");

    enum Mode { HELP, VERSION, CSR, SETUP, LOGIN }

    record Options(Mode mode, String userName, String config, boolean verbose, boolean plain, boolean advanced) {
    }

    /** Bad command line. */
    static final class UsageException extends Exception {
        UsageException(String message) {
            super(message);
        }
    }

    private final Term t;
    private final Map<String, String> env;
    private final Path workDir;
    private final Path home;
    private boolean verbose;

    MlbpSdk(Term term, Map<String, String> env, Path workDir, Path home) {
        this.t = term;
        this.env = env;
        this.workDir = workDir;
        this.home = home;
    }

    public static void main(String[] args) {
        boolean plain = Arrays.asList(args).contains("--plain");
        MlbpSdk sdk = new MlbpSdk(Term.system(plain), System.getenv(), Path.of("").toAbsolutePath(),
                Path.of(System.getProperty("user.home")));
        System.exit(sdk.run(args));
    }

    int run(String[] args) {
        Options o;
        try {
            o = parse(args);
        } catch (UsageException e) {
            t.println(t.red("error: ") + e.getMessage());
            t.println("Try: mlbpsdk --help");
            return USAGE;
        }
        verbose = o.verbose();
        return switch (o.mode()) {
            case HELP -> help();
            case VERSION -> {
                t.println("mlbpsdk " + version() + " (MLBP-4.1, Java " + System.getProperty("java.version") + ")");
                yield OK;
            }
            case CSR -> csr(o);
            case SETUP -> setup(o);
            case LOGIN -> login(o);
        };
    }

    static Options parse(String[] args) throws UsageException {
        Mode mode = null;
        String user = null, config = null;
        boolean verbose = false, plain = false, advanced = false;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            String name = a.contains("=") ? a.substring(0, a.indexOf('=')) : a;
            String value = a.contains("=") ? a.substring(a.indexOf('=') + 1) : null;
            switch (name.toLowerCase(Locale.ROOT)) {
                case "--help", "-h", "-?", "help" -> mode = pick(mode, Mode.HELP);
                case "--version", "-v" -> mode = pick(mode, Mode.VERSION);
                case "--csr", "--crf" -> mode = pick(mode, Mode.CSR);
                case "--setup", "--configure", "--init" -> mode = pick(mode, Mode.SETUP);
                case "--username", "--user", "-u" -> {
                    mode = pick(mode, Mode.LOGIN);
                    if (value == null) {
                        if (i + 1 >= args.length || args[i + 1].startsWith("-")) {
                            throw new UsageException("--userName needs a value, e.g. --userName=acme-api");
                        }
                        value = args[++i];
                    }
                    user = unquote(value);
                    if (user.isBlank()) {
                        throw new UsageException("--userName must not be empty");
                    }
                }
                case "--config", "-c" -> {
                    if (value == null) {
                        if (i + 1 >= args.length) {
                            throw new UsageException("--config needs a file, e.g. --config=/etc/partner/mlbpsdk.properties");
                        }
                        value = args[++i];
                    }
                    config = unquote(value);
                }
                case "--verbose" -> verbose = true;
                case "--plain" -> plain = true;
                case "--advanced", "--expert" -> advanced = true;
                default -> throw new UsageException("unknown option '" + a + "'");
            }
        }
        return new Options(mode == null ? Mode.HELP : mode, user, config, verbose, plain, advanced);
    }

    private static Mode pick(Mode current, Mode wanted) throws UsageException {
        if (current != null && current != wanted) {
            throw new UsageException("choose one of --csr, --setup or --userName");
        }
        return wanted;
    }

    private static String unquote(String v) {
        String s = v.strip();
        if (s.length() >= 2 && (s.startsWith("\"") && s.endsWith("\"") || s.startsWith("'") && s.endsWith("'"))) {
            s = s.substring(1, s.length() - 1);
        }
        return s;
    }

    // ================================================================== help

    private int help() {
        banner();
        t.println(t.bold("  Getting started"));
        t.println("    1. mlbpsdk --csr                  answer 2 questions, then e-mail the .csr file to MindLabs");
        t.println("    2. Save the files MindLabs e-mails back in the mindlabs-cert folder");
        t.println("    3. mlbpsdk --userName=<your user> enter your password and see your balance");
        t.println("       (the first time it also asks for the secret code MindLabs sent you)");
        t.println();
        t.println(t.bold("  Other commands"));
        t.println("    mlbpsdk --setup                   set up again (new certificate or new secret code)");
        t.println("    mlbpsdk --help | --version");
        t.println();
        t.println(t.bold("  For IT staff"));
        t.println("    --advanced         ask every detail instead of using defaults (with --csr or --setup)");
        t.println("    --verbose          technical details of each step and of any error");
        t.println("    --config=<file>    settings file (default: $" + SdkSettings.ENV_FILE + ", ./" + SdkSettings.FILE_NAME
                + ", ~/.mlbpsdk/" + SdkSettings.FILE_NAME + ")");
        t.println("    --plain            no animation or colours");
        t.println();
        return OK;
    }

    private void banner() {
        String v = "v" + version();
        t.println();
        t.println(t.cyan("  ╔══════════════════════════════════════════════════╗"));
        t.println(t.cyan("  ║") + t.bold("   M I N D L A B S   ·   M L B P   S D K") + "  "
                + t.dim(String.format("%-8s", v)) + t.cyan("║"));
        t.println(t.cyan("  ║") + t.dim("   secure connection to MindLabs                  ") + t.cyan("║"));
        t.println(t.cyan("  ╚══════════════════════════════════════════════════╝"));
        t.println();
    }

    static String version() {
        String v = MlbpSdk.class.getPackage().getImplementationVersion();
        return v == null ? "dev" : v;
    }

    // ================================================================== --csr

    private int csr(Options o) {
        banner();
        t.println(t.bold("  Request a certificate"));
        t.println("  Creates your private key and a request file to e-mail to MindLabs.");
        t.println("  Your private key stays on this computer.");
        t.println();
        Diagnosis.Phase phase = Diagnosis.Phase.CSR;
        try {
            String company = t.ask("Company name", null, v -> v.isEmpty() ? "please enter your company name"
                    : v.length() > 64 ? "at most 64 characters" : null);
            String email = t.ask("Your e-mail (MindLabs sends the certificate here)", null, v ->
                    EMAIL.matcher(v).matches() && StandardCharsets.US_ASCII.newEncoder().canEncode(v)
                            ? null : "please enter a valid e-mail address");
            String cn = company, country = "";
            Path dir = workDir.resolve(DEFAULT_FOLDER);
            String name;
            if (o.advanced()) {
                cn = t.ask("Common name", company, v -> v.isEmpty() || v.length() > 64 ? "1-64 characters" : null);
                country = t.ask("Country code, 2 letters (optional)", "", v ->
                        v.isEmpty() || v.matches("[A-Za-z]{2}") ? null : "two letters, e.g. AF").toUpperCase(Locale.ROOT);
                dir = workDir.resolve(SdkSettings.expandHome(t.ask("Save the files in", DEFAULT_FOLDER, v -> null)))
                        .normalize();
                final Path d = dir;
                name = t.ask("File name (without extension)", freeName(d), v -> {
                    if (!FILE_NAME.matcher(v).matches()) {
                        return "letters, digits, '.', '_' or '-' only";
                    }
                    for (String ext : new String[]{".key", ".csr"}) {
                        if (Files.exists(d.resolve(v + ext))) {
                            return d.resolve(v + ext) + " already exists (a key is never overwritten): pick another name";
                        }
                    }
                    return null;
                });
            } else {
                name = freeName(dir);
            }
            t.println();

            final Path folder = dir;
            final String commonName = cn, c2 = country, fileName = name;
            MindLabs.CrfRequest crf = t.step(o.advanced() ? "Generating EC P-256 key pair" : "Creating your private key",
                    () -> MindLabs.createCrfRequest(folder, company, email, commonName, c2.isEmpty() ? null : c2, fileName),
                    r -> o.advanced() ? "secp256r1" : null);
            t.step(o.advanced() ? "Signing certificate request" : "Creating the request for MindLabs",
                    () -> crf.csrPem(), r -> o.advanced() ? "PKCS#10 · SHA256withECDSA" : null);
            String perms = t.step(o.advanced() ? "Sealing private key" : "Protecting your private key",
                    () -> permissions(crf.keyFile()),
                    p -> p == null ? "make sure only you can open this file" : o.advanced() ? p + " (owner only)"
                            : "only you can open it");
            String fp = publicKeyFingerprint(crf.csrPem());

            String subject = "Certificate request - " + company;
            String body = "Hello MindLabs,\n\n"
                    + "Please issue an API certificate for us.\n\n"
                    + "Company: " + company + "\n"
                    + "E-mail:  " + email + "\n\n"
                    + "Our certificate request:\n\n"
                    + crf.csrPem().strip() + "\n\n"
                    + "Thank you.\n";
            Path mail = folder.resolve(fileName + "-email-to-mindlabs.txt");
            Files.writeString(mail, "To: " + SUPPORT_EMAIL + "\nSubject: " + subject + "\n\n" + body,
                    StandardCharsets.UTF_8);

            t.println();
            List<String> lines = new ArrayList<>(List.of(
                    t.green("✔ Your certificate request is ready"),
                    "",
                    "Keep this file private: " + t.bold(shown(crf.keyFile())),
                    "                        " + t.dim("never send or share it")));
            if (o.advanced()) {
                lines.add("Public key SHA-256  " + t.dim(fp.substring(0, 47)));
                lines.add("                    " + t.dim(fp.substring(48)));
            }
            box(lines);
            t.println();
            t.println(t.bold("  Next: send this e-mail to MindLabs"));
            t.println();
            t.println("    To:       " + t.bold(SUPPORT_EMAIL));
            t.println("    Subject:  " + t.bold(subject));
            t.println("    Message:  copy everything between the two lines below");
            t.println();
            // Not indented or coloured, so it can be copied as is.
            t.println("----------------------------- copy from here -----------------------------");
            t.println(body.strip());
            t.println("------------------------------ copy to here ------------------------------");
            t.println();
            t.println("  (This e-mail is also saved in " + t.bold(shown(mail)) + ".)");
            t.println();
            t.println("  When MindLabs replies, save their files in " + t.bold(shown(folder)) + " and run:");
            t.println("    " + t.bold("mlbpsdk --userName=<your user name>"));
            t.println();
            return OK;
        } catch (Exception | Error e) {
            return failure(phase, e);
        }
    }

    /** "client", or "client-2", "client-3", ... when the earlier ones exist: a key is never overwritten. */
    private static String freeName(Path dir) {
        for (int i = 1; ; i++) {
            String n = i == 1 ? "client" : "client-" + i;
            if (!Files.exists(dir.resolve(n + ".key")) && !Files.exists(dir.resolve(n + ".csr"))) {
                return n;
            }
        }
    }

    /** A path relative to the working folder when it is inside it: shorter to read. */
    private String shown(Path p) {
        Path a = p.toAbsolutePath().normalize();
        return a.startsWith(workDir) && !a.equals(workDir) ? workDir.relativize(a).toString() : a.toString();
    }

    /** POSIX permissions of the key file, or null where the file system has none. */
    private static String permissions(Path file) throws Exception {
        if (!Files.getFileStore(file).supportsFileAttributeView("posix")) {
            return null;
        }
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(file));
    }

    /** SHA-256 of the SubjectPublicKeyInfo in a PKCS#10 PEM, as AB:CD:... */
    static String publicKeyFingerprint(String csrPem) throws Exception {
        String b64 = csrPem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(b64);
        int[] outer = tlv(der, 0);                       // CertificationRequest SEQUENCE
        int infoAt = outer[1];
        int[] info = tlv(der, infoAt);                   // CertificationRequestInfo SEQUENCE
        int p = infoAt + info[1];
        int[] version = tlv(der, p);
        p += version[1] + version[2];
        int[] subject = tlv(der, p);
        p += subject[1] + subject[2];
        int[] spki = tlv(der, p);                        // SubjectPublicKeyInfo SEQUENCE
        byte[] spkiDer = Arrays.copyOfRange(der, p, p + spki[1] + spki[2]);
        KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spkiDer)); // must parse
        return colonHex(MessageDigest.getInstance("SHA-256").digest(spkiDer));
    }

    /** {tag, header length, value length} of the DER element at {@code off}. */
    private static int[] tlv(byte[] b, int off) {
        int tag = b[off] & 0xFF, len = b[off + 1] & 0xFF, header = 2;
        if (len >= 0x80) {
            int n = len & 0x7F;
            len = 0;
            for (int i = 0; i < n; i++) {
                len = (len << 8) | (b[off + 2 + i] & 0xFF);
            }
            header += n;
        }
        return new int[]{tag, header, len};
    }

    private static String colonHex(byte[] d) {
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(d);
    }

    // ================================================================== --setup

    private int setup(Options o) {
        return o.advanced() ? setupAdvanced(o) : setupSimple(o, true);
    }

    private int setupAdvanced(Options o) {
        banner();
        Path file = SdkSettings.locate(o.config(), env, workDir, home);
        t.println(t.bold("  Setup"));
        t.println("  Records what MindLabs gave you, so later you only need your username and password.");
        t.println("  Have ready: the certificate e-mail, your private key (from --csr), partner id,");
        t.println("  client secret and the server signing key.");
        t.println();
        try {
            SdkSettings s = Files.exists(file) ? SdkSettings.load(file, env) : SdkSettings.empty(file, env);
            t.println("  Settings file: " + t.bold(s.file().toString())
                    + (Files.exists(file) ? t.dim("  (current values shown as defaults)") : ""));
            t.println();
            SdkSettings n = SdkSettings.empty(file, env);

            n.set(SdkSettings.BASE_URL, t.ask("MindLabs API URL", s.get(SdkSettings.BASE_URL), MlbpSdk::badBaseUrl));
            n.set(SdkSettings.ENVIRONMENT, t.ask("Environment (sandbox / uat / production)",
                    s.get(SdkSettings.ENVIRONMENT) == null ? "sandbox" : s.get(SdkSettings.ENVIRONMENT),
                    v -> v.matches("(?i)sandbox|uat|production") ? null : "sandbox, uat or production")
                    .toLowerCase(Locale.ROOT));
            String savedPartner = s.get(SdkSettings.PARTNER_ID);
            String agentNo = t.ask("Agent number (9-13 digits)",
                    savedPartner != null && savedPartner.startsWith("agent-") ? savedPartner.substring(6) : savedPartner,
                    v -> AGENT_NUMBER.matcher(v).matches() ? null : "enter 9 to 13 digits, e.g. 1010001064");
            n.set(SdkSettings.PARTNER_ID, "agent-" + agentNo);

            String certDefault = s.usesP12() ? str(s.path(SdkSettings.P12)) : str(s.path(SdkSettings.CERTIFICATE));
            Path cert = file(t.ask("Client certificate (.crt.pem from the e-mail, or a .p12)",
                    certDefault == null ? guessCertificate() : certDefault, MlbpSdk::unreadable));
            X509Certificate read;
            char[] p12Password = null;
            if (isP12(cert)) {
                n.set(SdkSettings.P12, cert.toString());
                char[] pw = cert.equals(s.path(SdkSettings.P12)) ? s.p12Password() : null; // saved one first
                while (true) {
                    if (pw == null) {
                        pw = t.secret("Password of the .p12");
                    }
                    try {
                        read = p12Certificate(cert, pw);
                        break;
                    } catch (Exception e) {
                        t.println("    " + t.red("✗ ") + "cannot open the .p12 with this password");
                        pw = null;
                    }
                }
                p12Password = pw;
                if (t.confirm("Save the .p12 password in the settings file?", false)) {
                    n.set(SdkSettings.P12_PASSWORD, new String(p12Password));
                } else {
                    t.println(t.dim("    You will be asked for it each time (or set $" + SdkSettings.ENV_P12_PASSWORD + ")."));
                }
            } else {
                read = SdkSettings.readCertificate(cert);
                n.set(SdkSettings.CERTIFICATE, cert.toString());
                String keyDefault = str(s.path(SdkSettings.PRIVATE_KEY));
                if (keyDefault == null) {
                    keyDefault = guessKey(cert);
                }
                n.set(SdkSettings.PRIVATE_KEY, file(t.ask("Private key (the .key file made by --csr)", keyDefault,
                        MlbpSdk::unreadable)).toString());
            }

            final X509Certificate x509 = read;
            n.set(SdkSettings.SERVER_KID, t.ask("Server signing key id (kid)", s.get(SdkSettings.SERVER_KID),
                    v -> KID.matcher(v).matches() ? null : "e.g. bp-hs-2026-01"));
            n.set(SdkSettings.SERVER_KEY, file(t.ask("Server signing public key file (.pem)",
                    str(s.path(SdkSettings.SERVER_KEY)), v -> {
                        String u = unreadable(v);
                        if (u != null) {
                            return u;
                        }
                        try {
                            return Files.readString(file(v)).contains("BEGIN PUBLIC KEY")
                                    ? null : "not a 'BEGIN PUBLIC KEY' PEM file";
                        } catch (Exception e) {
                            return "cannot read it";
                        }
                    })).toString());

            String ca = t.ask("Trusted server CA file (empty = system default, recommended)",
                    s.get(SdkSettings.TRUSTED_CA) == null ? "" : str(s.path(SdkSettings.TRUSTED_CA)),
                    v -> v.isEmpty() ? null : unreadable(v));
            if (!ca.isEmpty()) {
                X509Certificate caCert = SdkSettings.readCertificate(file(ca));
                if (caCert.getSubjectX500Principal().equals(x509.getIssuerX500Principal())) {
                    t.println("    " + t.yellow("! ") + "This is the CA that issued YOUR certificate, not the server's.");
                    t.println("      The connection will fail with it. Leaving it empty is almost always right.");
                    if (!t.confirm("Use it anyway?", false)) {
                        ca = "";
                    }
                }
            }
            n.set(SdkSettings.TRUSTED_CA, ca.isEmpty() ? null : file(ca).toString());

            String secret;
            if (env.get(SdkSettings.ENV_SECRET) != null && !env.get(SdkSettings.ENV_SECRET).isBlank()) {
                secret = env.get(SdkSettings.ENV_SECRET).strip();
                t.println("  " + t.cyan("✓") + " Client secret: taken from $" + SdkSettings.ENV_SECRET);
            } else {
                String saved = s.get(SdkSettings.CLIENT_SECRET);
                if (saved != null && t.confirm("Keep the saved client secret?", true)) {
                    secret = saved;
                    n.set(SdkSettings.CLIENT_SECRET, saved);
                } else {
                    while (true) {
                        secret = new String(t.secret("Client secret (43 characters, from the BP admin)")).strip();
                        String bad = badSecret(secret);
                        if (bad == null) {
                            break;
                        }
                        t.println("    " + t.red("✗ ") + bad);
                    }
                    if (t.confirm("Save the client secret in the settings file (owner-only access)?", true)) {
                        n.set(SdkSettings.CLIENT_SECRET, secret);
                    } else {
                        t.println(t.dim("    You will be asked for it each time (or set $" + SdkSettings.ENV_SECRET + ")."));
                    }
                }
            }
            t.println();

            final char[] p12pw = p12Password;
            final String sec = secret;
            t.step("Reading client certificate", () -> x509, MlbpSdk::describe);
            t.step("Matching private key to certificate", () -> n.build(sec, p12pw),
                    c -> x509.getPublicKey().getAlgorithm() + " key ⇄ certificate");
            t.step("Pinning server signing key", () -> n.get(SdkSettings.SERVER_KID), kid -> kid);
            t.step("Writing settings", () -> {
                n.save();
                return n.file();
            }, f -> f + (posix(f) ? " (rw-------)" : ""));
            t.println();
            String reminder = expiryReminder(x509);
            box(List.of(
                    t.green("✔ Setup complete"),
                    "",
                    "Next: " + t.bold("mlbpsdk --userName=<your user name>")
                            + (o.config() == null ? "" : " --config=" + n.file()),
                    reminder == null ? "" : reminder));
            t.println();
            return OK;
        } catch (Exception | Error e) {
            return failure(Diagnosis.Phase.CONFIG, e);
        }
    }


    /** Everything a non-technical user needs: the folder (defaulted) and the secret code. */
    private int setupSimple(Options o, boolean showBanner) {
        if (showBanner) {
            banner();
        }
        Path file = SdkSettings.locate(o.config(), env, workDir, home);
        t.println(t.bold("  Setup") + t.dim("  (once per computer)"));
        t.println("  You need the files MindLabs e-mailed you, and the secret code they sent separately.");
        t.println();
        Diagnosis.Phase phase = Diagnosis.Phase.CONFIG;
        try {
            SdkSettings old = Files.exists(file) ? SdkSettings.load(file, env) : null;
            Path folder = workDir.resolve(SdkSettings.expandHome(t.ask("Folder with the files from MindLabs",
                    defaultFolder(old), v -> Files.isDirectory(workDir.resolve(SdkSettings.expandHome(v)))
                            ? null : "there is no folder called '" + v + "' here"))).normalize();
            t.println();

            phase = Diagnosis.Phase.CERTIFICATE;
            Found found = t.step("Looking for your certificate", () -> findCertificate(folder),
                    f -> f.p12() ? f.file().getFileName().toString()
                            : f.file().getFileName().toString() + " + " + f.key().getFileName());
            char[] p12Password = null;
            X509Certificate cert = found.cert();
            if (found.p12()) {
                char[] pw = old != null && found.file().equals(old.path(SdkSettings.P12)) ? old.p12Password() : null;
                while (true) {
                    if (pw == null) {
                        pw = t.secret("Password for " + found.file().getFileName() + " (MindLabs sent it separately)");
                    }
                    try {
                        cert = p12Certificate(found.file(), pw);
                        break;
                    } catch (Exception e) {
                        t.println("    " + t.red("✗ ") + "that password does not open the file - please try again");
                        pw = null;
                    }
                }
                p12Password = pw;
            }
            final X509Certificate x509 = cert;
            Matcher agent = AGENT_CN.matcher(x509.getSubjectX500Principal().getName());
            String agentNo;
            if (agent.find()) {
                agentNo = agent.group(1);
            } else {
                agentNo = t.ask("Agent number (9-13 digits)", null,
                        v -> AGENT_NUMBER.matcher(v).matches() ? null : "enter 9 to 13 digits, e.g. 1010001064");
            }
            t.begin("Reading your certificate");
            t.done("agent " + agentNo + " · valid until " + DAY.format(x509.getNotAfter().toInstant()));

            phase = Diagnosis.Phase.CONFIG;
            ConnectionFile conn = t.step("Reading MindLabs connection details", () -> {
                ConnectionFile c = ConnectionFile.find(folder);
                if (c == null) {
                    throw new Diagnosis.Plain("The file " + ConnectionFile.FILE_NAME + " is missing",
                            "It comes in the MindLabs e-mail with your certificate.",
                            "Save it in " + shown(folder) + " too, then run this again.");
                }
                return c;
            }, c -> c.environment() + " · " + URI.create(c.baseUrl()).getHost());

            String secret = env.get(SdkSettings.ENV_SECRET) == null || env.get(SdkSettings.ENV_SECRET).isBlank()
                    ? null : env.get(SdkSettings.ENV_SECRET).strip();
            boolean saveSecret = secret == null;
            if (secret == null && old != null && old.get(SdkSettings.CLIENT_SECRET) != null
                    && t.confirm("Keep the secret code you entered last time?", true)) {
                secret = old.get(SdkSettings.CLIENT_SECRET);
            }
            while (secret == null) {
                String v = new String(t.secret("Secret code from MindLabs")).strip();
                if (badSecret(v) == null) {
                    secret = v;
                } else {
                    t.println("    " + t.red("✗ ") + "that is not the code MindLabs sent (it has 43 letters and digits)"
                            + " - please check it and try again");
                }
            }

            SdkSettings n = SdkSettings.empty(file, env);
            n.set(SdkSettings.BASE_URL, conn.baseUrl());
            n.set(SdkSettings.ENVIRONMENT, conn.environment());
            n.set(SdkSettings.PARTNER_ID, "agent-" + agentNo);
            if (found.p12()) {
                n.set(SdkSettings.P12, found.file().toString());
                n.set(SdkSettings.P12_PASSWORD, new String(p12Password));
            } else {
                n.set(SdkSettings.CERTIFICATE, found.file().toString());
                n.set(SdkSettings.PRIVATE_KEY, found.key().toString());
            }
            n.set(SdkSettings.SERVER_KID, conn.kid());
            n.set(SdkSettings.SERVER_KEY, conn.writeSigningKey(folder).toString());
            Path ca = conn.writeTrustedCa(folder);
            n.set(SdkSettings.TRUSTED_CA, ca == null ? null : ca.toString());
            if (saveSecret) {
                n.set(SdkSettings.CLIENT_SECRET, secret);
            }

            final String sec = secret;
            final char[] p12pw = p12Password;
            t.println();
            t.step("Checking everything fits together", () -> n.build(sec, p12pw), c -> null);
            t.step("Saving your settings", () -> {
                n.save();
                return n.file();
            }, f -> shown(f));
            t.println();
            String reminder = expiryReminder(x509);
            box(List.of(
                    t.green("✔ This computer is set up"),
                    "",
                    "From now on just run: " + t.bold("mlbpsdk --userName=<your user name>")
                            + (o.config() == null ? "" : " --config=" + n.file()),
                    reminder == null ? "" : reminder));
            t.println();
            return OK;
        } catch (Exception | Error e) {
            return failure(phase, e);
        }
    }

    record Found(Path file, X509Certificate cert, Path key, boolean p12) {
    }

    private static String shownStatic(Path p) {
        Path cwd = Path.of("").toAbsolutePath();
        Path a = p.toAbsolutePath().normalize();
        return a.startsWith(cwd) && !a.equals(cwd) ? cwd.relativize(a).toString() : a.toString();
    }

    private String defaultFolder(SdkSettings old) {
        Path prev = old == null ? null : old.usesP12() ? old.path(SdkSettings.P12) : old.path(SdkSettings.CERTIFICATE);
        if (prev != null && Files.isDirectory(prev.getParent())) {
            return shown(prev.getParent());
        }
        if (Files.isDirectory(workDir.resolve(DEFAULT_FOLDER))) {
            return DEFAULT_FOLDER;
        }
        return ".";
    }

    /**
     * The newest MindLabs client certificate in the folder that has its private key next to it
     * (or in the working folder), else a .p12. Explains what is missing otherwise.
     */
    static Found findCertificate(Path folder) throws Exception {
        List<Path> files;
        try (var list = Files.list(folder)) {
            files = list.filter(Files::isRegularFile).toList();
        }
        List<Path> keys = new ArrayList<>();
        List<Found> certs = new ArrayList<>();
        for (Path f : files) {
            String name = f.getFileName().toString().toLowerCase(Locale.ROOT);
            if (name.endsWith(".p12") || name.endsWith(".pfx") || Files.size(f) > 64 * 1024) {
                continue;
            }
            String text = Files.readString(f, StandardCharsets.ISO_8859_1);
            if (text.contains("-----BEGIN PRIVATE KEY-----")) {
                keys.add(f);
            } else if (text.contains("-----BEGIN CERTIFICATE-----")) {
                try {
                    X509Certificate c = SdkSettings.readCertificate(f);
                    if (c.getBasicConstraints() < 0) {           // not a CA
                        certs.add(new Found(f, c, null, false));
                    }
                } catch (Exception ignored) {
                    // not a certificate after all
                }
            }
        }
        certs.sort((a, b) -> b.cert().getNotBefore().compareTo(a.cert().getNotBefore()));
        for (Found c : certs) {
            for (Path k : keys) {
                if (KeyMatch.matches(k, c.cert())) {
                    return new Found(c.file(), c.cert(), k, false);
                }
            }
        }
        for (Path f : files) {
            String name = f.getFileName().toString().toLowerCase(Locale.ROOT);
            if (name.endsWith(".p12") || name.endsWith(".pfx")) {
                return new Found(f, null, null, true);
            }
        }
        if (!certs.isEmpty()) {
            throw new Diagnosis.Plain("Your private key is missing",
                    "Found the certificate from MindLabs, but not the private key (.key file) made when you ran",
                    "mlbpsdk --csr on this computer. Put that .key file in " + shownStatic(folder) + ", then run this again.");
        }
        throw new Diagnosis.Plain("No certificate from MindLabs in " + shownStatic(folder),
                "Save the files from the MindLabs e-mail in that folder, then run this again.");
    }

    private static boolean posix(Path f) {
        try {
            return Files.getFileStore(f).supportsFileAttributeView("posix");
        } catch (Exception e) {
            return false;
        }
    }

    static String badBaseUrl(String v) {
        try {
            URI u = URI.create(v);
            if (!"https".equalsIgnoreCase(u.getScheme()) || u.getHost() == null) {
                return "must start with https:// and name a host";
            }
            if (u.getRawPath() != null && !u.getRawPath().isEmpty() && !u.getRawPath().equals("/")
                    || u.getRawQuery() != null) {
                return "only scheme and host, no path (e.g. https://mlbp.example.com)";
            }
            return null;
        } catch (IllegalArgumentException e) {
            return "not a valid URL";
        }
    }

    static String badSecret(String v) {
        try {
            return Base64.getUrlDecoder().decode(v).length == 32 ? null : "must decode to 32 bytes (43 characters)";
        } catch (IllegalArgumentException e) {
            return "not base64url (letters, digits, '-' and '_')";
        }
    }

    private static String unreadable(String v) {
        if (v.isEmpty()) {
            return "required";
        }
        Path p = file(v);
        if (!Files.isRegularFile(p)) {
            return "no such file: " + p;
        }
        return Files.isReadable(p) ? null : "cannot read " + p + " (permissions)";
    }

    private static Path file(String v) {
        return Path.of(SdkSettings.expandHome(v)).toAbsolutePath().normalize();
    }

    private static String str(Path p) {
        return p == null ? null : p.toString();
    }

    private static boolean isP12(Path p) {
        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
        return n.endsWith(".p12") || n.endsWith(".pfx");
    }

    private static X509Certificate p12Certificate(Path p12, char[] password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(p12)) {
            ks.load(in, password);
        }
        for (String a : java.util.Collections.list(ks.aliases())) {
            if (ks.isKeyEntry(a) && ks.getCertificate(a) instanceof X509Certificate c) {
                return c;
            }
        }
        throw new IllegalArgumentException("the .p12 holds no certificate with a private key");
    }

    /** A *.crt.pem in ./mindlabs-cert or the working directory, if there is exactly one. */
    private String guessCertificate() {
        for (Path dir : new Path[]{workDir.resolve("mindlabs-cert"), workDir}) {
            try (var files = Files.list(dir)) {
                List<Path> c = files.filter(f -> f.getFileName().toString().matches("(?i).*\\.(crt\\.pem|crt)$")).toList();
                if (c.size() == 1) {
                    return c.get(0).toString();
                }
            } catch (Exception ignored) {
                // no such directory
            }
        }
        return null;
    }

    private String guessKey(Path cert) {
        for (Path p : new Path[]{cert.resolveSibling("client.key"), workDir.resolve("mindlabs-cert/client.key")}) {
            if (Files.isRegularFile(p)) {
                return p.toString();
            }
        }
        return null;
    }

    // ================================================================== --userName

    private int login(Options o) {
        banner();
        Diagnosis.Phase[] phase = {Diagnosis.Phase.CONFIG};
        char[] password = null;
        char[] p12Password = null;
        MindLabsTransactionUnit unit = null;
        try {
            Path file = SdkSettings.locate(o.config(), env, workDir, home);
            if (!Files.exists(file)) {
                if (o.config() != null) {
                    t.println("  " + t.red("✖ No settings found") + " at " + file);
                    t.println("    → Check the --config path, or leave it out to set up this computer.");
                    t.println();
                    return FAILED;
                }
                t.println("  " + t.yellow("!") + " This computer is not set up yet - let's do that first.");
                t.println();
                int r = setupSimple(o, false);
                if (r != OK) {
                    return r;
                }
            }
            SdkSettings s = SdkSettings.load(file, env);
            String missing = s.firstMissing();
            if (missing != null) {
                throw new IllegalStateException("'" + missing + "' is not set in " + s.file()
                        + " - run: mlbpsdk --setup");
            }

            // All questions first, so the run below is uninterrupted.
            boolean simple = !verbose;
            t.println("  User " + t.bold(o.userName()) + t.dim("  ·  ") + s.get(SdkSettings.ENVIRONMENT)
                    + (simple ? "" : t.dim("  ·  ") + s.get(SdkSettings.BASE_URL)));
            t.println();
            password = t.secret("Password for " + o.userName());
            String secret = s.clientSecret();
            if (secret == null) {
                secret = new String(t.secret("Secret code from MindLabs")).strip();
            }
            if (s.usesP12()) {
                p12Password = s.p12Password();
                if (p12Password == null) {
                    p12Password = t.secret("Password of " + s.path(SdkSettings.P12).getFileName());
                }
            }
            t.println();

            t.step(simple ? "Loading your settings" : "Loading configuration", () -> s,
                    x -> simple ? null : x.file().toString());

            phase[0] = Diagnosis.Phase.CERTIFICATE;
            final char[] p12pw = p12Password;
            X509Certificate cert = t.step(simple ? "Checking your certificate" : "Reading client certificate",
                    () -> s.certificate(p12pw), c -> simple ? "valid until " + DAY.format(c.getNotAfter().toInstant())
                            : describe(c));
            long daysLeft = Duration.between(Instant.now(), cert.getNotAfter().toInstant()).toDays();
            if (cert.getNotAfter().toInstant().isBefore(Instant.now())) {
                t.begin("Certificate validity");
                t.fail("EXPIRED");
                throw new IllegalStateException("client certificate expired on " + DAY.format(cert.getNotAfter().toInstant())
                        + " - create a new CSR (mlbpsdk --csr) and ask MindLabs for a new certificate");
            } else if (cert.getNotBefore().toInstant().isAfter(Instant.now())) {
                t.begin("Certificate validity");
                t.fail("NOT YET VALID");
                throw new IllegalStateException("client certificate is valid only from "
                        + DAY.format(cert.getNotBefore().toInstant()) + " - check this machine's clock");
            } else if (daysLeft <= RENEW_WARNING_DAYS) {
                t.begin("Certificate validity");
                t.warn("expires in " + daysLeft + " days - renew soon (mlbpsdk --csr)");
            }

            phase[0] = Diagnosis.Phase.IDENTITY;
            final String sec = secret;
            MindLabsConfig cfg = simple ? s.build(sec, p12pw) : t.step("Arming cryptographic identity",
                    () -> s.build(sec, p12pw),
                    c -> cert.getPublicKey().getAlgorithm() + " key ⇄ certificate · pinned " + s.get(SdkSettings.SERVER_KID));

            URI base = cfg.clientConfig().baseUrl();
            phase[0] = Diagnosis.Phase.DNS;
            t.step(simple ? "Finding MindLabs" : "Resolving " + base.getHost(), () -> TlsProbe.resolve(base),
                    a -> simple ? null : a[0].getHostAddress());

            phase[0] = Diagnosis.Phase.TLS;
            TlsProbe.Channel ch = t.step(simple ? "Opening an encrypted connection" : "Opening TLS 1.3 mutual-auth channel",
                    () -> TlsProbe.open(base, cfg.clientConfig().sslContext(), cfg.clientConfig().connectTimeout(),
                            cfg.clientConfig().requestTimeout()),
                    c -> simple ? null : c.protocol() + " · " + c.cipher());
            t.begin("Connection");
            t.status(t.green("SECURE"), simple ? "encrypted end to end"
                    : "server " + (ch.serverName() == null ? base.getHost() : ch.serverName())
                    + (ch.serverIssuer() == null ? "" : " · CA " + ch.serverIssuer())
                    + (ch.healthStatus() == 200 ? "" : " · health HTTP " + ch.healthStatus()));

            MindLabs.ProgressListener progress = new MindLabs.ProgressListener() {
                @Override
                public void started(MindLabs.Step step) {
                    phase[0] = Diagnosis.Phase.valueOf(step.name());
                    if (!simple) {
                        t.begin(step.label());
                    } else if (step == MindLabs.Step.EPHEMERAL_KEY) {
                        t.begin("Making sure this is really MindLabs");
                    } else if (step == MindLabs.Step.LOGIN) {
                        t.begin("Signing in");
                    }
                }

                @Override
                public void done(MindLabs.Step step, String detail) {
                    if (simple) {
                        if (step == MindLabs.Step.SERVER_FINISH) {
                            t.done("verified");
                        } else if (step == MindLabs.Step.LOGIN) {
                            t.done(detail);
                        }
                        return;
                    }
                    t.done(switch (step) {
                        case EPHEMERAL_KEY -> "X25519 · forward secrecy";
                        case SIGN_HELLO -> signatureName(cert) + " · cert thumbprint bound";
                        case SERVER_HELLO -> "transcript received";
                        case DERIVE_KEYS -> "HKDF-SHA256 → AES-256-GCM";
                        case CLIENT_SECRET -> "accepted";
                        case SERVER_FINISH -> "mutually authenticated";
                        default -> detail;
                    });
                }
            };
            unit = MindLabs.connect(cfg, o.userName(), password, progress);
            Arrays.fill(password, '\0');

            phase[0] = Diagnosis.Phase.BALANCE;
            final MindLabsTransactionUnit u = unit;
            Response<BalanceResult> r = t.step("Fetching balance", u::balance,
                    x -> x.success() ? null : x.code());
            if (!r.success() || r.data() == null) {
                t.println();
                t.println("  " + t.red("✖ Balance not available: ") + (r.code() == null ? "HTTP " + r.httpStatus() : r.code())
                        + (r.message() == null ? "" : " - " + r.message()));
                t.println();
                return FAILED;
            }
            BalanceResult b = r.data();
            t.println();
            List<String> lines = new ArrayList<>();
            lines.add(t.dim("BALANCE"));
            lines.add(t.bold(t.green(money(b.balance()) + " " + (b.currency() == null ? "AFN" : b.currency()))));
            if (b.accountReference() != null) {
                lines.add(t.dim("account ") + b.accountReference());
            }
            if (b.asOf() != null) {
                lines.add(t.dim("as of   ") + timestamp(b.asOf()));
            }
            Instant until = u.sessionExpiresAt();
            if (until != null && !simple) {
                lines.add(t.dim("session ") + "valid until " + LOCAL.format(until));
            }
            box(lines);
            t.println();

            t.step(simple ? "Signing out" : "Closing secure session", () -> {
                u.logout();
                return true;
            }, x -> simple ? null : "logged out");
            t.println();
            t.println("  " + t.green("✔") + " All systems nominal.");
            t.println();
            return OK;
        } catch (Exception | Error e) {
            return failure(phase[0], e);
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
            if (p12Password != null) {
                Arrays.fill(p12Password, '\0');
            }
            if (unit != null) {
                unit.close(); // idempotent; logs out if a step failed after login
            }
        }
    }

    private static final DateTimeFormatter LOCAL = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z")
            .withZone(java.time.ZoneId.systemDefault());

    /** Server timestamps to seconds; zoned ones shown in local time. */
    static String timestamp(String raw) {
        try {
            return LOCAL.format(Instant.parse(raw));
        } catch (RuntimeException notInstant) {
            try {
                return java.time.LocalDateTime.parse(raw).withNano(0).toString().replace('T', ' ');
            } catch (RuntimeException notLocal) {
                return raw;
            }
        }
    }

    private static String signatureName(X509Certificate c) {
        return "EC".equals(c.getPublicKey().getAlgorithm()) ? "ECDSA" : "RSA-PSS";
    }

    static String money(String amount) {
        try {
            DecimalFormat f = new DecimalFormat("#,##0.00", DecimalFormatSymbols.getInstance(Locale.ROOT));
            return f.format(new BigDecimal(amount));
        } catch (RuntimeException e) {
            return String.valueOf(amount);
        }
    }

    // ================================================================== shared

    private static String describe(X509Certificate c) {
        Matcher m = CN.matcher(c.getSubjectX500Principal().getName());
        String cn = m.find() ? m.group(1) : c.getSubjectX500Principal().getName();
        long days = Duration.between(Instant.now(), c.getNotAfter().toInstant()).toDays();
        return "CN=" + cn + " · valid until " + DAY.format(c.getNotAfter().toInstant()) + " (" + days + " days)";
    }

    private static String expiryReminder(X509Certificate c) {
        long days = Duration.between(Instant.now(), c.getNotAfter().toInstant()).toDays();
        return days <= RENEW_WARNING_DAYS ? "Certificate expires in " + days + " days: renew soon (mlbpsdk --csr)" : null;
    }

    private void box(List<String> content) {
        List<String> lines = new ArrayList<>(content);
        while (!lines.isEmpty() && lines.get(lines.size() - 1).isEmpty()) {
            lines.remove(lines.size() - 1);
        }
        int w = 0;
        for (String l : lines) {
            w = Math.max(w, visible(l).length());
        }
        t.println("  " + t.cyan("┌" + "─".repeat(w + 4) + "┐"));
        for (String l : lines) {
            t.println("  " + t.cyan("│") + "  " + l + " ".repeat(w - visible(l).length()) + "  " + t.cyan("│"));
        }
        t.println("  " + t.cyan("└" + "─".repeat(w + 4) + "┘"));
    }

    private static String visible(String s) {
        return s.replaceAll("\u001b\\[[0-9;]*m", "");
    }

    private int failure(Diagnosis.Phase phase, Throwable e) {
        if (t.stepOpen()) {
            t.fail("FAILED");
        }
        Diagnosis.Problem p = Diagnosis.explain(phase, e);
        t.println();
        t.println("  " + t.red("✖ " + p.title()));
        for (String h : p.hints()) {
            t.println("    → " + h);
        }
        if (verbose) {
            t.println();
            e.printStackTrace(t.out());
        } else if (!(e instanceof Term.Abort) && !(e instanceof Diagnosis.Plain)) {
            t.println();
            t.println("    Need help? E-mail a screenshot of this screen to " + t.bold(SUPPORT_EMAIL) + ".");
            t.println(t.dim("    (IT staff: add --verbose for the technical details)"));
        }
        t.println();
        return FAILED;
    }
}
