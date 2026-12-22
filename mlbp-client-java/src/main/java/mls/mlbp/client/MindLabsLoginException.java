package mls.mlbp.client;

/**
 * The username / API password was rejected. {@code code}: INVALID_LOGIN, SESSION_REVOKED
 * (third failure in one session), or another server code. Repeated failures lock the API
 * login; the BP admin then has to issue a new one.
 */
public class MindLabsLoginException extends MlbpException {
    private final String code;

    public MindLabsLoginException(String code, String message) {
        super("MindLabs login rejected: " + code + (message == null ? "" : " (" + message + ")"));
        this.code = code;
    }

    public String code() {
        return code;
    }
}
