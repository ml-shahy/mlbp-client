package mls.mlbp.client;

/** Base type for all client errors. */
public class MlbpException extends RuntimeException {

    public MlbpException(String message) {
        super(message);
    }

    public MlbpException(String message, Throwable cause) {
        super(message, cause);
    }

    /**
     * Plaintext protocol rejection. BP sends these before it has authenticated the
     * request, so a genuine one means the request was NOT processed, but the response
     * itself is NOT authenticated (a proxy can produce one). Never treat it as a business
     * outcome. For a top-up the client therefore raises {@link OutcomeUnknown} instead.
     * {@code code} is e.g. INVALID_REQUEST, UNAUTHORIZED, REPLAY_REJECTED,
     * SESSION_RENEWAL_REQUIRED.
     */
    public static class Protocol extends MlbpException {
        private final int httpStatus;
        private final String code;

        public Protocol(int httpStatus, String code) {
            super("MLBP protocol error " + httpStatus + " " + code);
            this.httpStatus = httpStatus;
            this.code = code;
        }

        public int httpStatus() {
            return httpStatus;
        }

        public String code() {
            return code;
        }
    }

    /**
     * The response failed verification (bad tag, wrong binding, malformed). Treat the
     * outcome as UNKNOWN and reconcile with transactionStatus; never as success or failure.
     */
    public static class Security extends MlbpException {
        public Security(String message) {
            super(message);
        }

        public Security(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * No verified response after all retries (timeout, connection reset, 5xx), or an
     * unauthenticated plaintext rejection of a top-up (see {@link #getCause()}). The
     * outcome is UNKNOWN: query transactionStatus with the same idempotency key, or
     * retry the top-up with the same key. Never with a new key.
     */
    public static class OutcomeUnknown extends MlbpException {
        private final String idempotencyKey;

        public OutcomeUnknown(String idempotencyKey, Throwable cause) {
            super("MLBP outcome unknown" + (idempotencyKey == null ? "" : " for key " + idempotencyKey), cause);
            this.idempotencyKey = idempotencyKey;
        }

        public String idempotencyKey() {
            return idempotencyKey;
        }
    }
}
