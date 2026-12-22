package mls.mlbp.client;

/**
 * Supplies the current session. Today: {@link Static} (keys provisioned out of band,
 * matching the server's sandbox stand-in). When the MLBP-4.1 handshake service ships,
 * a handshake-based provider replaces it; the rest of the client does not change.
 */
public interface MlbpSessionProvider {

    MlbpSession current();

    /** Called when the server answers SESSION_RENEWAL_REQUIRED for this session. */
    default void invalidate(MlbpSession session) {
    }

    /** @return true if {@link #current()} can now return a different session */
    default boolean canRenew() {
        return false;
    }

    record Static(MlbpSession session) implements MlbpSessionProvider {
        @Override
        public MlbpSession current() {
            return session;
        }
    }
}
