package mls.mlbp.client;

import mls.mlbp.client.MlbpModels.BalanceResult;
import mls.mlbp.client.MlbpModels.LoginResult;
import mls.mlbp.client.MlbpModels.Response;
import mls.mlbp.client.MlbpModels.TransactionResult;

import java.math.BigDecimal;
import java.time.Instant;

/**
 * A logged-in MindLabs session, from {@link MindLabs#connect}. Thread-safe. Close it (or use
 * try-with-resources) to log out; otherwise the server ends it after 15 minutes idle.
 *
 * <pre>{@code
 * try (MindLabsTransactionUnit unit = MindLabs.connect(config, user, password)) {
 *     BalanceResult b = unit.balance().data();
 *     String key = MindLabsTransactionUnit.newIdempotencyKey();   // store with your order first
 *     Response<TransactionResult> r = unit.recharge(key, "0790000000", new BigDecimal("100"), null);
 *     if (!r.isFinal()) r = unit.transactionStatus(key);          // poll later, same key
 * }
 * }</pre>
 *
 * Expired sessions are renewed transparently (new handshake + login, then the same request
 * is sent again with the same idempotency key).
 */
public final class MindLabsTransactionUnit implements AutoCloseable {

    private final MlbpClient client;
    private final HandshakeSessionProvider sessions;

    MindLabsTransactionUnit(MlbpClient client, HandshakeSessionProvider sessions) {
        this.client = client;
        this.sessions = sessions;
    }

    public static String newIdempotencyKey() {
        return MlbpClient.newIdempotencyKey();
    }

    /**
     * Top up a mobile number. Resending with the same key never charges twice.
     *
     * @param amountAfn  whole AFN
     * @param operatorId null to let MindLabs detect the operator
     * @throws MlbpException.OutcomeUnknown no verified answer: call {@link #transactionStatus} with the key
     */
    public Response<TransactionResult> recharge(String idempotencyKey, String receiverNumber, BigDecimal amountAfn,
                                                String operatorId) {
        return client.topup(idempotencyKey, receiverNumber, amountAfn, operatorId);
    }

    /** Recharge with a fresh idempotency key; it comes back in {@code data().idempotencyKey()}. */
    public Response<TransactionResult> recharge(String receiverNumber, BigDecimal amountAfn) {
        return recharge(newIdempotencyKey(), receiverNumber, amountAfn, null);
    }

    public Response<TransactionResult> transactionStatus(String idempotencyKey) {
        return client.transactionStatus(idempotencyKey);
    }

    public Response<BalanceResult> balance() {
        return client.balance();
    }

    /** Username the server logged in, as of the latest login. */
    public String username() {
        LoginResult l = sessions.lastLogin();
        return l == null ? null : l.username();
    }

    /** Hard end of the current session (the server's max lifetime); renewed automatically. */
    public Instant sessionExpiresAt() {
        LoginResult l = sessions.lastLogin();
        return l == null ? null : Instant.ofEpochMilli(l.expiresAt());
    }

    /** Ends the session on the server. Further calls throw. */
    public void logout() {
        sessions.logout();
    }

    @Override
    public void close() {
        logout();
    }
}
