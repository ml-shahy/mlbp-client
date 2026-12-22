package mls.mlbp.client;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Decrypted response shapes. Unknown fields are ignored so the server can add fields. */
public final class MlbpModels {

    private MlbpModels() {
    }

    /**
     * Verified, decrypted response.
     *
     * @param httpStatus 200 final, 202 not final yet (PROCESSING / UNKNOWN / RECONCILIATION_REQUIRED),
     *                   4xx business rejection
     * @param code       for top-ups and status: the transaction state; otherwise an error code
     */
    public record Response<T>(int httpStatus, boolean success, String code, String message, T data) {

        public boolean isFinal() {
            return httpStatus != 202;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record TransactionResult(
            @JsonProperty("transaction_idempotency_key") String idempotencyKey,
            @JsonProperty("operation") String operation,
            @JsonProperty("transaction_id") String transactionId,
            /** SUCCEEDED, FAILED_FINAL, PROCESSING, UNKNOWN, RECONCILIATION_REQUIRED, ... */
            @JsonProperty("state") String state,
            @JsonProperty("receiver_number") String receiverNumber,
            @JsonProperty("amount") String amount,
            @JsonProperty("currency") String currency,
            @JsonProperty("error_code") String errorCode,
            @JsonProperty("message") String message) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record BalanceResult(
            @JsonProperty("account_reference") String accountReference,
            @JsonProperty("balance") String balance,
            @JsonProperty("currency") String currency,
            @JsonProperty("as_of") String asOf) {
    }

    /** Result of the in-session login. {@code expiresAt}: epoch ms of the session's hard end. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record LoginResult(
            @JsonProperty("username") String username,
            @JsonProperty("expires_at") long expiresAt,
            @JsonProperty("idle_timeout_seconds") long idleTimeoutSeconds) {
    }
}
