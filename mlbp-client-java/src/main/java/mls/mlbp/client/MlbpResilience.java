package mls.mlbp.client;

import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Client-side load shedding: a retry budget shared by the whole client and one
 * circuit breaker per endpoint. Both only decide whether to SEND; neither changes
 * how an answer is interpreted, so idempotency and outcome rules are unaffected.
 *
 * <ul>
 *   <li><b>Retry budget</b> (token bucket, as in gRPC retry throttling): every retryable
 *       failure costs one token, every verified answer earns {@code tokenRatio}. Retries
 *       are allowed only while more than half the tokens remain, so during an outage the
 *       client stops multiplying its own traffic.</li>
 *   <li><b>Circuit breaker</b>: after {@code failureThreshold} consecutive transport
 *       failures or 5xx on one endpoint it opens for {@code openDuration}; then one probe
 *       request is let through. A verified answer, or a plaintext 4xx, closes it.</li>
 *   <li><b>Retry-After</b>: a 429, or a 503 carrying Retry-After, is retried no sooner
 *       than the server asks; a wait longer than {@code maxRetryAfter} is not retried.</li>
 * </ul>
 *
 * @param failureThreshold consecutive failures that open an endpoint's breaker (1..100)
 * @param openDuration     how long an open breaker rejects calls before one probe
 * @param maxTokens        retry budget size (1..1000)
 * @param tokenRatio       tokens earned per success, e.g. 0.1 = one retry per ten successes
 * @param maxRetryAfter    longest Retry-After the client will wait in-line
 */
public record MlbpResilience(int failureThreshold, Duration openDuration, double maxTokens,
                             double tokenRatio, Duration maxRetryAfter) {

    public MlbpResilience {
        if (failureThreshold < 1 || failureThreshold > 100) {
            throw new IllegalArgumentException("failureThreshold must be 1..100");
        }
        if (maxTokens < 1 || maxTokens > 1000 || tokenRatio <= 0 || tokenRatio > maxTokens) {
            throw new IllegalArgumentException("bad retry budget");
        }
        Objects.requireNonNull(openDuration, "openDuration");
        Objects.requireNonNull(maxRetryAfter, "maxRetryAfter");
    }

    public static MlbpResilience defaults() {
        return new MlbpResilience(5, Duration.ofSeconds(30), 10, 0.1, Duration.ofSeconds(30));
    }

    /** Shared mutable state for one client. */
    static final class State {
        private final MlbpResilience settings;
        private final Map<String, Breaker> breakers = new ConcurrentHashMap<>();
        private double tokens;

        State(MlbpResilience settings) {
            this.settings = settings;
            this.tokens = settings.maxTokens();
        }

        MlbpResilience settings() {
            return settings;
        }

        Breaker breaker(String path) {
            return breakers.computeIfAbsent(path, p -> new Breaker(settings));
        }

        synchronized boolean retryAllowed() {
            return tokens > settings.maxTokens() / 2;
        }

        synchronized void onRetryableFailure() {
            tokens = Math.max(0, tokens - 1);
        }

        synchronized void onVerifiedAnswer() {
            tokens = Math.min(settings.maxTokens(), tokens + settings.tokenRatio());
        }

        synchronized double tokens() {
            return tokens;
        }
    }

    enum BreakerState { CLOSED, OPEN, HALF_OPEN }

    static final class Breaker {
        private final MlbpResilience settings;
        private BreakerState state = BreakerState.CLOSED;
        private int failures;
        private long openedAt;
        private boolean probeInFlight;

        Breaker(MlbpResilience settings) {
            this.settings = settings;
        }

        /** @return 0 if the call may go out, else milliseconds until it might */
        synchronized long acquire(long nowMillis) {
            switch (state) {
                case CLOSED:
                    return 0;
                case OPEN:
                    long wait = openedAt + settings.openDuration().toMillis() - nowMillis;
                    if (wait > 0) {
                        return wait;
                    }
                    state = BreakerState.HALF_OPEN;
                    probeInFlight = true;
                    return 0;
                default: // HALF_OPEN: one probe at a time
                    if (probeInFlight) {
                        return Math.max(1, settings.openDuration().toMillis() / 10);
                    }
                    probeInFlight = true;
                    return 0;
            }
        }

        /** The endpoint answered (verified, or a plaintext 4xx). */
        synchronized void onSuccess() {
            state = BreakerState.CLOSED;
            failures = 0;
            probeInFlight = false;
        }

        /** Transport failure or 5xx. */
        synchronized void onFailure(long nowMillis) {
            probeInFlight = false;
            failures++;
            if (state == BreakerState.HALF_OPEN || failures >= settings.failureThreshold()) {
                state = BreakerState.OPEN;
                openedAt = nowMillis;
            }
        }

        /** Neither success nor failure (429, a call that threw before an answer was judged). */
        synchronized void release() {
            probeInFlight = false;
        }

        synchronized BreakerState state() {
            return state;
        }
    }
}
