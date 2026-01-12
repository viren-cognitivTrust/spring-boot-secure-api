package com.secure.api.service;

import com.secure.api.config.SecurityProperties;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

@Service
public class RateLimitService {

    private final Map<String, TokenBucket> buckets = new ConcurrentHashMap<>();
    private final int capacity;
    private final int refillTokens;
    private final long refillDurationNanos;
    private final ReentrantLock cleanupLock = new ReentrantLock();
    private volatile Instant lastCleanup = Instant.now();

    public RateLimitService(SecurityProperties securityProperties) {
        this.capacity = securityProperties.getSecurity().getRateLimit().getCapacity();
        this.refillTokens = securityProperties.getSecurity().getRateLimit().getRefillTokens();
        this.refillDurationNanos = securityProperties.getSecurity().getRateLimit().getRefillDurationSeconds() * 1_000_000_000L;
    }

    public boolean allowRequest(String clientId) {
        cleanupIfNeeded();
        TokenBucket bucket = buckets.computeIfAbsent(clientId, k -> new TokenBucket(capacity, refillTokens, refillDurationNanos));
        return bucket.tryConsume();
    }

    private void cleanupIfNeeded() {
        Instant now = Instant.now();
        if (now.minusSeconds(300).isAfter(lastCleanup) && cleanupLock.tryLock()) {
            try {
                buckets.entrySet().removeIf(entry -> entry.getValue().isStale(now));
                lastCleanup = now;
            } finally {
                cleanupLock.unlock();
            }
        }
    }

    private static class TokenBucket {
        private final int capacity;
        private final int refillTokens;
        private final long refillDurationNanos;
        private int tokens;
        private Instant lastRefill;
        private Instant lastAccess;
        private final ReentrantLock lock = new ReentrantLock();

        TokenBucket(int capacity, int refillTokens, long refillDurationNanos) {
            this.capacity = capacity;
            this.refillTokens = refillTokens;
            this.refillDurationNanos = refillDurationNanos;
            this.tokens = capacity;
            this.lastRefill = Instant.now();
            this.lastAccess = Instant.now();
        }

        boolean tryConsume() {
            lock.lock();
            try {
                Instant now = Instant.now();
                lastAccess = now;
                refill(now);
                if (tokens > 0) {
                    tokens--;
                    return true;
                }
                return false;
            } finally {
                lock.unlock();
            }
        }

        private void refill(Instant now) {
            long nanosElapsed = now.toEpochMilli() * 1_000_000 - lastRefill.toEpochMilli() * 1_000_000;
            if (nanosElapsed >= refillDurationNanos) {
                int periods = (int) (nanosElapsed / refillDurationNanos);
                tokens = Math.min(capacity, tokens + (refillTokens * periods));
                lastRefill = now;
            }
        }

        boolean isStale(Instant now) {
            return now.minusSeconds(600).isAfter(lastAccess);
        }
    }
}

