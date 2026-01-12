package com.secure.api.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import jakarta.annotation.PostConstruct;
import java.util.Arrays;
import java.util.List;

@Component
@ConfigurationProperties(prefix = "app")
public class SecurityProperties {
    private final Jwt jwt = new Jwt();
    private final Security security = new Security();

    @PostConstruct
    public void validateConfiguration() {
        String jwtSecret = jwt.getSecret();
        if (jwtSecret == null || jwtSecret.trim().isEmpty()) {
            throw new IllegalStateException("CRITICAL: JWT_SECRET environment variable must be set and non-empty");
        }
        if (jwtSecret.trim().length() < 32) {
            throw new IllegalStateException("CRITICAL: JWT_SECRET must be at least 32 characters for cryptographic security");
        }
        if (jwt.getExpirationMs() <= 0) {
            throw new IllegalStateException("CRITICAL: JWT_EXPIRATION_MS must be positive");
        }
        if (jwt.getExpirationMs() > 86400000) {
            throw new IllegalStateException("CRITICAL: JWT_EXPIRATION_MS must not exceed 24 hours (86400000ms)");
        }
        String allowedOrigins = security.getAllowedOrigins();
        if (allowedOrigins == null || allowedOrigins.trim().isEmpty()) {
            throw new IllegalStateException("CRITICAL: ALLOWED_ORIGINS environment variable must be set explicitly (no wildcards)");
        }
        if (allowedOrigins.contains("*")) {
            throw new IllegalStateException("CRITICAL: ALLOWED_ORIGINS must not contain wildcards (*)");
        }
        if (security.getRateLimit().getCapacity() <= 0 || security.getRateLimit().getRefillTokens() <= 0) {
            throw new IllegalStateException("CRITICAL: Rate limit parameters must be positive");
        }
    }

    public Jwt getJwt() {
        return jwt;
    }

    public Security getSecurity() {
        return security;
    }

    public static class Jwt {
        private String secret;
        private long expirationMs = 3600000;

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        public long getExpirationMs() {
            return expirationMs;
        }

        public void setExpirationMs(long expirationMs) {
            this.expirationMs = expirationMs;
        }
    }

    public static class Security {
        private String allowedOrigins;
        private final RateLimit rateLimit = new RateLimit();

        public String getAllowedOrigins() {
            return allowedOrigins;
        }

        public void setAllowedOrigins(String allowedOrigins) {
            this.allowedOrigins = allowedOrigins;
        }

        public RateLimit getRateLimit() {
            return rateLimit;
        }

        public List<String> getAllowedOriginsList() {
            if (allowedOrigins == null || allowedOrigins.trim().isEmpty()) {
                return List.of();
            }
            return Arrays.stream(allowedOrigins.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .toList();
        }
    }

    public static class RateLimit {
        private int capacity = 100;
        private int refillTokens = 10;
        private int refillDurationSeconds = 60;

        public int getCapacity() {
            return capacity;
        }

        public void setCapacity(int capacity) {
            this.capacity = capacity;
        }

        public int getRefillTokens() {
            return refillTokens;
        }

        public void setRefillTokens(int refillTokens) {
            this.refillTokens = refillTokens;
        }

        public int getRefillDurationSeconds() {
            return refillDurationSeconds;
        }

        public void setRefillDurationSeconds(int refillDurationSeconds) {
            this.refillDurationSeconds = refillDurationSeconds;
        }
    }
}

