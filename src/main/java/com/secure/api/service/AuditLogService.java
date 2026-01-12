package com.secure.api.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class AuditLogService {

    private static final Logger auditLogger = LoggerFactory.getLogger("AUDIT");

    public void logCreate(String username, String resourceType, Long resourceId) {
        auditLogger.info("action=CREATE user={} resourceType={} resourceId={}", username, resourceType, resourceId);
    }

    public void logUpdate(String username, String resourceType, Long resourceId) {
        auditLogger.info("action=UPDATE user={} resourceType={} resourceId={}", username, resourceType, resourceId);
    }

    public void logDelete(String username, String resourceType, Long resourceId) {
        auditLogger.info("action=DELETE user={} resourceType={} resourceId={}", username, resourceType, resourceId);
    }

    public void logRead(String username, String resourceType, Long resourceId) {
        auditLogger.info("action=READ user={} resourceType={} resourceId={}", username, resourceType, resourceId);
    }

    public void logAuthentication(String username, boolean success) {
        auditLogger.info("action=AUTH user={} success={}", username, success);
    }
}

