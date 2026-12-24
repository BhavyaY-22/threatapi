package dev.threatapi.audit;

import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * T06: one structured line per security-relevant action. The request ID is added
 * by {@link RequestIdFilter}. Never pass tokens or document content in here (T08).
 *
 * Values are logged as separate JSON fields, not glued into the message, so a
 * line break in user input cannot fake a second log entry.
 */
@Component
public class AuditLog {

    private static final Logger log = LoggerFactory.getLogger("audit");

    public void record(String actor, String action, UUID documentId, String outcome) {
        log.atInfo()
            .addKeyValue("actor", actor)
            .addKeyValue("action", action)
            .addKeyValue("documentId", String.valueOf(documentId))
            .addKeyValue("outcome", outcome)
            .log("audit");
    }
}
