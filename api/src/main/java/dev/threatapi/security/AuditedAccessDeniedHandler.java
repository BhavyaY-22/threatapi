package dev.threatapi.security;

import dev.threatapi.audit.AuditLog;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.Principal;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

/** T06: attempts that were blocked are recorded too, not only successful actions. */
@Component
public class AuditedAccessDeniedHandler implements AccessDeniedHandler {

    private final AccessDeniedHandler delegate = new BearerTokenAccessDeniedHandler();
    private final AuditLog audit;

    public AuditedAccessDeniedHandler(AuditLog audit) {
        this.audit = audit;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException ex)
            throws IOException, ServletException {
        Principal user = request.getUserPrincipal();
        audit.record(
            user == null ? "anonymous" : user.getName(),
            request.getMethod() + " " + request.getRequestURI(),
            null,
            "denied");
        delegate.handle(request, response, ex);
    }
}
