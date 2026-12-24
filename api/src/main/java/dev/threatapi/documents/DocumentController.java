package dev.threatapi.documents;

import dev.threatapi.audit.AuditLog;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/documents")
public class DocumentController {

    /** T03: no owner field here, so a client has no way to choose one. */
    public record NewDocument(@NotBlank @Size(max = 200) String title, @NotNull @Size(max = 20_000) String content) {}

    public record DocumentView(UUID id, String title, String content, Instant createdAt) {}

    public record DocumentSummary(UUID id, String title, Instant createdAt) {}

    private final DocumentService documents;
    private final AuditLog audit;

    public DocumentController(DocumentService documents, AuditLog audit) {
        this.documents = documents;
        this.audit = audit;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public DocumentView create(@AuthenticationPrincipal Jwt user, @Valid @RequestBody NewDocument body) {
        Document saved = documents.create(user.getSubject(), body.title(), body.content());
        audit.record(user.getSubject(), "create", saved.getId(), "success");
        return view(saved);
    }

    /** T07: a document you do not own looks exactly like one that does not exist. */
    @GetMapping("/{id}")
    public DocumentView read(@AuthenticationPrincipal Jwt user, @PathVariable UUID id) {
        return documents.read(id, user.getSubject())
            .map(DocumentController::view)
            .orElseThrow(DocumentController::notFound);
    }

    /** T10: the page size has a hard upper limit. */
    @GetMapping
    public List<DocumentSummary> list(
            @AuthenticationPrincipal Jwt user,
            @RequestParam(defaultValue = "0") @Min(0) @Max(10_000) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(50) int size) {
        return documents.list(user.getSubject(), page, size).stream()
            .map(d -> new DocumentSummary(d.getId(), d.getTitle(), d.getCreatedAt()))
            .toList();
    }

    /** T11: SecurityConfig lets only admins reach this. T06: every attempt is audited. */
    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@AuthenticationPrincipal Jwt user, @PathVariable UUID id) {
        boolean deleted = documents.deleteAsAdmin(id);
        audit.record(user.getSubject(), "delete", id, deleted ? "success" : "not_found");
        if (!deleted) {
            throw notFound();
        }
    }

    private static DocumentView view(Document d) {
        return new DocumentView(d.getId(), d.getTitle(), d.getContent(), d.getCreatedAt());
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
}
