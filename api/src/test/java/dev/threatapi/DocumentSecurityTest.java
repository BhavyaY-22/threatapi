package dev.threatapi;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.io.ByteArrayInputStream;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/** Test names start with the threat ID they prove. See docs/threat-model.md. */
class DocumentSecurityTest extends IntegrationTest {

    private final ListAppender<ILoggingEvent> auditEvents = new ListAppender<>() {
        @Override
        protected void append(ILoggingEvent event) {
            event.prepareForDeferredProcessing(); // keep the request ID with the event
            super.append(event);
        }
    };

    // New users for every test, so tests cannot affect each other.
    private final String aliceId = "alice-" + UUID.randomUUID();
    private final String adminId = "admin-" + UUID.randomUUID();
    private final String alice = token(aliceId, "user");
    private final String bob = token("bob-" + UUID.randomUUID(), "user");
    private final String admin = token(adminId, "user", "admin");

    @BeforeEach
    void captureAudit() {
        auditEvents.start();
        ((Logger) LoggerFactory.getLogger("audit")).addAppender(auditEvents);
    }

    @AfterEach
    void releaseAudit() {
        ((Logger) LoggerFactory.getLogger("audit")).detachAppender(auditEvents);
    }

    // --- T07 ------------------------------------------------------------------

    @Test
    @DisplayName("T07 baseline: the owner can read her own document")
    void ownerReads() throws Exception {
        HttpResponse<String> response = get(createDocument(alice), alice);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("for my eyes only");
    }

    @Test
    @DisplayName("T07: another user gets 404 for a document he does not own")
    void otherUserCannotRead() throws Exception {
        HttpResponse<String> response = get(createDocument(alice), bob);
        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).doesNotContain("for my eyes only");
    }

    @Test
    @DisplayName("T07: an admin cannot read other people's documents either")
    void adminCannotRead() throws Exception {
        assertThat(get(createDocument(alice), admin).statusCode()).isEqualTo(404);
    }

    @Test
    @DisplayName("T07: a list contains only the caller's documents")
    void listIsScoped() throws Exception {
        String path = createDocument(alice);
        String id = path.substring(path.lastIndexOf('/') + 1);
        assertThat(get("/api/documents", alice).body()).contains(id);
        assertThat(get("/api/documents", bob).body()).doesNotContain(id);
    }

    // --- T03 ------------------------------------------------------------------

    @Test
    @DisplayName("T03: an ownerId in the body is ignored, the caller stays the owner")
    void ownerCannotBeChosen() throws Exception {
        HttpResponse<String> response = post("""
            {"title": "t", "content": "c", "ownerId": "%s"}""".formatted(aliceId), bob);
        assertThat(response.statusCode()).isEqualTo(201);
        assertThat(get("/api/documents", alice).body()).isEqualTo("[]");
        assertThat(get("/api/documents", bob).body()).contains("\"title\":\"t\"");
    }

    @Test
    @DisplayName("T03: SQL in a field is stored as plain text")
    void sqlIsJustText() throws Exception {
        String attack = "x'); drop table documents; --";
        HttpResponse<String> response = post("""
            {"title": "%s", "content": "c"}""".formatted(attack), alice);
        assertThat(response.statusCode()).isEqualTo(201);
        assertThat(get("/api/documents", alice).body()).contains(attack);
    }

    // --- T11 ------------------------------------------------------------------

    @Test
    @DisplayName("T11: a normal user cannot delete, not even her own document")
    void userCannotDelete() throws Exception {
        String path = createDocument(alice);
        assertThat(delete(path, alice).statusCode()).isEqualTo(403);
        assertThat(get(path, alice).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("T11: an admin can delete")
    void adminDeletes() throws Exception {
        String path = createDocument(alice);
        assertThat(delete(path, admin).statusCode()).isEqualTo(204);
        assertThat(get(path, alice).statusCode()).isEqualTo(404);
    }

    @Test
    @DisplayName("T11: a path nobody allowed is denied, even for an admin")
    void denyByDefault() throws Exception {
        assertThat(get("/actuator/env", admin).statusCode()).isEqualTo(403);
        assertThat(get("/anything", admin).statusCode()).isEqualTo(403);
    }

    // --- T06 ------------------------------------------------------------------

    @Test
    @DisplayName("T06: a delete writes one audit event with who, what and the result")
    void deleteIsAudited() throws Exception {
        String path = createDocument(alice);
        String id = path.substring(path.lastIndexOf('/') + 1);
        auditEvents.list.clear();

        HttpResponse<String> response = delete(path, admin);

        assertThat(auditFields()).containsExactly(
            Map.of("actor", adminId, "action", "delete", "documentId", id, "outcome", "success"));
        assertThat(auditEvents.list.get(0).getMDCPropertyMap().get("requestId"))
            .isEqualTo(response.headers().firstValue("X-Request-Id").orElseThrow());
    }

    @Test
    @DisplayName("T06: a blocked delete is audited as denied")
    void deniedDeleteIsAudited() throws Exception {
        String path = createDocument(alice);
        auditEvents.list.clear();

        delete(path, alice);

        assertThat(auditFields()).singleElement()
            .satisfies(e -> assertThat(e)
                .containsEntry("actor", aliceId)
                .containsEntry("action", "DELETE " + path)
                .containsEntry("outcome", "denied"));
    }

    private List<Map<String, String>> auditFields() {
        return auditEvents.list.stream()
            .map(e -> e.getKeyValuePairs().stream()
                .collect(Collectors.toMap(p -> p.key, p -> String.valueOf(p.value))))
            .toList();
    }

    // --- T10 ------------------------------------------------------------------

    @Test
    @DisplayName("T10: a page size above 50 is rejected")
    void pageSizeIsCapped() throws Exception {
        assertThat(get("/api/documents?size=50", alice).statusCode()).isEqualTo(200);
        assertThat(get("/api/documents?size=51", alice).statusCode()).isEqualTo(400);
    }

    @Test
    @DisplayName("T10: an oversized body is rejected")
    void bodySizeIsCapped() throws Exception {
        String big = "x".repeat(200 * 1024);
        assertThat(post("""
            {"title": "t", "content": "%s"}""".formatted(big), alice).statusCode()).isEqualTo(413);
    }

    @Test
    @DisplayName("T10: a body that hides its size is rejected")
    void chunkedBodyIsRejected() throws Exception {
        byte[] json = "{\"title\": \"t\", \"content\": \"c\"}".getBytes();
        HttpResponse<String> response = send("POST", "/api/documents", alice,
            BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(json)));
        assertThat(response.statusCode()).isEqualTo(411);
    }

    // --- T13 ------------------------------------------------------------------

    @Test
    @DisplayName("T13: private responses tell every cache not to store them")
    void responsesAreNotCacheable() throws Exception {
        HttpResponse<String> response = get(createDocument(alice), alice);
        assertThat(response.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
    }
}
