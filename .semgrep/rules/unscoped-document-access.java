// Test cases for unscoped-document-access.yaml. This file is never compiled.
// "ruleid" lines must be reported, "ok" lines must not.

class VulnerableService {
    private final DocumentRepository documents;
    private final EntityManager entityManager;

    Object plantedBug(UUID id, String ownerId) {
        // ruleid: unscoped-document-lookup
        return documents.findById(id);
    }

    Object fixed(UUID id, String ownerId) {
        // ok: unscoped-document-lookup
        return documents.findByIdAndOwnerId(id, ownerId);
    }

    Object everything() {
        // ruleid: unscoped-document-lookup
        return documents.findAll();
    }

    Object leaksExistence(UUID id) {
        // ruleid: unscoped-document-lookup
        return documents.existsById(id);
    }

    Object methodReference(Optional<UUID> id) {
        // ruleid: unscoped-document-lookup
        return id.flatMap(documents::findById);
    }

    Object aroundTheRepository(UUID id) {
        // ruleid: unscoped-document-lookup
        return entityManager.find(Document.class, id);
    }

    Object ownList(String ownerId, Pageable page) {
        // ok: unscoped-document-lookup
        return documents.findByOwnerId(ownerId, page);
    }

    Object otherData(UserRepository users, UUID id) {
        // ok: unscoped-document-lookup
        return users.findById(id);
    }
}

interface DocumentRepository extends JpaRepository<Document, UUID> {

    // ok: document-query-without-owner
    Optional<Document> findByIdAndOwnerId(UUID id, String ownerId);

    // ok: document-query-without-owner
    List<Document> findByOwnerId(String ownerId, Pageable page);

    // ruleid: document-query-without-owner
    List<Document> findByTitle(String title);

    // ok: document-query-without-owner
    int removeAsAdmin(UUID id);
}
