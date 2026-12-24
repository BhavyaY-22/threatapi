package dev.threatapi.documents;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class DocumentService {

    private final DocumentRepository documents;

    public DocumentService(DocumentRepository documents) {
        this.documents = documents;
    }

    @Transactional
    public Document create(String ownerId, String title, String content) {
        return documents.save(new Document(ownerId, title, content));
    }

    @Transactional(readOnly = true)
    public Optional<Document> read(UUID id, String ownerId) {
        return documents.findByIdAndOwnerId(id, ownerId);
    }

    @Transactional(readOnly = true)
    public List<Document> list(String ownerId, int page, int size) {
        return documents.findByOwnerId(ownerId, PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "createdAt")));
    }

    @Transactional
    public boolean deleteAsAdmin(UUID id) {
        return documents.removeAsAdmin(id) > 0;
    }
}
