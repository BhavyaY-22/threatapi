package dev.threatapi.documents;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/**
 * T07: reads must go through a method that takes the owner. The inherited
 * findById and findAll ignore ownership and must not be used in this project;
 * a custom Semgrep rule enforces that.
 */
public interface DocumentRepository extends JpaRepository<Document, UUID> {

    Optional<Document> findByIdAndOwnerId(UUID id, String ownerId);

    List<Document> findByOwnerId(String ownerId, Pageable page);

    /** Admin only. Returns how many rows were deleted, so it never loads the content. */
    @Modifying
    @Query("delete from Document d where d.id = :id")
    int removeAsAdmin(@Param("id") UUID id);
}
