package dev.threatapi;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.PlainJWT;
import java.time.Instant;
import java.util.Date;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** T01: each test breaks exactly one property of a token that is otherwise valid. */
class TokenSecurityTest extends IntegrationTest {

    private int statusFor(String token) throws Exception {
        return get("/api/documents", token).statusCode();
    }

    @Test
    @DisplayName("T01 baseline: a valid token is accepted")
    void validToken() throws Exception {
        assertThat(statusFor(token("alice"))).isEqualTo(200);
    }

    @Test
    @DisplayName("T01: no token is rejected")
    void noToken() throws Exception {
        assertThat(statusFor(null)).isEqualTo(401);
    }

    @Test
    @DisplayName("T01: a token signed with the attacker's key is rejected")
    void forgedSignature() throws Exception {
        // Same key ID as the real one, so only the signature check can catch it.
        String forged = sign(claims("alice").build(), newKey(SIGNING_KEY.getKeyID()));
        assertThat(statusFor(forged)).isEqualTo(401);
    }

    @Test
    @DisplayName("T01: an unsigned token (alg=none) is rejected")
    void unsignedToken() throws Exception {
        assertThat(statusFor(new PlainJWT(claims("alice").build()).serialize())).isEqualTo(401);
    }

    @Test
    @DisplayName("T01: a token from another issuer is rejected")
    void wrongIssuer() throws Exception {
        String token = sign(claims("alice").issuer("http://evil/realms/threatapi").build(), SIGNING_KEY);
        assertThat(statusFor(token)).isEqualTo(401);
    }

    @Test
    @DisplayName("T01: a token meant for another app is rejected")
    void wrongAudience() throws Exception {
        String token = sign(claims("alice").audience("another-app").build(), SIGNING_KEY);
        assertThat(statusFor(token)).isEqualTo(401);
    }

    @Test
    @DisplayName("T01: an expired token is rejected")
    void expired() throws Exception {
        Instant now = Instant.now();
        String token = sign(claims("alice")
            .issueTime(Date.from(now.minusSeconds(900)))
            .expirationTime(Date.from(now.minusSeconds(600)))
            .build(), SIGNING_KEY);
        assertThat(statusFor(token)).isEqualTo(401);
    }

    @Test
    @DisplayName("T01: a token without an expiry is rejected")
    void noExpiry() throws Exception {
        String token = sign(claims("alice").expirationTime(null).build(), SIGNING_KEY);
        assertThat(statusFor(token)).isEqualTo(401);
    }

    @Test
    @DisplayName("T01: a token without a subject is rejected")
    void noSubject() throws Exception {
        String token = sign(claims("alice").subject(null).build(), SIGNING_KEY);
        assertThat(statusFor(token)).isEqualTo(401);
    }
}
