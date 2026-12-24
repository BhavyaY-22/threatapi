package dev.threatapi.security;

import jakarta.servlet.DispatcherType;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    /** T11: everything is denied unless a line here allows it. */
    @Bean
    SecurityFilterChain api(HttpSecurity http, AuditedAccessDeniedHandler accessDenied) throws Exception {
        http
            // Safe to disable: we use bearer tokens, not cookies, so a browser
            // never attaches credentials to a forged request by itself.
            .csrf(csrf -> csrf.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                .requestMatchers(HttpMethod.GET, "/actuator/health").permitAll()
                .requestMatchers(HttpMethod.POST, "/api/documents").authenticated()
                .requestMatchers(HttpMethod.GET, "/api/documents", "/api/documents/*").authenticated()
                .requestMatchers(HttpMethod.DELETE, "/api/documents/*").hasRole("ADMIN")
                .anyRequest().denyAll())
            .oauth2ResourceServer(oauth -> oauth
                .accessDeniedHandler(accessDenied)
                .jwt(jwt -> jwt.jwtAuthenticationConverter(rolesFromKeycloak())));
        // T13: Spring Security adds "Cache-Control: no-store" to responses by default.
        return http.build();
    }

    /**
     * T01: the signature is checked against Keycloak's public keys, then every
     * validator below must pass. A missing claim counts as a failure.
     */
    @Bean
    JwtDecoder jwtDecoder(
            @Value("${app.security.jwk-set-uri}") String jwkSetUri,
            @Value("${app.security.issuer}") String issuer,
            @Value("${app.security.audience}") String audience) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<Jwt>(List.of(
            // Issuer, plus "not expired" and "not used too early".
            JwtValidators.createDefaultWithIssuer(issuer),
            // Issued for this API, not for another app in the same realm.
            new JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains(audience)),
            // The default expiry check may accept a token with no expiry at all.
            new JwtClaimValidator<Instant>("exp", Objects::nonNull),
            // The subject becomes the document owner, so it must exist.
            new JwtClaimValidator<String>("sub", sub -> sub != null && !sub.isBlank()))));
        return decoder;
    }

    /** Only the Keycloak realm role "admin" is recognised. All others are ignored. */
    private static JwtAuthenticationConverter rolesFromKeycloak() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Map<String, Object> realmAccess = jwt.getClaimAsMap("realm_access");
            boolean admin = realmAccess != null
                && realmAccess.get("roles") instanceof List<?> roles
                && roles.contains("admin");
            return admin
                ? List.<GrantedAuthority>of(new SimpleGrantedAuthority("ROLE_ADMIN"))
                : List.<GrantedAuthority>of();
        });
        return converter;
    }
}
