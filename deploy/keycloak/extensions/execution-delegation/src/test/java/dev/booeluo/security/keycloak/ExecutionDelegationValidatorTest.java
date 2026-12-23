package dev.booeluo.security.keycloak;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Standalone unit tests for ExecutionDelegationValidator (no external test runner needed).
 */
public final class ExecutionDelegationValidatorTest {

    private static final String ISSUER = "https://localhost:18443/realms/booeluo";
    private static final Set<String> ALLOWED_CLIENTS = Collections.unmodifiableSet(
            new HashSet<>(Collections.singletonList("core-api-client")));

    public static void main(String[] args) {
        testValidRequestAndClaimBinding();
        testRejectsInjectedParametersAndDuplicateParams();
        testRejectsInvalidJobContext();
        testRejectsInvalidSubjectHeaders();
        testRejectsAudienceClientScopeAndExpiryAbuse();
        testEnforcesStepUpAcrWhenConfigured();
        testEnforces60SecondMaximumAndSubjectExpiryCap();
        System.out.println("PASS ExecutionDelegationValidatorTest (all 7 test groups passed)");
    }

    private static Map<String, List<String>> validParams() {
        Map<String, List<String>> map = new HashMap<>();
        map.put("grant_type", Collections.singletonList(ExecutionDelegationValidator.GRANT_TYPE));
        map.put("subject_token_type", Collections.singletonList(ExecutionDelegationValidator.ACCESS_TOKEN_TYPE));
        map.put("subject_token", Collections.singletonList("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.sig"));
        map.put("core_resource_id", Collections.singletonList("42"));
        map.put("core_revision_id", Collections.singletonList("99"));
        map.put("core_job_id", Collections.singletonList("job:abc-123_def.456"));
        return map;
    }

    private static Map<String, Object> validHeader() {
        Map<String, Object> header = new HashMap<>();
        header.put("alg", "RS256");
        header.put("typ", "at+jwt");
        header.put("kid", "key-1");
        return header;
    }

    private static Map<String, Object> validSubjectClaims(long now) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("iss", ISSUER);
        claims.put("sub", "dbed48ce-ec4d-4ddb-8b22-51f46c638c6d");
        claims.put("aud", "core-api");
        claims.put("client_id", "core-api-client");
        claims.put("azp", "core-api-client");
        claims.put("scope", "openid core.execution.delegate");
        claims.put("jti", "token-jti-1");
        claims.put("sid", "session-1");
        claims.put("iat", now - 10);
        claims.put("exp", now + 290);
        claims.put("acr", "aal1");
        return claims;
    }

    private static void testValidRequestAndClaimBinding() {
        ExecutionDelegationValidator.ParsedRequest parsed =
                ExecutionDelegationValidator.parseAndValidateRequest(validParams());
        assertEqual(42L, parsed.resourceId, "resourceId");
        assertEqual(99L, parsed.revisionId, "revisionId");
        assertEqual("job:abc-123_def.456", parsed.jobId, "jobId");

        assertEqual("key-1", ExecutionDelegationValidator.validateSubjectHeader(validHeader()), "kid");

        long now = 1_750_000_000L;
        ExecutionDelegationValidator.VerifiedSubjectClaims subject =
                ExecutionDelegationValidator.validateSubjectClaims(
                        validSubjectClaims(now), ISSUER, "core-api", "core-execution",
                        ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "", now);
        assertEqual("dbed48ce-ec4d-4ddb-8b22-51f46c638c6d", subject.subject, "subject");

        long ttl = ExecutionDelegationValidator.computeExecutionTtl(now, subject.expiresAt, 60);
        assertEqual(60L, ttl, "ttl");

        Map<String, Object> grant = ExecutionDelegationValidator.buildExecutionClaims(
                ISSUER, subject.subject, "core-execution", "core-backend-execution",
                "unique-jti", now, ttl, parsed.resourceId, parsed.revisionId, parsed.jobId,
                "spiffe://security.example.internal/workload/backend", subject.acr);
        assertEqual("core-execution", grant.get("aud"), "aud");
        assertEqual("core-backend-execution", grant.get("client_id"), "client_id");
        assertEqual("core.registry.execute", grant.get("scope"), "scope");
        assertEqual(42L, grant.get("core_resource_id"), "core_resource_id");
        assertEqual(99L, grant.get("core_revision_id"), "core_revision_id");
        assertEqual("job:abc-123_def.456", grant.get("core_job_id"), "core_job_id");
        assertEqual(now + 60L, grant.get("exp"), "exp");
    }

    private static void testRejectsInjectedParametersAndDuplicateParams() {
        for (String injected : Arrays.asList("sub", "actor", "requested_subject", "audience", "aud", "scope", "exp", "jti", "claims")) {
            Map<String, List<String>> params = validParams();
            params.put(injected, Collections.singletonList("attacker-controlled"));
            expectFailure(() -> ExecutionDelegationValidator.parseAndValidateRequest(params), "invalid_request");
        }
        Map<String, List<String>> dup = validParams();
        dup.put("core_job_id", Arrays.asList("job-1", "job-2"));
        expectFailure(() -> ExecutionDelegationValidator.parseAndValidateRequest(dup), "invalid_request");

        Map<String, List<String>> badType = validParams();
        badType.put("subject_token_type", Collections.singletonList("urn:ietf:params:oauth:token-type:id_token"));
        expectFailure(() -> ExecutionDelegationValidator.parseAndValidateRequest(badType), "invalid_request");
    }

    private static void testRejectsInvalidJobContext() {
        for (String badId : Arrays.asList("0", "-1", "01", "abc", "99999999999999999999999")) {
            Map<String, List<String>> p1 = validParams();
            p1.put("core_resource_id", Collections.singletonList(badId));
            expectFailure(() -> ExecutionDelegationValidator.parseAndValidateRequest(p1), "invalid_request");

            Map<String, List<String>> p2 = validParams();
            p2.put("core_revision_id", Collections.singletonList(badId));
            expectFailure(() -> ExecutionDelegationValidator.parseAndValidateRequest(p2), "invalid_request");
        }
        for (String badJob : Arrays.asList("", "bad space", "bad/slash", "x".repeat(129))) {
            Map<String, List<String>> p3 = validParams();
            p3.put("core_job_id", Collections.singletonList(badJob));
            expectFailure(() -> ExecutionDelegationValidator.parseAndValidateRequest(p3), "invalid_request");
        }
    }

    private static void testRejectsInvalidSubjectHeaders() {
        Map<String, Object> jwtTyp = validHeader();
        jwtTyp.put("typ", "JWT");
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectHeader(jwtTyp), "invalid_grant");

        Map<String, Object> hs256 = validHeader();
        hs256.put("alg", "HS256");
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectHeader(hs256), "invalid_grant");

        for (String forbidden : Arrays.asList("crit", "jku", "jwk", "x5u", "x5c")) {
            Map<String, Object> hdr = validHeader();
            hdr.put(forbidden, "evil");
            expectFailure(() -> ExecutionDelegationValidator.validateSubjectHeader(hdr), "invalid_grant");
        }
    }

    private static void testRejectsAudienceClientScopeAndExpiryAbuse() {
        long now = 1_750_000_000L;
        Map<String, Object> wrongAud = validSubjectClaims(now);
        wrongAud.put("aud", "core-execution");
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectClaims(
                wrongAud, ISSUER, "core-api", "core-execution",
                ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "", now), "invalid_grant");

        Map<String, Object> multiAud = validSubjectClaims(now);
        multiAud.put("aud", Arrays.asList("core-api", "account"));
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectClaims(
                multiAud, ISSUER, "core-api", "core-execution",
                ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "", now), "invalid_grant");

        Map<String, Object> wrongClient = validSubjectClaims(now);
        wrongClient.put("client_id", "core-browser");
        wrongClient.put("azp", "core-browser");
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectClaims(
                wrongClient, ISSUER, "core-api", "core-execution",
                ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "", now), "invalid_grant");

        Map<String, Object> wrongScope = validSubjectClaims(now);
        wrongScope.put("scope", "openid core.registry.read core.registry.use");
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectClaims(
                wrongScope, ISSUER, "core-api", "core-execution",
                ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "", now), "invalid_scope");

        Map<String, Object> expired = validSubjectClaims(now);
        expired.put("exp", now - 1);
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectClaims(
                expired, ISSUER, "core-api", "core-execution",
                ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "", now), "invalid_grant");

        Map<String, Object> missingSid = validSubjectClaims(now);
        missingSid.remove("sid");
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectClaims(
                missingSid, ISSUER, "core-api", "core-execution",
                ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "", now), "invalid_grant");
    }

    private static void testEnforcesStepUpAcrWhenConfigured() {
        long now = 1_750_000_000L;
        expectFailure(() -> ExecutionDelegationValidator.validateSubjectClaims(
                validSubjectClaims(now), ISSUER, "core-api", "core-execution",
                ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "aal2", now),
                "insufficient_user_authentication");

        Map<String, Object> elevated = validSubjectClaims(now);
        elevated.put("acr", "aal2");
        ExecutionDelegationValidator.VerifiedSubjectClaims verified =
                ExecutionDelegationValidator.validateSubjectClaims(
                        elevated, ISSUER, "core-api", "core-execution",
                        ALLOWED_CLIENTS, "core-backend-execution", "core.execution.delegate", "aal2", now);
        assertEqual("aal2", verified.acr, "acr");
    }

    private static void testEnforces60SecondMaximumAndSubjectExpiryCap() {
        long now = 1_750_000_000L;
        assertEqual(15L, ExecutionDelegationValidator.computeExecutionTtl(now, now + 15, 60), "capped by subject exp");
        expectFailure(() -> ExecutionDelegationValidator.parseMaxLifespan("61"), "server_error");
        expectFailure(() -> ExecutionDelegationValidator.computeExecutionTtl(now, now + 100, 61), "server_error");
        expectFailure(() -> ExecutionDelegationValidator.computeExecutionTtl(now, now, 60), "invalid_grant");
    }

    private static void assertEqual(Object expected, Object actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected=" + expected + " actual=" + actual);
        }
    }

    private static void expectFailure(Runnable action, String expectedError) {
        try {
            action.run();
        } catch (ExecutionDelegationValidator.ValidationException exc) {
            if (!expectedError.equals(exc.getError())) {
                throw new AssertionError("expected error " + expectedError + " got " + exc.getError());
            }
            return;
        }
        throw new AssertionError("expected ValidationException: " + expectedError);
    }
}
