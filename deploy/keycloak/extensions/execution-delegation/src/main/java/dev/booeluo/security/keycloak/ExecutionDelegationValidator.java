package dev.booeluo.security.keycloak;

import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure validation and claim-binding logic for Booeluo execution delegation grants.
 *
 * Kept free of Keycloak runtime APIs so every security invariant can be unit-tested
 * independently without starting a Keycloak container.
 */
public final class ExecutionDelegationValidator {

    public static final String GRANT_TYPE = "urn:booeluo:params:oauth:grant-type:execution-delegation";
    public static final String SHORTCUT = "bed";
    public static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
    public static final String EXECUTION_SCOPE = "core.registry.execute";
    public static final int MAX_LIFESPAN_SECONDS = 60;
    public static final int MAX_SUBJECT_LIFESPAN_SECONDS = 600;
    public static final int MAX_TOKEN_BYTES = 8192;
    private static final String EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

    public static final Set<String> ALLOWED_FORM_PARAMETERS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "grant_type",
            "client_id",
            "client_secret",
            "client_assertion",
            "client_assertion_type",
            "subject_token",
            "subject_token_type",
            "core_resource_id",
            "core_revision_id",
            "core_job_id"
    )));

    private static final Set<String> FORBIDDEN_JOSE_HEADERS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "crit", "jku", "jwk", "x5u", "x5c"
    )));

    private static final Pattern POSITIVE_ID = Pattern.compile("^[1-9][0-9]{0,18}$");
    private static final Pattern JOB_ID = Pattern.compile("^[a-zA-Z0-9_.:-]{1,128}$");
    private static final Pattern SUBJECT_PATTERN = Pattern.compile("^[\\x20-\\x7e]{1,255}$");

    private ExecutionDelegationValidator() {
    }

    public static final class ValidationException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String error;
        private final int status;

        public ValidationException(String error, String message, int status) {
            super(message);
            this.error = error;
            this.status = status;
        }

        public String getError() {
            return error;
        }

        public int getStatus() {
            return status;
        }
    }

    public static final class ParsedRequest {
        public final String subjectToken;
        public final long resourceId;
        public final long revisionId;
        public final String jobId;

        public ParsedRequest(String subjectToken, long resourceId, long revisionId, String jobId) {
            this.subjectToken = subjectToken;
            this.resourceId = resourceId;
            this.revisionId = revisionId;
            this.jobId = jobId;
        }
    }

    public static final class VerifiedSubjectClaims {
        public final String subject;
        public final String subjectClientId;
        public final String sessionId;
        public final long issuedAt;
        public final long expiresAt;
        public final String acr;

        public VerifiedSubjectClaims(
                String subject,
                String subjectClientId,
                String sessionId,
                long issuedAt,
                long expiresAt,
                String acr
        ) {
            this.subject = subject;
            this.subjectClientId = subjectClientId;
            this.sessionId = sessionId;
            this.issuedAt = issuedAt;
            this.expiresAt = expiresAt;
            this.acr = acr;
        }
    }

    public static ParsedRequest parseAndValidateRequest(Map<String, List<String>> formParams) {
        if (formParams == null) {
            throw new ValidationException("invalid_request", "missing form parameters", 400);
        }
        for (Map.Entry<String, List<String>> entry : formParams.entrySet()) {
            String key = entry.getKey();
            if (!ALLOWED_FORM_PARAMETERS.contains(key)) {
                throw new ValidationException("invalid_request", "unsupported parameter: " + key, 400);
            }
            List<String> values = entry.getValue();
            if (values == null || values.size() != 1) {
                throw new ValidationException("invalid_request", "parameter must be single-valued: " + key, 400);
            }
        }
        String grantType = single(formParams, "grant_type");
        if (!GRANT_TYPE.equals(grantType)) {
            throw new ValidationException("unsupported_grant_type", "unsupported grant_type", 400);
        }
        String subjectTokenType = single(formParams, "subject_token_type");
        if (!ACCESS_TOKEN_TYPE.equals(subjectTokenType)) {
            throw new ValidationException("invalid_request", "subject_token_type must be access_token", 400);
        }
        String subjectToken = single(formParams, "subject_token");
        if (subjectToken == null || subjectToken.isEmpty()
                || subjectToken.getBytes(StandardCharsets.UTF_8).length > MAX_TOKEN_BYTES
                || subjectToken.contains(" ")) {
            throw new ValidationException("invalid_request", "invalid subject_token", 400);
        }
        long resourceId = parsePositiveId(single(formParams, "core_resource_id"), "core_resource_id");
        long revisionId = parsePositiveId(single(formParams, "core_revision_id"), "core_revision_id");
        String jobId = single(formParams, "core_job_id");
        if (jobId == null || !JOB_ID.matcher(jobId).matches()) {
            throw new ValidationException("invalid_request", "invalid core_job_id", 400);
        }
        return new ParsedRequest(subjectToken, resourceId, revisionId, jobId);
    }

    public static String validateSubjectHeader(Map<String, Object> header) {
        if (header == null) {
            throw new ValidationException("invalid_grant", "invalid subject_token header", 400);
        }
        for (String forbidden : FORBIDDEN_JOSE_HEADERS) {
            if (header.containsKey(forbidden)) {
                throw new ValidationException("invalid_grant", "forbidden JOSE header: " + forbidden, 400);
            }
        }
        if (!"RS256".equals(header.get("alg"))) {
            throw new ValidationException("invalid_grant", "subject_token must use RS256", 400);
        }
        Object typ = header.get("typ");
        if (!"at+jwt".equals(typ) && !"application/at+jwt".equals(typ)) {
            throw new ValidationException("invalid_grant", "subject_token must be an RFC 9068 access token", 400);
        }
        Object kidObj = header.get("kid");
        if (!(kidObj instanceof String)) {
            throw new ValidationException("invalid_grant", "subject_token missing kid", 400);
        }
        String kid = (String) kidObj;
        int kidBytes = kid.getBytes(StandardCharsets.UTF_8).length;
        if (kidBytes < 1 || kidBytes > 128) {
            throw new ValidationException("invalid_grant", "invalid subject_token kid", 400);
        }
        return kid;
    }

    public static VerifiedSubjectClaims validateSubjectClaims(
            Map<String, Object> claims,
            String expectedIssuer,
            String allowedSubjectAudience,
            String executionAudience,
            Set<String> allowedSubjectClients,
            String executionClientId,
            String requiredSubjectScope,
            String requiredAcr,
            long nowSeconds
    ) {
        if (claims == null) {
            throw new ValidationException("invalid_grant", "missing subject_token claims", 400);
        }
        if (executionAudience == null || executionAudience.isEmpty()
                || executionAudience.equals(executionClientId)
                || executionAudience.equals(allowedSubjectAudience)) {
            throw new ValidationException("server_error", "execution audience misconfigured", 500);
        }
        if (allowedSubjectAudience == null || allowedSubjectAudience.isEmpty()
                || allowedSubjectClients == null || allowedSubjectClients.isEmpty()
                || requiredSubjectScope == null || requiredSubjectScope.isEmpty()) {
            throw new ValidationException("server_error", "delegation policy misconfigured", 500);
        }
        if (!expectedIssuer.equals(claims.get("iss"))) {
            throw new ValidationException("invalid_grant", "subject_token issuer mismatch", 400);
        }
        List<String> aud = extractAudienceList(claims.get("aud"));
        if (aud.size() != 1 || !allowedSubjectAudience.equals(aud.get(0))) {
            throw new ValidationException("invalid_grant", "subject_token audience mismatch", 400);
        }
        String clientId = requireNonEmptyString(claims.get("client_id"), 255, "invalid_grant", "missing client_id");
        Object azpObj = claims.get("azp");
        if (azpObj != null && !clientId.equals(azpObj)) {
            throw new ValidationException("invalid_grant", "subject_token client_id/azp mismatch", 400);
        }
        if (clientId.equals(executionClientId) || !allowedSubjectClients.contains(clientId)) {
            throw new ValidationException("invalid_grant", "subject_token client is not authorized to delegate", 400);
        }
        String scope = requireNonEmptyString(claims.get("scope"), 4096, "invalid_grant", "missing scope");
        Set<String> scopes = new HashSet<>(Arrays.asList(scope.trim().split("\\s+")));
        if (!scopes.contains(requiredSubjectScope)) {
            throw new ValidationException("invalid_scope", "subject_token lacks required delegation scope", 400);
        }
        String subject = requireNonEmptyString(claims.get("sub"), 255, "invalid_grant", "missing sub");
        if (subject.trim().isEmpty() || !SUBJECT_PATTERN.matcher(subject).matches()) {
            throw new ValidationException("invalid_grant", "invalid sub claim", 400);
        }
        requireNonEmptyString(claims.get("jti"), 255, "invalid_grant", "missing jti");
        String sessionId = requireNonEmptyString(claims.get("sid"), 255, "invalid_grant", "missing sid");

        long iat = requireIntegerClaim(claims.get("iat"), "iat");
        long exp = requireIntegerClaim(claims.get("exp"), "exp");
        if (iat > nowSeconds || nowSeconds >= exp) {
            throw new ValidationException("invalid_grant", "subject_token expired or not yet issued", 400);
        }
        long lifetime = exp - iat;
        if (lifetime < 1 || lifetime > MAX_SUBJECT_LIFESPAN_SECONDS) {
            throw new ValidationException("invalid_grant", "subject_token lifetime out of bounds", 400);
        }
        if (claims.containsKey("nbf") && claims.get("nbf") != null) {
            long nbf = requireIntegerClaim(claims.get("nbf"), "nbf");
            if (nbf > nowSeconds) {
                throw new ValidationException("invalid_grant", "subject_token not yet valid", 400);
            }
        }
        String acr = claims.get("acr") instanceof String ? (String) claims.get("acr") : null;
        if (requiredAcr != null && !requiredAcr.isEmpty() && !requiredAcr.equals(acr)) {
            throw new ValidationException("insufficient_user_authentication",
                    "subject_token does not satisfy required authentication assurance", 400);
        }
        return new VerifiedSubjectClaims(subject, clientId, sessionId, iat, exp, acr);
    }

    public static int parseMaxLifespan(String rawValue) {
        if (rawValue == null || rawValue.trim().isEmpty()) {
            return MAX_LIFESPAN_SECONDS;
        }
        try {
            int parsed = Integer.parseInt(rawValue.trim());
            if (parsed < 1 || parsed > MAX_LIFESPAN_SECONDS) {
                throw new ValidationException("server_error", "execution grant max lifespan must be 1..60", 500);
            }
            return parsed;
        } catch (NumberFormatException exc) {
            throw new ValidationException("server_error", "invalid execution grant max lifespan", 500);
        }
    }

    public static long computeExecutionTtl(long nowSeconds, long subjectExpiresAt, int configuredMaxLifespan) {
        if (configuredMaxLifespan < 1 || configuredMaxLifespan > MAX_LIFESPAN_SECONDS) {
            throw new ValidationException("server_error", "execution grant max lifespan must be 1..60", 500);
        }
        long remaining = subjectExpiresAt - nowSeconds;
        long ttl = Math.min(configuredMaxLifespan, remaining);
        if (ttl < 1) {
            throw new ValidationException("invalid_grant", "subject_token has insufficient remaining lifetime", 400);
        }
        return ttl;
    }

    public static String extractVerifiedWorkloadIdentity(
            X509Certificate[] chain,
            String requiredMtlsSan,
            String executionClientId
    ) {
        if (requiredMtlsSan == null || requiredMtlsSan.isEmpty()) {
            return "client:" + executionClientId;
        }
        if (chain == null || chain.length == 0 || chain[0] == null) {
            throw new ValidationException("invalid_client", "workload mTLS client certificate required", 401);
        }
        X509Certificate leaf = chain[0];
        try {
            leaf.checkValidity();
            List<String> ekus = leaf.getExtendedKeyUsage();
            if (ekus == null || !ekus.contains(EKU_CLIENT_AUTH)) {
                throw new ValidationException("invalid_client", "client certificate lacks clientAuth EKU", 401);
            }
            Collection<List<?>> sans = leaf.getSubjectAlternativeNames();
            List<String> uriSans = new ArrayList<>();
            if (sans != null) {
                for (List<?> entry : sans) {
                    if (entry.size() >= 2 && Integer.valueOf(6).equals(entry.get(0)) && entry.get(1) instanceof String) {
                        uriSans.add((String) entry.get(1));
                    }
                }
            }
            if (uriSans.size() != 1 || !requiredMtlsSan.equals(uriSans.get(0))) {
                throw new ValidationException("invalid_client", "workload certificate URI SAN mismatch", 401);
            }
            return requiredMtlsSan;
        } catch (CertificateExpiredException | CertificateNotYetValidException | CertificateParsingException exc) {
            throw new ValidationException("invalid_client", "invalid workload client certificate", 401);
        }
    }

    public static Map<String, Object> buildExecutionClaims(
            String issuer,
            String subject,
            String executionAudience,
            String executionClientId,
            String jti,
            long nowSeconds,
            long ttlSeconds,
            long resourceId,
            long revisionId,
            String jobId,
            String workloadIdentity,
            String acr
    ) {
        if (ttlSeconds < 1 || ttlSeconds > MAX_LIFESPAN_SECONDS) {
            throw new ValidationException("server_error", "execution grant lifetime out of bounds", 500);
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer);
        claims.put("sub", subject);
        claims.put("aud", executionAudience);
        claims.put("client_id", executionClientId);
        claims.put("azp", executionClientId);
        claims.put("scope", EXECUTION_SCOPE);
        claims.put("jti", jti);
        claims.put("iat", nowSeconds);
        claims.put("nbf", nowSeconds);
        claims.put("exp", nowSeconds + ttlSeconds);
        claims.put("core_resource_id", resourceId);
        claims.put("core_revision_id", revisionId);
        claims.put("core_job_id", jobId);
        claims.put("act", Collections.singletonMap("sub", workloadIdentity));
        if (acr != null && !acr.isEmpty()) {
            claims.put("acr", acr);
        }
        return claims;
    }

    public static Set<String> parseWhitespaceList(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return Collections.emptySet();
        }
        return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(raw.trim().split("\\s+"))));
    }

    private static String single(Map<String, List<String>> params, String key) {
        List<String> values = params.get(key);
        return (values == null || values.isEmpty()) ? null : values.get(0);
    }

    private static long parsePositiveId(String raw, String name) {
        if (raw == null || !POSITIVE_ID.matcher(raw).matches()) {
            throw new ValidationException("invalid_request", "invalid " + name, 400);
        }
        try {
            long value = Long.parseLong(raw);
            if (value <= 0) {
                throw new ValidationException("invalid_request", "invalid " + name, 400);
            }
            return value;
        } catch (NumberFormatException exc) {
            throw new ValidationException("invalid_request", "invalid " + name, 400);
        }
    }

    private static List<String> extractAudienceList(Object aud) {
        if (aud instanceof String) {
            return Collections.singletonList((String) aud);
        }
        if (aud instanceof Collection<?>) {
            List<String> list = new ArrayList<>();
            for (Object item : (Collection<?>) aud) {
                if (!(item instanceof String)) {
                    throw new ValidationException("invalid_grant", "invalid aud claim", 400);
                }
                list.add((String) item);
            }
            return list;
        }
        return Collections.emptyList();
    }

    private static String requireNonEmptyString(Object value, int maxBytes, String error, String message) {
        if (!(value instanceof String)) {
            throw new ValidationException(error, message, 400);
        }
        String text = (String) value;
        int len = text.getBytes(StandardCharsets.UTF_8).length;
        if (len < 1 || len > maxBytes) {
            throw new ValidationException(error, message, 400);
        }
        return text;
    }

    private static long requireIntegerClaim(Object value, String name) {
        if (value instanceof Integer || value instanceof Long) {
            return ((Number) value).longValue();
        }
        if (value instanceof Number) {
            double dbl = ((Number) value).doubleValue();
            long asLong = ((Number) value).longValue();
            if (dbl == (double) asLong) {
                return asLong;
            }
        }
        throw new ValidationException("invalid_grant", "invalid numeric claim: " + name, 400);
    }
}
