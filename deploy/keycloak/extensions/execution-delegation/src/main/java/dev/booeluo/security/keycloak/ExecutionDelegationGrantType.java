package dev.booeluo.security.keycloak;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.core.CacheControl;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.common.util.Base64Url;
import org.keycloak.common.util.Time;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.grants.OAuth2GrantType;
import org.keycloak.services.CorsErrorResponseException;
import org.keycloak.services.Urls;
import org.keycloak.services.x509.X509ClientCertificateLookup;

import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Narrowly scoped Keycloak OAuth 2.0 grant type that mints short-lived (<= 60s),
 * job-bound RFC 9068 execution grants for Core redemption.
 */
public final class ExecutionDelegationGrantType implements OAuth2GrantType {

    public static final String ATTR_ENABLED = "booeluo.execution.delegation.enabled";
    public static final String ATTR_AUDIENCE = "booeluo.execution.audience";
    public static final String ATTR_ALLOWED_SUBJECT_AUDIENCE = "booeluo.execution.allowed.subject.audience";
    public static final String ATTR_ALLOWED_SUBJECT_CLIENTS = "booeluo.execution.allowed.subject.clients";
    public static final String ATTR_REQUIRED_SUBJECT_SCOPE = "booeluo.execution.required.subject.scope";
    public static final String ATTR_MAX_LIFESPAN = "booeluo.execution.max.lifespan";
    public static final String ATTR_REQUIRED_MTLS_SAN = "booeluo.execution.required.mtls.san";
    public static final String ATTR_REQUIRED_ACR = "booeluo.execution.required.acr";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<Map<String, Object>>() {};

    @Override
    public EventType getEventType() {
        return EventType.TOKEN_EXCHANGE;
    }

    @Override
    public Set<String> getTokenParameterNames() {
        return ExecutionDelegationValidator.ALLOWED_FORM_PARAMETERS;
    }

    @Override
    public boolean isConfidentialOnlyGrantType() {
        return true;
    }

    @Override
    public Response process(Context context) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        ClientModel client = context.getClient();
        EventBuilder event = context.getEvent();
        try {
            if (client == null || !client.isEnabled() || client.isPublicClient() || client.isBearerOnly()) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "unauthorized_client", "confidential execution client required", 401);
            }
            if (!"true".equals(client.getAttribute(ATTR_ENABLED))) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "unauthorized_client", "client is not authorized for execution delegation", 403);
            }

            String requiredMtlsSan = trimToEmpty(client.getAttribute(ATTR_REQUIRED_MTLS_SAN));
            X509Certificate[] certChain = null;
            if (!requiredMtlsSan.isEmpty()) {
                X509ClientCertificateLookup lookup = session.getProvider(X509ClientCertificateLookup.class);
                if (lookup == null) {
                    throw new ExecutionDelegationValidator.ValidationException(
                            "server_error", "X.509 client certificate lookup unavailable", 500);
                }
                certChain = lookup.getCertificateChain(context.getRequest());
            }
            String workloadIdentity = ExecutionDelegationValidator.extractVerifiedWorkloadIdentity(
                    certChain, requiredMtlsSan, client.getClientId());

            MultivaluedMap<String, String> formParams = context.getFormParams();
            Map<String, List<String>> paramMap = new LinkedHashMap<>();
            if (formParams != null) {
                for (Map.Entry<String, List<String>> entry : formParams.entrySet()) {
                    paramMap.put(entry.getKey(), entry.getValue());
                }
            }
            ExecutionDelegationValidator.ParsedRequest parsed =
                    ExecutionDelegationValidator.parseAndValidateRequest(paramMap);

            String executionAudience = trimToEmpty(client.getAttribute(ATTR_AUDIENCE));
            String allowedSubjectAudience = trimToEmpty(client.getAttribute(ATTR_ALLOWED_SUBJECT_AUDIENCE));
            Set<String> allowedSubjectClients = ExecutionDelegationValidator.parseWhitespaceList(
                    client.getAttribute(ATTR_ALLOWED_SUBJECT_CLIENTS));
            String requiredSubjectScope = trimToEmpty(client.getAttribute(ATTR_REQUIRED_SUBJECT_SCOPE));
            String requiredAcr = trimToEmpty(client.getAttribute(ATTR_REQUIRED_ACR));
            int maxLifespan = ExecutionDelegationValidator.parseMaxLifespan(client.getAttribute(ATTR_MAX_LIFESPAN));

            JWSInput jws = parseJws(parsed.subjectToken);
            Map<String, Object> header = decodeJsonObject(Base64Url.decode(jws.getEncodedHeader()), "header");
            String kid = ExecutionDelegationValidator.validateSubjectHeader(header);

            KeyWrapper verifyKey = session.keys().getKey(realm, kid, KeyUse.SIG, Algorithm.RS256);
            if (verifyKey == null) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "unknown or inactive subject_token signing key", 400);
            }
            SignatureProvider sigProvider = session.getProvider(SignatureProvider.class, Algorithm.RS256);
            if (sigProvider == null) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "server_error", "RS256 signature provider unavailable", 500);
            }
            SignatureVerifierContext verifier = sigProvider.verifier(verifyKey);
            byte[] signingInput = jws.getEncodedSignatureInput().getBytes(StandardCharsets.UTF_8);
            if (!verifier.verify(signingInput, jws.getSignature())) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "subject_token signature verification failed", 400);
            }

            Map<String, Object> subjectClaims = decodeJsonObject(jws.getContent(), "payload");
            String issuer = Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName());
            long now = Time.currentTimeMillis() / 1000L;
            ExecutionDelegationValidator.VerifiedSubjectClaims verified =
                    ExecutionDelegationValidator.validateSubjectClaims(
                            subjectClaims,
                            issuer,
                            allowedSubjectAudience,
                            executionAudience,
                            allowedSubjectClients,
                            client.getClientId(),
                            requiredSubjectScope,
                            requiredAcr,
                            now
                    );

            ClientModel subjectClient = realm.getClientByClientId(verified.subjectClientId);
            if (subjectClient == null || !subjectClient.isEnabled()) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "delegating client is disabled or missing", 400);
            }
            UserModel user = session.users().getUserById(realm, verified.subject);
            if (user == null || !user.isEnabled()) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "delegated user is disabled or missing", 400);
            }
            UserSessionModel userSession = session.sessions().getUserSession(realm, verified.sessionId);
            if (userSession == null
                    || userSession.getState() != UserSessionModel.State.LOGGED_IN
                    || userSession.getUser() == null
                    || !verified.subject.equals(userSession.getUser().getId())) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "delegated user session is inactive or revoked", 400);
            }
            AuthenticatedClientSessionModel clientSession =
                    userSession.getAuthenticatedClientSessionByClient(subjectClient.getId());
            if (clientSession == null) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "delegating client session is no longer active", 400);
            }
            int realmNotBefore = realm.getNotBefore();
            int clientNotBefore = subjectClient.getNotBefore();
            int userNotBefore = session.users().getNotBeforeOfUser(realm, user);
            if ((realmNotBefore > 0 && verified.issuedAt < realmNotBefore)
                    || (clientNotBefore > 0 && verified.issuedAt < clientNotBefore)
                    || (userNotBefore > 0 && verified.issuedAt < userNotBefore)) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "subject_token was issued before revocation cutoff", 400);
            }

            long ttl = ExecutionDelegationValidator.computeExecutionTtl(now, verified.expiresAt, maxLifespan);
            String jti = UUID.randomUUID().toString();
            Map<String, Object> grantClaims = ExecutionDelegationValidator.buildExecutionClaims(
                    issuer,
                    user.getId(),
                    executionAudience,
                    client.getClientId(),
                    jti,
                    now,
                    ttl,
                    parsed.resourceId,
                    parsed.revisionId,
                    parsed.jobId,
                    workloadIdentity,
                    verified.acr
            );

            KeyWrapper activeKey = session.keys().getActiveKey(realm, KeyUse.SIG, Algorithm.RS256);
            if (activeKey == null) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "server_error", "no active RS256 realm signing key", 500);
            }
            SignatureSignerContext signer = sigProvider.signer(activeKey);
            String signedGrant = new JWSBuilder()
                    .type("at+jwt")
                    .kid(activeKey.getKid())
                    .jsonContent(grantClaims)
                    .sign(signer);

            event.user(user);
            event.session(userSession);
            event.detail(Details.GRANT_TYPE, ExecutionDelegationValidator.GRANT_TYPE);
            event.detail("core_resource_id", Long.toString(parsed.resourceId));
            event.detail("core_revision_id", Long.toString(parsed.revisionId));
            event.detail("core_job_id", parsed.jobId);
            event.detail("workload_identity", workloadIdentity);
            event.success();

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("access_token", signedGrant);
            body.put("token_type", "Bearer");
            body.put("expires_in", ttl);
            body.put("scope", ExecutionDelegationValidator.EXECUTION_SCOPE);
            body.put("issued_token_type", ExecutionDelegationValidator.ACCESS_TOKEN_TYPE);

            CacheControl noStore = new CacheControl();
            noStore.setNoStore(true);
            noStore.setNoCache(true);
            Response.ResponseBuilder response = Response.ok(body, MediaType.APPLICATION_JSON_TYPE)
                    .cacheControl(noStore)
                    .header("Pragma", "no-cache");
            return context.getCors().add(response);
        } catch (ExecutionDelegationValidator.ValidationException exc) {
            event.error(exc.getError());
            throw new CorsErrorResponseException(
                    context.getCors(),
                    exc.getError(),
                    exc.getMessage(),
                    Response.Status.fromStatusCode(exc.getStatus())
            );
        } catch (CorsErrorResponseException exc) {
            throw exc;
        } catch (Exception exc) {
            event.error("server_error");
            throw new CorsErrorResponseException(
                    context.getCors(),
                    "server_error",
                    "execution delegation failed",
                    Response.Status.INTERNAL_SERVER_ERROR
            );
        }
    }

    @Override
    public void close() {
    }

    private static JWSInput parseJws(String token) {
        try {
            return new JWSInput(token);
        } catch (Exception exc) {
            throw new ExecutionDelegationValidator.ValidationException(
                    "invalid_grant", "malformed subject_token", 400);
        }
    }

    private static Map<String, Object> decodeJsonObject(byte[] bytes, String label) {
        try {
            Map<String, Object> map = MAPPER.readValue(bytes, MAP_TYPE);
            if (map == null) {
                throw new ExecutionDelegationValidator.ValidationException(
                        "invalid_grant", "empty subject_token " + label, 400);
            }
            return map;
        } catch (ExecutionDelegationValidator.ValidationException exc) {
            throw exc;
        } catch (Exception exc) {
            throw new ExecutionDelegationValidator.ValidationException(
                    "invalid_grant", "invalid subject_token " + label, 400);
        }
    }

    private static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }
}
