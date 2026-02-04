package ec.edu.uce.web.api.auth.interfaces;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.Set;

import ec.edu.uce.web.api.auth.config.AuthConfig;
import io.smallrye.jwt.build.Jwt;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.io.StringReader;
import org.jboss.logging.Logger;

@Path("/token")
public class AuthResource {

    private static final Logger log = Logger.getLogger(AuthResource.class);
    private static final String REQUIRED_ROLE = "ADMIN";
    private static final String ERROR_INVALID_CREDENTIALS = "Credenciales inválidas";
    private static final String ERROR_ACCESS_DENIED = "Acceso denegado. Solo los usuarios ADMIN pueden autenticarse.";
    private static final String ERROR_SERVICE_UNAVAILABLE = "Error en el servicio de autenticación";
    private static final String ERROR_MISSING_PARAMS = "Usuario y contraseña son requeridos";

    @Inject
    AuthConfig authConfig;

    private HttpClient httpClient;

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response token(LoginRequest request) {

        String user = request != null ? request.getUser() : null;
        String password = request != null ? request.getPassword() : null;

        try {
            if (!isValidInput(user, password)) {
                log.warnf("Missing credentials - User: %s", user != null ? user : "null");
                return Response.status(Response.Status.BAD_REQUEST)
                        .entity("{\"error\":\"" + ERROR_MISSING_PARAMS + "\"}")
                        .build();
            }

            JsonObject validationResponse = validateCredentialsWithMatriculaAPI(user, password);

            boolean valido = validationResponse.getBoolean("valid", false);
            String role = validationResponse.getString("rol", "USER");

            if (!valido) {
                log.warnf("Failed login - User: %s - Reason: %s", user, ERROR_INVALID_CREDENTIALS);
                return Response.status(Response.Status.UNAUTHORIZED)
                        .entity("{\"error\":\"" + ERROR_INVALID_CREDENTIALS + "\"}")
                        .build();
            }

            if (!REQUIRED_ROLE.equals(role)) {
                log.warnf("Access denied - User: %s - Role: %s (ADMIN required)", user, role);
                return Response.status(Response.Status.FORBIDDEN)
                        .entity("{\"error\":\"" + ERROR_ACCESS_DENIED + "\"}")
                        .build();
            }

            String jwt = generateJWT(user, role);
            String expiresAt = Instant.now().plusSeconds(authConfig.tokenTtl()).toString();

            log.infof("Successful login - User: %s - Role: %s", user, role);
            TokenResponse tokenResponse = new TokenResponse(jwt, expiresAt, role);
            return Response.ok(tokenResponse).build();

        } catch (Exception e) {
            log.errorf(e, "Authentication error - User: %s", user);
            return Response.status(Response.Status.INTERNAL_SERVER_ERROR)
                    .entity("{\"error\":\"" + ERROR_SERVICE_UNAVAILABLE + "\"}")
                    .build();
        }
    }

    private boolean isValidInput(String user, String password) {
        return user != null && !user.trim().isEmpty()
                && password != null && !password.trim().isEmpty();
    }

    private String generateJWT(String user, String role) {
        Instant now = Instant.now();
        long ttl = authConfig.tokenTtl();

        return Jwt.issuer(authConfig.issuer())
                .subject(user)
                .groups(Set.of(role))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(ttl))
                .sign();
    }

    private HttpClient getHttpClient() {
        if (httpClient == null) {
            httpClient = HttpClient.newHttpClient();
        }
        return httpClient;
    }

    private JsonObject validateCredentialsWithMatriculaAPI(String user, String password) throws Exception {
        String json = String.format("{\"username\":\"%s\",\"password\":\"%s\"}", user, password);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(authConfig.matriculaApiUrl()))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build();

        HttpResponse<String> response = getHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        try (JsonReader jsonReader = Json.createReader(new StringReader(response.body()))) {
            return jsonReader.readObject();
        }
    }

    public static class TokenResponse {
        public String accessToken;
        public String expiresAt;
        public String role;

        public TokenResponse() {
        }

        public TokenResponse(String accessToken, String expiresAt, String role) {
            this.accessToken = accessToken;
            this.expiresAt = expiresAt;
            this.role = role;
        }

        public String getAccessToken() {
            return accessToken;
        }

        public void setAccessToken(String accessToken) {
            this.accessToken = accessToken;
        }

        public String getExpiresAt() {
            return expiresAt;
        }

        public void setExpiresAt(String expiresAt) {
            this.expiresAt = expiresAt;
        }

        public String getRole() {
            return role;
        }

        public void setRole(String role) {
            this.role = role;
        }
    }

}