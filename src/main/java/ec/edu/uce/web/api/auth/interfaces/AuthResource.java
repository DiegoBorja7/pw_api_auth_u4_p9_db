package ec.edu.uce.web.api.auth.interfaces;

import java.time.Instant;
import java.util.Set;

import io.smallrye.jwt.build.Jwt;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;

public class AuthResource {

    @GET
    @Path("/token")
    public TokenResponse token(
            @QueryParam("user") String user,
            @QueryParam("password") String password) {

        // Aqui va la comparacion de usuario y contraseña con la base de datos
        // HACER DE TAREA > VALIDAR USUARIO Y CONTRASEÑA, con role debe ser ADMIN. NUEVA TABLA USUARIOS CON ID, USUARIO, CONTRASEÑA Y ROL
        boolean isAuthenticated = true; // Simulando autenticación exitosa
        if (!isAuthenticated) {
            throw new RuntimeException("Invalid credentials");
        } else {
            String role = "admin"; // Simulando rol de usuario autenticado
            String issuer = "matricula-auth";
            long ttl = 3600;

            Instant now = Instant.now();
            Instant exp = now.plusSeconds(ttl);

            String jwt = Jwt.issuer(issuer)
                    .subject(user)
                    .groups(Set.of(role)) // roles: user / admin
                    .issuedAt(now)
                    .expiresAt(exp)
                    .sign();

            return new TokenResponse(jwt, exp.getEpochSecond(), role);
        }
    }

    public static class TokenResponse {
        public String accessToken;
        public long expiresAt;
        public String role;

        public TokenResponse() {
        }

        public TokenResponse(String accessToken, long expiresAt, String role) {
            this.accessToken = accessToken;
            this.expiresAt = expiresAt;
            this.role = role;
        }
    }
}
