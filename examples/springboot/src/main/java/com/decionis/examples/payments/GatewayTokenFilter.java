package com.decionis.examples.payments;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Refuses every request that did not come through the AgentSafe gateway. The gateway sends its
 * token as {@code AgentSafe-Gateway-Token} on each request it forwards and drops any value a
 * caller sends, so an agent that calls the service directly is refused here. The token is read
 * from a file at start, and compared in constant time.
 *
 * <p>The token says a request passed the gateway, not that it was allowed: run the gateway in
 * enforcement, and keep the service reachable from the gateway alone.
 */
@Component
public class GatewayTokenFilter extends OncePerRequestFilter {
  static final String HEADER = "AgentSafe-Gateway-Token";
  private final byte[] expected;

  public GatewayTokenFilter(@Value("${payments.gateway-token-file}") Path tokenFile) throws IOException {
    String token = Files.readString(tokenFile, StandardCharsets.UTF_8).trim();
    if (token.isEmpty()) throw new IllegalStateException("the gateway token file is empty");
    this.expected = digest(token);
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String presented = request.getHeader(HEADER);
    if (presented == null || !MessageDigest.isEqual(digest(presented), expected)) {
      response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
      response.setContentType("application/json");
      response.getWriter().write("{\"error\":\"NOT_THROUGH_GATEWAY\"}");
      return;
    }
    chain.doFilter(request, response);
  }

  private static byte[] digest(String value) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }
}
