package com.decionis.examples.payments.agent;

import java.util.List;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClient;

/**
 * The agent's payment tool. It sends the write to the AgentSafe gateway, never to the service,
 * and reads the gateway's answer: forwarded (it ran), held for a person, or refused. Register
 * {@link #pay} as a tool in Spring AI, LangChain4j or your own loop; it decides nothing itself.
 */
public class PaymentTool {
  private static final ParameterizedTypeReference<Map<String, Object>> JSON =
      new ParameterizedTypeReference<>() {};
  private final RestClient gateway;

  public PaymentTool(String gatewayUrl) {
    this.gateway = RestClient.builder().baseUrl(gatewayUrl).build();
  }

  /** Pays {@code amountMinor} (minor units: 10000 is 100.00) with a reference. */
  public ToolResult pay(long amountMinor, String reference) {
    ResponseEntity<Map<String, Object>> answer = gateway.post()
        .uri("/payments")
        .contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("amount_minor", amountMinor, "reference", reference))
        .retrieve()
        .onStatus(status -> true, (request, response) -> {})
        .toEntity(JSON);
    String execution = answer.getHeaders().getFirst("agentsafe-execution");
    Map<String, Object> body = answer.getBody() == null ? Map.of() : answer.getBody();
    if ("FORWARDED".equals(execution) && answer.getStatusCode().is2xxSuccessful()) {
      return new ToolResult("ALLOW", true, null, List.of(), false);
    }
    String state = answer.getHeaders().getFirst("agentsafe-state");
    Object holdId = body.get("hold_id");
    return new ToolResult(
        state == null ? "ERROR" : state,
        false,
        holdId instanceof String id ? id : null,
        reasonCodes(body.get("reason_codes")),
        "AUTHORITY_UNAVAILABLE".equals(state));
  }

  private static List<String> reasonCodes(Object value) {
    if (!(value instanceof List<?> list)) return List.of();
    return list.stream().map(String::valueOf).toList();
  }
}
