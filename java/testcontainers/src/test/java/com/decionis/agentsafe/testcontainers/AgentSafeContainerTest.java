package com.decionis.agentsafe.testcontainers;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.Testcontainers;
import org.testng.SkipException;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

/**
 * The gateway in a container in front of a service on the test host, on the payments preset:
 * over 10,000 minor units waits for a person, over 100,000 is refused, the rest runs. Skipped
 * when no Docker is reachable.
 */
public class AgentSafeContainerTest {
  private static final Pattern HOLD_ID = Pattern.compile("\"hold_id\"\\s*:\\s*\"([0-9a-f-]{36})\"");

  private final List<String> received = new CopyOnWriteArrayList<>();
  private final List<String> tokens = new CopyOnWriteArrayList<>();
  private final String token = "synthetic-" + UUID.randomUUID();
  private final HttpClient http = HttpClient.newHttpClient();
  private HttpServer service;
  private AgentSafeContainer agentsafe;

  @BeforeClass
  public void start() throws Exception {
    if (!DockerClientFactory.instance().isDockerAvailable()) {
      if ("true".equals(System.getenv("AGENTSAFE_REQUIRE_DOCKER"))) {
        throw new IllegalStateException("AGENTSAFE_REQUIRE_DOCKER is set and no Docker is reachable");
      }
      throw new SkipException("no Docker to run the gateway in");
    }
    service = HttpServer.create(new InetSocketAddress("0.0.0.0", 0), 0);
    service.createContext("/payments", exchange -> {
      received.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
      String presented = exchange.getRequestHeaders().getFirst("AgentSafe-Gateway-Token");
      tokens.add(presented == null ? "" : presented);
      byte[] body = "{\"status\":\"PAID\"}".getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().add("content-type", "application/json");
      exchange.sendResponseHeaders(201, body.length);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    service.start();
    int port = service.getAddress().getPort();
    Testcontainers.exposeHostPorts(port);
    agentsafe = new AgentSafeContainer()
        .withPolicyPreset("payments")
        .withUpstream("http://host.testcontainers.internal:" + port)
        .withGatewayToken(token)
        .withMode(AgentSafeContainer.Mode.ENFORCEMENT);
    agentsafe.start();
  }

  @AfterClass(alwaysRun = true)
  public void stop() {
    if (agentsafe != null) agentsafe.stop();
    if (service != null) service.stop(0);
  }

  private HttpResponse<String> pay(long amountMinor, String reference) throws Exception {
    String body = "{\"amount_minor\":" + amountMinor + ",\"reference\":\"" + reference + "\"}";
    return http.send(
        HttpRequest.newBuilder(URI.create(agentsafe.getGatewayUrl() + "/payments"))
            .header("content-type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  @Test
  public void forwardsAnAllowedWriteOnceWithTheGatewayToken() throws Exception {
    int before = received.size();
    HttpResponse<String> answer = pay(5_000, "synthetic-small");
    assertEquals(answer.statusCode(), 201);
    assertEquals(answer.headers().firstValue("agentsafe-execution").orElse(""), "FORWARDED");
    assertEquals(received.size() - before, 1);
    assertEquals(tokens.get(tokens.size() - 1), token);
  }

  @Test
  public void holdsAWriteForAPersonAndRunsItOnceWhenApproved() throws Exception {
    int before = received.size();
    HttpResponse<String> held = pay(50_000, "synthetic-held");
    assertEquals(held.statusCode(), 202);
    Matcher id = HOLD_ID.matcher(held.body());
    assertTrue(id.find(), held.body());
    assertEquals(received.size(), before);

    AgentSafeContainer.Answer approved = agentsafe.approve(id.group(1), "synthetic-reviewer");
    assertTrue(approved.succeeded(), approved.output());
    assertEquals(received.size() - before, 1);
    assertTrue(received.get(received.size() - 1).contains("synthetic-held"));

    AgentSafeContainer.Answer again = agentsafe.approve(id.group(1), "synthetic-reviewer");
    assertFalse(again.succeeded());
    assertTrue(again.output().contains("LOCAL_APPROVAL_ALREADY_DECIDED"), again.output());
    assertEquals(received.size() - before, 1);
  }

  @Test
  public void refusesAWriteOverTheLimit() throws Exception {
    int before = received.size();
    HttpResponse<String> refused = pay(500_000, "synthetic-refused");
    assertEquals(refused.statusCode(), 403);
    assertEquals(refused.headers().firstValue("agentsafe-state").orElse(""), "BLOCK");
    assertEquals(received.size(), before);
  }

  @Test(dependsOnMethods = {
      "forwardsAnAllowedWriteOnceWithTheGatewayToken",
      "holdsAWriteForAPersonAndRunsItOnceWhenApproved",
      "refusesAWriteOverTheLimit"})
  public void keepsEvidenceThatVerifiesOffline() {
    assertNotNull(agentsafe.getSignedPolicy());
    assertTrue(agentsafe.getEvidence().contains("LOCAL_APPROVAL"));
    AgentSafeContainer.Answer verified = agentsafe.verifyEvidence();
    assertTrue(verified.succeeded(), verified.output());
  }
}
