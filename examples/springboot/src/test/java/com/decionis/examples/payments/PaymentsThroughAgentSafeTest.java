package com.decionis.examples.payments;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

import com.decionis.agentsafe.testcontainers.AgentSafeContainer;
import com.decionis.examples.payments.agent.PaymentTool;
import com.decionis.examples.payments.agent.ToolResult;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.testng.AbstractTestNGSpringContextTests;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.Testcontainers;
import org.testng.SkipException;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

/**
 * The agent's payment tool, through the AgentSafe gateway in a container, to this service, on
 * the payments preset signed for the run: up to 10,000 minor units runs, over 10,000 waits for a
 * person, over 100,000 is refused. No Decionis account; nothing leaves the machine.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
public class PaymentsThroughAgentSafeTest extends AbstractTestNGSpringContextTests {
  private static final String TOKEN = "synthetic-" + UUID.randomUUID();
  private static final Path TOKEN_FILE = tokenFile();

  @DynamicPropertySource
  static void gatewayToken(DynamicPropertyRegistry registry) {
    registry.add("payments.gateway-token-file", TOKEN_FILE::toString);
  }

  @LocalServerPort private int port;
  @Autowired private PaymentLedger ledger;

  private AgentSafeContainer agentsafe;
  private PaymentTool tool;

  @BeforeClass(dependsOnMethods = "springTestContextPrepareTestInstance")
  public void startGateway() {
    // Without Docker the gateway's tests skip; the service's own refusal is still checked.
    if (!DockerClientFactory.instance().isDockerAvailable()) {
      if ("true".equals(System.getenv("AGENTSAFE_REQUIRE_DOCKER"))) {
        throw new IllegalStateException("AGENTSAFE_REQUIRE_DOCKER is set and no Docker is reachable");
      }
      return;
    }
    Testcontainers.exposeHostPorts(port);
    agentsafe = new AgentSafeContainer()
        .withPolicyPreset("payments")
        .withUpstream("http://host.testcontainers.internal:" + port)
        .withGatewayToken(TOKEN)
        .withMode(AgentSafeContainer.Mode.ENFORCEMENT);
    agentsafe.start();
    tool = new PaymentTool(agentsafe.getGatewayUrl());
  }

  private void requireGateway() {
    if (agentsafe == null) throw new SkipException("no Docker to run the gateway in");
  }

  @AfterClass(alwaysRun = true)
  public void stopGateway() {
    if (agentsafe != null) agentsafe.stop();
  }

  @Test
  public void aRoutinePaymentRunsOnce() {
    requireGateway();
    ToolResult result = tool.pay(5_000, "synthetic-routine");
    assertTrue(result.executed(), result.forModel());
    assertEquals(ledger.countFor("synthetic-routine"), 1);
  }

  @Test
  public void aLargePaymentWaitsForAPersonThenRunsOnce() {
    requireGateway();
    ToolResult held = tool.pay(50_000, "synthetic-large");
    assertFalse(held.executed());
    assertEquals(held.state(), "ESCALATE");
    assertNotNull(held.holdId(), held.forModel());
    assertEquals(ledger.countFor("synthetic-large"), 0);

    AgentSafeContainer.Answer approved = agentsafe.approve(held.holdId(), "synthetic-reviewer");
    assertTrue(approved.succeeded(), approved.output());
    assertEquals(ledger.countFor("synthetic-large"), 1);

    AgentSafeContainer.Answer again = agentsafe.approve(held.holdId(), "synthetic-reviewer");
    assertFalse(again.succeeded());
    assertTrue(again.output().contains("LOCAL_APPROVAL_ALREADY_DECIDED"), again.output());
    assertEquals(ledger.countFor("synthetic-large"), 1);
  }

  @Test
  public void aPaymentOverTheLimitIsRefused() {
    requireGateway();
    ToolResult refused = tool.pay(500_000, "synthetic-over");
    assertFalse(refused.executed());
    assertEquals(refused.state(), "BLOCK");
    assertFalse(refused.retry());
    assertEquals(ledger.countFor("synthetic-over"), 0);
  }

  @Test
  public void theServiceRefusesAnAgentThatGoesAroundTheGateway() throws Exception {
    HttpClient http = HttpClient.newHttpClient();
    for (String token : new String[] {null, "synthetic-guess"}) {
      HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/payments"))
          .header("content-type", "application/json")
          .POST(HttpRequest.BodyPublishers.ofString("{\"amount_minor\":100,\"reference\":\"synthetic-direct\"}"));
      if (token != null) request.header("AgentSafe-Gateway-Token", token);
      HttpResponse<String> answer = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
      assertEquals(answer.statusCode(), 401, answer.body());
    }
    assertEquals(ledger.countFor("synthetic-direct"), 0);
  }

  @Test(dependsOnMethods = {
      "aRoutinePaymentRunsOnce",
      "aLargePaymentWaitsForAPersonThenRunsOnce",
      "aPaymentOverTheLimitIsRefused"})
  public void theRecordVerifiesOffline() {
    requireGateway();
    AgentSafeContainer.Answer verified = agentsafe.verifyEvidence();
    assertTrue(verified.succeeded(), verified.output());
  }

  private static Path tokenFile() {
    try {
      Path file = Files.createTempFile("gateway-token", ".txt");
      Files.writeString(file, TOKEN);
      file.toFile().deleteOnExit();
      return file;
    } catch (IOException ex) {
      throw new UncheckedIOException(ex);
    }
  }
}
