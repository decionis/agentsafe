package com.decionis.agentsafe.testcontainers;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;

/**
 * The AgentSafe gateway as a Testcontainers container, deciding on your own signed policy.
 *
 * <p>No Decionis account and no key: the policy is signed for the run with a key made for it, or
 * you hand in one you signed yourself, and the policy kernel in the image decides. Nothing is sent
 * anywhere, so the same test runs on a machine with no route out.
 *
 * <pre>{@code
 * try (AgentSafeContainer agentsafe = new AgentSafeContainer()
 *     .withPolicyPreset("payments")
 *     .withUpstream("http://host.testcontainers.internal:" + port)
 *     .withGatewayToken(token)
 *     .withMode(AgentSafeContainer.Mode.ENFORCEMENT)) {
 *   agentsafe.start();
 *   // send the agent's writes to agentsafe.getGatewayUrl()
 * }
 * }</pre>
 *
 * <p>The image is {@value #DEFAULT_IMAGE} unless the {@value #IMAGE_VARIABLE} environment variable
 * or the {@code agentsafe.image} system property names another: a mirror in your own registry, or
 * an image built from source.
 */
public class AgentSafeContainer extends GenericContainer<AgentSafeContainer> {
  /** The released image this module was tested with. */
  public static final String DEFAULT_IMAGE = "ghcr.io/decionis/agentsafe:1.10.1";
  /** The environment variable that names another image. */
  public static final String IMAGE_VARIABLE = "AGENTSAFE_IMAGE";
  /** The port the gateway listens on inside the container. */
  public static final int GATEWAY_PORT = 8080;

  /** The image's paths: read-only configuration, read-only secrets, and its one writable place. */
  static final String CONFIG_DIR = "/etc/agentsafe";
  static final String SECRETS_DIR = "/var/run/agent-safe";
  static final String STATE_DIR = "/var/lib/agent-safe";
  static final String HOME_DIR = STATE_DIR + "/home";
  static final String EVIDENCE_DIR = STATE_DIR + "/evidence";
  static final String EVIDENCE_FILE = EVIDENCE_DIR + "/evidence.jsonl";
  static final String NODE = "/nodejs/bin/node";
  static final String CLI = "/app/dist/Cli.js";

  /** How the gateway treats a decision. */
  public enum Mode {
    /** Forward everything and record what would have been decided. */
    SHADOW,
    /** Forward only what the policy allows; hold what needs a person; refuse the rest. */
    ENFORCEMENT;

    String flag() {
      return this == SHADOW ? "shadow" : "enforcement";
    }
  }

  private Mode mode = Mode.SHADOW;
  private PolicySource policy = PolicySource.preset("payments");
  private SignedPolicy signed;
  private String upstream;
  private String gatewayToken;

  /** The default image, or the one {@value #IMAGE_VARIABLE} names. */
  public AgentSafeContainer() {
    this(defaultImage());
  }

  public AgentSafeContainer(String image) {
    this(DockerImageName.parse(image));
  }

  public AgentSafeContainer(DockerImageName image) {
    super(image);
    withExposedPorts(GATEWAY_PORT);
    waitingFor(
        Wait.forHttp("/_agentsafe/readyz")
            .forPort(GATEWAY_PORT)
            .forStatusCode(200)
            .withStartupTimeout(Duration.ofSeconds(60)));
  }

  /** The image to run: {@value #IMAGE_VARIABLE}, then {@code agentsafe.image}, then the default. */
  public static DockerImageName defaultImage() {
    return imageFrom(System.getenv(IMAGE_VARIABLE), System.getProperty("agentsafe.image"));
  }

  /** The image the variable names, else the property, else the pinned release. */
  static DockerImageName imageFrom(String variable, String property) {
    String named = variable;
    if (named == null || named.isBlank()) named = property;
    return DockerImageName.parse(named == null || named.isBlank() ? DEFAULT_IMAGE : named.trim());
  }

  /** Shadow (the default) or enforcement. */
  public AgentSafeContainer withMode(Mode mode) {
    this.mode = Objects.requireNonNull(mode, "mode");
    return this;
  }

  /**
   * One of the presets {@code agentsafe policy init} writes ({@code payments}, the default;
   * {@code strict}, {@code coding}, {@code infrastructure}, {@code support}, {@code database}),
   * signed for this run.
   */
  public AgentSafeContainer withPolicyPreset(String preset) {
    this.policy = PolicySource.preset(preset);
    this.signed = null;
    return this;
  }

  /** Your own policy, as the YAML {@code agentsafe policy sign} reads, signed for this run. */
  public AgentSafeContainer withPolicy(String yaml) {
    this.policy = PolicySource.yaml(yaml);
    this.signed = null;
    return this;
  }

  /** A policy you signed yourself: the bundle and the JWKS the gateway trusts it through. */
  public AgentSafeContainer withSignedPolicy(byte[] bundle, byte[] jwks) {
    this.signed = new SignedPolicy(bundle, jwks);
    return this;
  }

  /**
   * The service the gateway protects. A plain {@code http} address is taken as a hop the test's
   * own network protects, as it is to the test host or between containers.
   */
  public AgentSafeContainer withUpstream(String url) {
    this.upstream = Objects.requireNonNull(url, "url");
    return this;
  }

  /**
   * The token the gateway sends the upstream as {@code AgentSafe-Gateway-Token}, so the service can
   * refuse whatever did not come through the gateway.
   */
  public AgentSafeContainer withGatewayToken(String token) {
    if (token == null || token.isBlank()) throw new IllegalArgumentException("an empty token");
    this.gatewayToken = token;
    return this;
  }

  @Override
  protected void configure() {
    if (upstream == null) {
      throw new IllegalStateException("withUpstream(...) names the service the gateway protects");
    }
    SignedPolicy bundle = signed != null ? signed : PolicySigner.sign(DockerImageName.parse(getDockerImageName()), policy);
    signed = bundle;
    withCopyToContainer(Transferable.of(bundle.bundle(), 0444), CONFIG_DIR + "/policy.jws");
    withCopyToContainer(Transferable.of(bundle.jwks(), 0444), CONFIG_DIR + "/policy.jwks.json");
    // The state directory is the one place the image may write: the approval channel and the
    // evidence journal live there, owned by the image's user.
    withCopyToContainer(OwnedDirectory.INSTANCE, STATE_DIR);
    withEnv("AGENTSAFE_LISTEN", "0.0.0.0:" + GATEWAY_PORT);
    withEnv("AGENTSAFE_UPSTREAM", upstream);
    if (upstream.startsWith("http://")) withEnv("AGENTSAFE_UPSTREAM_INSECURE", "true");
    withEnv("AGENTSAFE_HOME", HOME_DIR);
    withEnv("AGENTSAFE_EVIDENCE_DIR", EVIDENCE_DIR);
    if (gatewayToken != null) {
      withCopyToContainer(
          new OwnedFile(gatewayToken.getBytes(StandardCharsets.UTF_8)),
          SECRETS_DIR + "/gateway-token");
      withEnv("AGENTSAFE_GATEWAY_TOKEN_FILE", SECRETS_DIR + "/gateway-token");
    }
    withCommand(
        "proxy",
        "--mode",
        mode.flag(),
        "--policy-bundle",
        CONFIG_DIR + "/policy.jws",
        "--trust-jwks",
        CONFIG_DIR + "/policy.jwks.json");
  }

  /** The gateway's address from the test: send the agent's requests here. */
  public String getGatewayUrl() {
    return "http://" + getHost() + ":" + getMappedPort(GATEWAY_PORT);
  }

  /** The policy the gateway runs, as signed for this run; null before {@link #start()}. */
  public SignedPolicy getSignedPolicy() {
    return signed;
  }

  /**
   * Approves a hold, as an operator on the gateway's machine does with {@code agentsafe approve}:
   * a held HTTP request runs once; a held MCP call runs once when the agent makes it again.
   */
  public Answer approve(String holdId, String approver) {
    return answer("approve", holdId, approver);
  }

  /** Denies a hold: nothing runs. */
  public Answer deny(String holdId, String approver) {
    return answer("deny", holdId, approver);
  }

  private Answer answer(String verb, String holdId, String approver) {
    ExecResult result =
        exec(NODE, CLI, verb, holdId, "--as", approver, "--port", String.valueOf(GATEWAY_PORT));
    return new Answer(result.getExitCode(), result.getStdout() + result.getStderr());
  }

  /** The gateway's chained evidence so far, one JSON object per line. */
  public String getEvidence() {
    return copyFileFromContainer(
        EVIDENCE_FILE, stream -> new String(stream.readAllBytes(), StandardCharsets.UTF_8));
  }

  /** Runs {@code agentsafe verify chain} on the gateway's evidence, offline, in the container. */
  public Answer verifyEvidence() {
    ExecResult result = exec(NODE, CLI, "verify", "chain", EVIDENCE_FILE);
    return new Answer(result.getExitCode(), result.getStdout() + result.getStderr());
  }

  private ExecResult exec(String... command) {
    try {
      return execInContainer(command);
    } catch (IOException ex) {
      throw new IllegalStateException("could not run " + command[2] + " in the gateway", ex);
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("interrupted running " + command[2], ex);
    }
  }

  /** What an {@code agentsafe} command run in the container came to. */
  public record Answer(int exitCode, String output) {
    /** Whether it exited 0: approved (or denied) and taken, or the evidence verified. */
    public boolean succeeded() {
      return exitCode == 0;
    }
  }
}
