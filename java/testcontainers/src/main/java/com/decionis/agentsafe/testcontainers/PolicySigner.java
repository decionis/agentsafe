package com.decionis.agentsafe.testcontainers;

import java.io.InputStream;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;

/**
 * Signs a policy for one run, in a short-lived container of the same image, so a test needs
 * neither Node nor the CLI installed. The key is made inside that container and discarded with
 * it; only the bundle and its JWKS come out. No file is shared with the host, so it works with a
 * remote Docker host too.
 */
final class PolicySigner {
  private static final String POLICY = "/tmp/policy.yaml";
  private static final String KEY = "/tmp/policy.key";
  private static final String BUNDLE = "/tmp/policy.jws";
  private static final String JWKS = "/tmp/policy.jwks.json";

  private PolicySigner() {}

  static SignedPolicy sign(DockerImageName image, PolicySource source) {
    try (GenericContainer<?> signer = new GenericContainer<>(image)) {
      // The image's entrypoint is the CLI; here node idles, and each step is an exec.
      signer
          .withCreateContainerCmdModifier(cmd -> cmd.withEntrypoint(AgentSafeContainer.NODE))
          .withCommand("-e", "setInterval(() => {}, 1 << 30)")
          .withEnv("AGENTSAFE_HOME", "/tmp/agentsafe");
      if (source.yaml() != null) {
        signer.withCopyToContainer(Transferable.of(source.yaml(), 0444), POLICY);
      }
      signer.start();
      if (source.preset() != null) {
        run(signer, "policy", "init", "--preset", source.preset(), "--out", POLICY);
      }
      run(signer, "policy", "sign", POLICY, "--key", KEY, "--out", BUNDLE, "--jwks", JWKS, "--days", "1");
      return new SignedPolicy(
          signer.copyFileFromContainer(BUNDLE, InputStream::readAllBytes),
          signer.copyFileFromContainer(JWKS, InputStream::readAllBytes));
    }
  }

  private static void run(GenericContainer<?> signer, String... arguments) {
    String[] command = new String[arguments.length + 2];
    command[0] = AgentSafeContainer.NODE;
    command[1] = AgentSafeContainer.CLI;
    System.arraycopy(arguments, 0, command, 2, arguments.length);
    ExecResult result;
    try {
      result = signer.execInContainer(command);
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("interrupted signing the policy", ex);
    } catch (Exception ex) {
      throw new IllegalStateException("could not sign the policy", ex);
    }
    if (result.getExitCode() != 0) {
      throw new IllegalStateException(
          "agentsafe " + String.join(" ", arguments) + " failed:\n" + result.getStdout() + result.getStderr());
    }
  }
}
