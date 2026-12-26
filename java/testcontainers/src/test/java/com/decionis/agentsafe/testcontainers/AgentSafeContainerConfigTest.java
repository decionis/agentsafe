package com.decionis.agentsafe.testcontainers;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.testcontainers.images.builder.Transferable;
import org.testng.annotations.Test;

/** What the container is configured with, checked without Docker. */
public class AgentSafeContainerConfigTest {
  @Test
  public void namesThePinnedImageByDefault() {
    if (System.getenv(AgentSafeContainer.IMAGE_VARIABLE) != null) return;
    assertEquals(
        AgentSafeContainer.defaultImage().asCanonicalNameString(),
        AgentSafeContainer.DEFAULT_IMAGE);
  }

  @Test
  public void takesAnotherImageFromTheSystemProperty() {
    if (System.getenv(AgentSafeContainer.IMAGE_VARIABLE) != null) return;
    System.setProperty("agentsafe.image", "registry.bank.example/mirror/agentsafe:1.6.0");
    try {
      assertEquals(
          AgentSafeContainer.defaultImage().asCanonicalNameString(),
          "registry.bank.example/mirror/agentsafe:1.6.0");
    } finally {
      System.clearProperty("agentsafe.image");
    }
  }

  @Test
  public void refusesAPresetThatIsNotOneWord() {
    assertThrows(IllegalArgumentException.class, () -> PolicySource.preset("../policy"));
    assertThrows(IllegalArgumentException.class, () -> PolicySource.preset(""));
    assertThrows(IllegalArgumentException.class, () -> PolicySource.yaml(" "));
    assertEquals(PolicySource.preset("strict").preset(), "strict");
  }

  @Test
  public void refusesToStartWithoutAnUpstream() {
    AgentSafeContainer container = new AgentSafeContainer();
    assertThrows(IllegalStateException.class, container::configure);
  }

  @Test
  public void refusesAnEmptyGatewayToken() {
    assertThrows(IllegalArgumentException.class, () -> new AgentSafeContainer().withGatewayToken(" "));
  }

  @Test
  public void copiesASecretOwnedByTheImageUserAndReadableByItAlone() throws Exception {
    TarArchiveEntry entry = entryOf(new OwnedFile("synthetic-token".getBytes(StandardCharsets.UTF_8)),
        "/var/run/agent-safe/gateway-token");
    assertEquals(entry.getLongUserId(), 65532L);
    assertEquals(entry.getLongGroupId(), 65532L);
    assertEquals(entry.getMode() & 0777, 0400);
    assertEquals(entry.getSize(), "synthetic-token".length());
  }

  @Test
  public void makesTheStateDirectoryTheImageUsers() throws Exception {
    TarArchiveEntry entry = entryOf(OwnedDirectory.INSTANCE, "/var/lib/agent-safe");
    assertEquals(entry.isDirectory(), true);
    assertEquals(entry.getLongUserId(), 65532L);
    assertEquals(entry.getMode() & 0777, 0750);
  }

  @Test
  public void keepsASignedPolicyFromBeingChangedAfterward() {
    byte[] bundle = "bundle".getBytes(StandardCharsets.UTF_8);
    SignedPolicy signed = new SignedPolicy(bundle, "{}".getBytes(StandardCharsets.UTF_8));
    bundle[0] = 'X';
    signed.bundle()[0] = 'Y';
    assertEquals(new String(signed.bundle(), StandardCharsets.UTF_8), "bundle");
  }

  private static TarArchiveEntry entryOf(Transferable transferable, String destination) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (TarArchiveOutputStream tar = new TarArchiveOutputStream(bytes)) {
      tar.setBigNumberMode(TarArchiveOutputStream.BIGNUMBER_POSIX);
      transferable.transferTo(tar, destination);
    }
    try (TarArchiveInputStream in = new TarArchiveInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      return in.getNextEntry();
    }
  }
}
