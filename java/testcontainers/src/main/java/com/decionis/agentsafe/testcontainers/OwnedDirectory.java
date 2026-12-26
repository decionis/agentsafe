package com.decionis.agentsafe.testcontainers;

import java.io.IOException;
import java.io.UncheckedIOException;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.testcontainers.images.builder.Transferable;

/** An empty directory owned by the image's user, so the gateway can write its state there. */
final class OwnedDirectory implements Transferable {
  static final OwnedDirectory INSTANCE = new OwnedDirectory();

  private OwnedDirectory() {}

  @Override
  public long getSize() {
    return 0;
  }

  @Override
  public int getFileMode() {
    return 040750;
  }

  @Override
  public String getDescription() {
    return "a directory owned by " + OwnedFile.IMAGE_USER;
  }

  @Override
  public void transferTo(TarArchiveOutputStream tar, String destination) {
    TarArchiveEntry entry = new TarArchiveEntry(destination.endsWith("/") ? destination : destination + "/");
    entry.setMode(getFileMode());
    entry.setIds(OwnedFile.IMAGE_USER, OwnedFile.IMAGE_USER);
    try {
      tar.putArchiveEntry(entry);
      tar.closeArchiveEntry();
    } catch (IOException ex) {
      throw new UncheckedIOException(ex);
    }
  }
}
