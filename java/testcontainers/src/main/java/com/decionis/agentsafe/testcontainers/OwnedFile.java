package com.decionis.agentsafe.testcontainers;

import java.io.IOException;
import java.io.UncheckedIOException;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.testcontainers.images.builder.Transferable;

/**
 * A secret file as the image's production checks accept it: owned by the image's user (65532)
 * and readable by it alone ({@code 0400}). A file copied in as root would be refused.
 */
final class OwnedFile implements Transferable {
  static final int IMAGE_USER = 65532;
  private final byte[] content;

  OwnedFile(byte[] content) {
    this.content = content.clone();
  }

  @Override
  public long getSize() {
    return content.length;
  }

  @Override
  public int getFileMode() {
    return 0100400;
  }

  @Override
  public byte[] getBytes() {
    return content.clone();
  }

  @Override
  public String getDescription() {
    return "a secret file owned by " + IMAGE_USER;
  }

  @Override
  public void transferTo(TarArchiveOutputStream tar, String destination) {
    TarArchiveEntry entry = new TarArchiveEntry(destination);
    entry.setSize(content.length);
    entry.setMode(getFileMode());
    entry.setIds(IMAGE_USER, IMAGE_USER);
    try {
      tar.putArchiveEntry(entry);
      tar.write(content);
      tar.closeArchiveEntry();
    } catch (IOException ex) {
      throw new UncheckedIOException(ex);
    }
  }
}
