package com.decionis.agentsafe.testcontainers;

import java.util.regex.Pattern;

/** What is signed for a run: a preset {@code agentsafe policy init} writes, or YAML of yours. */
record PolicySource(String preset, String yaml) {
  private static final Pattern PRESET = Pattern.compile("^[a-z]{1,32}$");

  static PolicySource preset(String name) {
    if (name == null || !PRESET.matcher(name).matches()) {
      throw new IllegalArgumentException("a preset is one lower-case word, such as payments");
    }
    return new PolicySource(name, null);
  }

  static PolicySource yaml(String text) {
    if (text == null || text.isBlank()) throw new IllegalArgumentException("an empty policy");
    return new PolicySource(null, text);
  }
}
