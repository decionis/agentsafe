package com.decionis.agentsafe.testcontainers;

/**
 * A policy bundle as {@code agentsafe policy sign} writes it, and the JWKS a gateway trusts it
 * through. The signing key is never part of it.
 */
public record SignedPolicy(byte[] bundle, byte[] jwks) {
  public SignedPolicy {
    if (bundle == null || bundle.length == 0) throw new IllegalArgumentException("no bundle");
    if (jwks == null || jwks.length == 0) throw new IllegalArgumentException("no JWKS");
    bundle = bundle.clone();
    jwks = jwks.clone();
  }

  @Override
  public byte[] bundle() {
    return bundle.clone();
  }

  @Override
  public byte[] jwks() {
    return jwks.clone();
  }
}
