import { parse } from "yaml";
import { describe, expect, it } from "vitest";
import { renderHuman } from "../../src/gateway/GatewayReport.js";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  renderConfigFile,
  type GatewayConfigInput,
} from "../../src/gateway/GatewayConfig.js";
import { deploymentFingerprint } from "../../src/posture/DeploymentFingerprint.js";

/**
 * `version: 2` says what `version: 1` left to be inferred: who decides, and,
 * once a gateway enforces, whether an agent must present an identity. Version 1
 * and an inferred authority keep working, and each is named as deprecated.
 */
const TENANT_ID = "00000000-0000-4000-8000-00000000000e";
const KEYED = { DECIONIS_API_KEY: "test-key", DECIONIS_TENANT_ID: TENANT_ID };
const POLICY = { policyBundle: "/p/policy.jws", trustJwks: "/p/policy.jwks.json" };

const load = (input: Partial<GatewayConfigInput>) =>
  GatewayConfigLoader.load({
    env: {},
    version: "1.2.3",
    ...input,
    flags: { upstream: "http://localhost:3000", ...input.flags },
  });
const refusal = (input: Partial<GatewayConfigInput>): GatewayConfigError => {
  try {
    load(input);
  } catch (error) {
    if (error instanceof GatewayConfigError) return error;
    throw error;
  }
  throw new Error("expected a refusal");
};
const v2 = (authority?: Record<string, unknown>, rest: Record<string, unknown> = {}) => ({
  version: 2,
  ...(authority === undefined ? {} : { authority }),
  ...rest,
});
const settings = (input: Partial<GatewayConfigInput>) =>
  (load(input).deprecations ?? []).map((deprecation) => deprecation.setting);

describe("version 2 of the gateway configuration", () => {
  it("refuses to infer who decides, with or without a key or a stored login", () => {
    const credentials = { apiKey: "stored", tenantId: TENANT_ID, endpoint: null };
    for (const input of [{}, { env: KEYED }, { credentials }]) {
      expect(refusal({ file: v2({ mode: "shadow" }), ...input })).toMatchObject({
        code: "CONFIG_MISSING",
        setting: "authority.kind",
      });
      expect(refusal({ file: v2(), ...input }).setting).toBe("authority.kind");
    }
  });

  it("takes the authority from a flag or the environment when the file names none", () => {
    expect(load({ file: v2(), flags: { authority: "demo", mode: "shadow" } }).authority.kind).toBe(
      "LOCAL",
    );
    expect(
      load({ file: v2(), env: { ...KEYED, AGENTSAFE_AUTHORITY: "decionis" } }).authority.kind,
    ).toBe("DECIONIS");
  });

  it("names each authority", () => {
    expect(load({ file: v2({ kind: "demo", mode: "shadow" }) }).authority.kind).toBe("LOCAL");
    expect(load({ file: v2({ kind: "decionis" }), env: KEYED }).authority).toMatchObject({
      kind: "DECIONIS",
      ownPolicy: false,
    });
    expect(load({ file: v2({ kind: "policy", ...POLICY }) }).authority).toMatchObject({
      kind: "EDGE",
      ownPolicy: true,
      endpoint: "local",
    });
  });

  it("keeps kind policy off Decionis when a key is set, where version 1 did not", () => {
    const named = load({ file: v2({ kind: "policy", ...POLICY }), env: KEYED });
    expect(named.authority).toMatchObject({ ownPolicy: true, endpoint: "local" });
    expect(named.authority.edge?.onUnavailable).toBe("block");
    expect(named.secrets.required).not.toContain("DECIONIS_API_KEY");
    const inferred = load({ file: { version: 1, authority: POLICY }, env: KEYED });
    expect(inferred.authority.ownPolicy).toBe(false);
  });

  it("lets a flag replace a file's kind policy, and then refuses the bundle it left behind", () => {
    const file = v2({ kind: "policy", ...POLICY });
    expect(refusal({ file, env: KEYED, flags: { authority: "decionis" } }).setting).toBe(
      "authority.policyBundle",
    );
  });

  it("refuses kind policy with no bundle, and what version 1 used to imply an authority", () => {
    expect(refusal({ file: v2({ kind: "policy" }) })).toMatchObject({
      code: "CONFIG_MISSING",
      setting: "authority.policyBundle",
    });
    expect(refusal({ file: v2({ kind: "local" }) }).setting).toBe("authority.kind");
    expect(refusal({ file: { version: 2, decionis: { mode: "shadow" } } }).code).toBe(
      "CONFIG_INVALID",
    );
    expect(refusal({ file: v2({ endpoint: "local", mode: "shadow" }) }).setting).toBe(
      "authority.endpoint",
    );
  });

  it("asks an enforcing gateway to state identity.required, and refuses true with nothing to check", () => {
    const kind = "demo";
    expect(refusal({ file: v2({ kind, mode: "enforcement" }) })).toMatchObject({
      code: "CONFIG_MISSING",
      setting: "identity.required",
    });
    const stated = v2({ kind, mode: "enforcement" }, { identity: { required: false } });
    expect(load({ file: stated }).authority.mode).toBe("ENFORCEMENT");
    for (const mode of ["shadow", "enforcement"]) {
      expect(refusal({ file: v2({ kind, mode }, { identity: { required: true } }) })).toMatchObject(
        { code: "CONFIG_MISSING", setting: "identity.issuers" },
      );
    }
    expect(refusal({ file: { version: 1, identity: { required: false } } as unknown }).code).toBe(
      "CONFIG_INVALID",
    );
  });
});

describe("what the next major release removes", () => {
  it("names version 1 and an inferred authority, each on its own", () => {
    expect(settings({ file: { version: 1 } })).toEqual(["version", "authority.kind"]);
    expect(settings({ file: { version: 1, authority: { kind: "local" } } })).toEqual(["version"]);
    expect(settings({})).toEqual(["authority.kind"]);
    expect(settings({ env: KEYED })).toEqual(["authority.kind"]);
  });

  it("names nothing once the authority is named", () => {
    expect(settings({ flags: { authority: "local" } })).toEqual([]);
    expect(settings({ env: { AGENTSAFE_AUTHORITY: "demo" } })).toEqual([]);
    expect(settings({ flags: POLICY })).toEqual([]);
    expect(settings({ file: v2({ kind: "demo", mode: "shadow" }) })).toEqual([]);
  });

  it("does not make the same gateway another deployment", () => {
    const runtime = { version: "1.2.3", imageDigest: null };
    const old = load({ file: { version: 1, authority: { kind: "local", mode: "shadow" } } });
    const current = load({ file: v2({ kind: "demo", mode: "shadow" }) });
    expect(deploymentFingerprint(old, runtime).digest).toBe(
      deploymentFingerprint(current, runtime).digest,
    );
  });

  it("says what to use instead on a terminal", () => {
    const text = renderHuman(
      {
        event: "DEPRECATED",
        at: "2027-01-08T00:00:00.000Z",
        setting: "version",
        detail: "version: 1",
        replacement: "version: 2",
        removed_in: "2.0.0",
      },
      { color: false },
    );
    expect(text).toContain("Deprecated   version (version: 1), removed in 2.0.0");
    expect(text).toContain("Use          version: 2");
  });
});

describe("the file init writes", () => {
  it("is version 2, names its authority and starts in either mode", () => {
    for (const mode of ["SHADOW", "ENFORCEMENT"] as const) {
      const file: unknown = parse(
        renderConfigFile({
          upstream: "http://localhost:3000",
          listen: "127.0.0.1:8080",
          mode,
          routes: [],
        }),
      );
      const config = load({ file, flags: {} });
      expect(config.authority).toMatchObject({ kind: "LOCAL", mode });
      expect(config.deprecations).toEqual([]);
    }
  });
});
