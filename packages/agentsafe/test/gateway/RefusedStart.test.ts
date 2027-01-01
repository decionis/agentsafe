import { mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { OAuthTokenSource } from "../../src/credential/OAuthTokenSource.js";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import { EdgeRuntime } from "../../src/service/EdgeRuntime.js";
import { collectedIo, testConfig } from "../support/GatewayHarness.js";

describe("a gateway that is refused once it has started things", () => {
  const directory = mkdtempSync(join(tmpdir(), "refused-start-"));
  const at = (name: string) => join(directory, name);
  const write = (name: string, value: string): void => {
    writeFileSync(at(`${name}.next`), value, { mode: 0o600 });
    renameSync(at(`${name}.next`), at(name));
  };
  afterEach(() => vi.restoreAllMocks());
  afterAll(() => rmSync(directory, { recursive: true, force: true }));

  it("leaves nothing running: no edge runtime, token source or watched secret", async () => {
    const key = policySigningKey(newPolicyKeyPem());
    const signed = signPolicy({
      policy: readPolicyFile(starterPolicy()),
      key,
      orgId: LOCAL_TENANT_ID,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    });
    write("policy.jws", `${signed.token}\n`);
    write("policy.jwks.json", JSON.stringify(policyJwks(key)));
    write("gateway-token", "synthetic-gateway-token-1");
    write("client.secret", "synthetic-client-secret");
    const edge = vi.spyOn(EdgeRuntime.prototype, "stop");
    const tokens = vi.spyOn(OAuthTokenSource.prototype, "close");
    const io = collectedIo();
    await expect(
      Gateway.create(
        testConfig("https://shop.example", {
          file: {
            version: 2,
            authority: {
              kind: "policy",
              policyBundle: at("policy.jws"),
              trustJwks: at("policy.jwks.json"),
              mode: "enforcement",
            },
            identity: { required: false },
            gateway: {
              gatewayToken: { file: at("gateway-token") },
              upstreamToken: {
                tokenUrl: "https://login.example/token",
                grant: "client_credentials",
                clientId: "gateway",
                clientAuth: "client_secret_basic",
                keyFile: at("client.secret"),
              },
            },
            // Read last of all, and not there.
            holds: { dir: at("holds"), keyFile: at("absent") },
          },
        }),
        { env: {}, io, version: "0.0.0-test" },
      ),
    ).rejects.toThrow("HOLD_KEY_UNREADABLE");
    expect(edge).toHaveBeenCalledTimes(1);
    expect(tokens).toHaveBeenCalled();
    // A store still watching would take this up and say so.
    write("gateway-token", "synthetic-gateway-token-2");
    await new Promise((resolve) => setTimeout(resolve, 1_500));
    expect([...io.out, ...io.err].join("\n")).not.toContain("SECRET_ROTATED");
  }, 20_000);
});
