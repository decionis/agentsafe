import { mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Gateway } from "../../src/gateway/Gateway.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
} from "../support/GatewayHarness.js";

/** A secret replaced under a running self-hosted gateway, as an operator replaces a leaked one. */
describe("a secret file replaced while a self-hosted gateway runs", () => {
  const directory = mkdtempSync(join(tmpdir(), "credential-rotation-"));
  const upstream = new UpstreamDouble();
  const at = (name: string) => join(directory, name);
  const replace = (name: string, value: string): void => {
    writeFileSync(at(`${name}.next`), value, { mode: 0o600 });
    renameSync(at(`${name}.next`), at(name));
  };

  beforeAll(async () => await upstream.start());
  afterAll(async () => {
    await upstream.stop();
    rmSync(directory, { recursive: true, force: true });
  });

  it("sends the new value without a restart, and keeps the last good one when it cannot be sent", async () => {
    replace("credential", "synthetic-credential-1");
    replace("token", "synthetic-gateway-token-1");
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        file: {
          version: 2,
          authority: { kind: "demo", mode: "shadow" },
          gateway: {
            upstreamCredential: { header: "x-api-key", file: at("credential") },
            gatewayToken: { file: at("token") },
          },
        },
      }),
      { env: {}, io, version: "0.0.0-test" },
    );
    const server = new GatewayHttpServer(gateway);
    const { port } = await server.listen(0, "127.0.0.1");
    const sent = async () => {
      await (await fetch(`${LOOPBACK_ORIGIN}:${String(port)}/orders`)).text();
      const last = upstream.seen.at(-1);
      return [last?.headers["x-api-key"], last?.headers["agentsafe-gateway-token"]];
    };
    const said = async (event: string, name: string) => {
      const found = () =>
        [...io.out, ...io.err].some((line) => line.includes(event) && line.includes(name));
      await expect.poll(found, { timeout: 10_000, interval: 50 }).toBe(true);
    };

    expect(await sent()).toEqual(["synthetic-credential-1", "synthetic-gateway-token-1"]);
    replace("credential", "synthetic-credential-2");
    await said("SECRET_ROTATED", "DOWNSTREAM_CREDENTIAL");
    expect(await sent()).toEqual(["synthetic-credential-2", "synthetic-gateway-token-1"]);
    replace("token", "synthetic-gateway-token-2");
    await said("SECRET_ROTATED", "AGENTSAFE_GATEWAY_TOKEN");
    expect(await sent()).toEqual(["synthetic-credential-2", "synthetic-gateway-token-2"]);

    // Two lines cannot be one header: every request would fail after its grant was claimed.
    replace("credential", "synthetic-credential\nwith-a-second-line");
    await said("SECRET_RELOAD_REFUSED", "DOWNSTREAM_CREDENTIAL");
    expect(await sent()).toEqual(["synthetic-credential-2", "synthetic-gateway-token-2"]);
    expect([...io.out, ...io.err].join("\n")).not.toContain("synthetic-credential");
    await server.close(50);
    await gateway.close();
  }, 40_000);
});
