import { mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  exportPKCS8,
  generateKeyPair,
  importPKCS8,
  jwtVerify,
  SignJWT,
  type CryptoKey,
} from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { OAuthTokenSource } from "../../src/credential/OAuthTokenSource.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
} from "../support/GatewayHarness.js";

/**
 * A secret replaced under a running self-hosted gateway, as an operator replaces a leaked one. Each wait is
 * longer than the 30 seconds the store looks again in: macOS drops change notices when many directories are
 * watched.
 */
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
      await expect.poll(found, { timeout: 40_000, interval: 50 }).toBe(true);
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
  }, 200_000);

  it("keeps signing with the key it has when its replacement cannot sign", async () => {
    const pem = async (algorithm: string) =>
      await exportPKCS8((await generateKeyPair(algorithm, { extractable: true })).privateKey);
    const first = await generateKeyPair("ES256", { extractable: true });
    const next = await generateKeyPair("ES256", { extractable: true });
    replace("client.key", await exportPKCS8(first.privateKey));
    const io = collectedIo();
    const assertions: string[] = [];
    let now = Date.now();
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env: { DECIONIS_ALLOW_INSECURE_LOOPBACK: "true" },
        file: {
          version: 2,
          authority: { kind: "demo", mode: "shadow" },
          gateway: {
            upstreamToken: {
              tokenUrl: "https://login.example/token",
              grant: "client_credentials",
              clientId: "gateway",
              clientAuth: "private_key_jwt",
              keyFile: at("client.key"),
            },
          },
        },
      }),
      {
        env: {},
        io,
        version: "0.0.0-test",
        clock: () => now,
        tokenFetch: async (_, init) => {
          assertions.push(new URLSearchParams(String(init?.body)).get("client_assertion") ?? "");
          return await Promise.resolve(
            Response.json({ access_token: "minted", token_type: "Bearer", expires_in: 60 }),
          );
        },
      },
    );
    const server = new GatewayHttpServer(gateway);
    const { port } = await server.listen(0, "127.0.0.1");
    const signedBy = async (key: CryptoKey) => {
      now += 120_000; // the last token has run out, so another is asked for
      const response = await fetch(`${LOOPBACK_ORIGIN}:${String(port)}/orders`);
      await response.arrayBuffer();
      expect(response.status).toBe(200);
      await jwtVerify(assertions.at(-1) ?? "", key, { currentDate: new Date(now) });
    };
    const lines = (event: string) =>
      [...io.out, ...io.err].filter(
        (line) => line.includes(event) && line.includes("AGENTSAFE_UPSTREAM_CLIENT_KEY"),
      ).length;

    await signedBy(first.publicKey);
    let refused = 0;
    for (const broken of [
      "not a key",
      "-----BEGIN PRIVATE KEY-----\nbroken\n-----END PRIVATE KEY-----",
      await pem("RS256"), // a good key, of an algorithm this client does not sign with
    ]) {
      replace("client.key", broken);
      refused += 1;
      await expect
        .poll(() => lines("SECRET_RELOAD_REFUSED"), { timeout: 40_000, interval: 50 })
        .toBeGreaterThanOrEqual(refused);
      await signedBy(first.publicKey);
    }
    replace("client.key", await exportPKCS8(next.privateKey));
    await expect.poll(() => lines("SECRET_ROTATED"), { timeout: 40_000, interval: 50 }).toBe(1);
    await signedBy(next.publicKey);
    await server.close(50);
    await gateway.close();
  }, 200_000);

  it("takes as a replacement key only what the signing library takes", async () => {
    for (const made of ["ES256", "ES384", "RS256", "PS256", "EdDSA"]) {
      const { privateKey } = await generateKeyPair(made, { extractable: true });
      const pem = await exportPKCS8(privateKey);
      for (const algorithm of ["ES256", "PS256", "RS256"] as const) {
        const signs = await importPKCS8(pem, algorithm)
          .then(
            async (key) => await new SignJWT({}).setProtectedHeader({ alg: algorithm }).sign(key),
          )
          .then(
            () => true,
            () => false,
          );
        const config = { clientAuth: "private_key_jwt", algorithm } as const;
        expect(OAuthTokenSource.accepts(config, Buffer.from(pem)), `${made} ${algorithm}`).toBe(
          signs,
        );
      }
    }
    const secret = { clientAuth: "client_secret_basic", algorithm: "ES256" } as const;
    expect(OAuthTokenSource.accepts(secret, Buffer.from("a secret"))).toBe(true);
  });
});
