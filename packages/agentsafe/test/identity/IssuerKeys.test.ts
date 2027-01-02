import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { EgressPolicy } from "../../src/egress/EgressPolicy.js";
import { GuardedFetch, type AddressResolver } from "../../src/egress/GuardedFetch.js";
import type { FetchLike } from "../../src/handlers/HandlerRegistration.js";
import { fetchIssuerKeys } from "../../src/identity/IssuerKeys.js";
import { LOOPBACK_ORIGIN } from "../support/GatewayHarness.js";

const KEYS = { keys: [{ kty: "OKP", crv: "Ed25519", x: "synthetic" }] };
const ISSUER = "https://login.example";

describe("an issuer's keys, fetched at start", () => {
  let server: Server;
  let origin: string;
  beforeAll(async () => {
    server = createServer((request, response) => {
      if (request.url === "/keys") response.end(JSON.stringify(KEYS));
      else if (request.url === "/page") response.end("<html>sign in to the network</html>");
      else if (request.url === "/drop") request.socket.destroy();
      else response.writeHead(404).end();
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    origin = `${LOOPBACK_ORIGIN}:${String((server.address() as AddressInfo).port)}`;
  });
  afterAll(() => server.close());

  function guarded(url: string, resolve?: AddressResolver): FetchLike {
    const destination = { origin: new URL(url).origin, pathPrefixes: ["/"], ca: null, pins: [] };
    return new GuardedFetch({
      policy: new EgressPolicy([destination]),
      events: { emit: () => undefined } as never,
      maxResponseBytes: 4_096,
      ...(resolve === undefined ? {} : { resolve }),
    }).fetch;
  }
  const failure = async (url: string, fetch: FetchLike) =>
    await fetchIssuerKeys(url, fetch, "identity.issuers[0].jwksUrl").then(
      () => "no failure",
      (error: unknown) => (error as Error).message,
    );

  it("are the key set the issuer answers", async () => {
    const url = `${origin}/keys`;
    expect(await fetchIssuerKeys(url, guarded(url), "x")).toEqual(KEYS);
  });

  it.each([
    ["/missing", "HTTP_404"],
    ["/page", "INVALID, the answer is not a key set"],
    ["/drop", "ECONNRESET, the gateway could not reach it."],
  ])("say why when %s is what answers", async (path, reason) => {
    const url = `${origin}${path}`;
    const message = await failure(url, guarded(url));
    expect(message).toContain(
      `JWKS_UNAVAILABLE: identity.issuers[0].jwksUrl (${origin}): ${reason}`,
    );
  });

  it("say that nothing listens, and that proxy settings are not used", async () => {
    const url = "http://127.0.0.1:1/keys";
    const message = await failure(url, guarded(url));
    expect(message).toContain("ECONNREFUSED");
    expect(message).toContain("uses no proxy settings");
    expect(message).toContain("set jwksFile");
  });

  it("say that the name leads where the gateway does not connect", async () => {
    const url = `${ISSUER}/keys`;
    const metadata = async () => [{ address: "169.254.169.254", family: 4 as const }];
    expect(await failure(url, guarded(url, metadata))).toBe(
      `JWKS_UNAVAILABLE: identity.issuers[0].jwksUrl (${ISSUER}): EGRESS_ADDRESS_REFUSED, its name answers with an address the gateway does not connect to`,
    );
  });

  it.each<[string, unknown, string]>([
    [
      "a name that is not found",
      { code: "ENOTFOUND" },
      "ENOTFOUND, the gateway could not find its name. It connects directly",
    ],
    ["a certificate that is not trusted", { code: "EGRESS_TLS_REJECTED" }, "NODE_EXTRA_CA_CERTS"],
    ["no answer in time", new DOMException("late", "TimeoutError"), "TIMEOUT, the gateway"],
    ["a code without a hint", { code: "EGRESS_BODY_TOO_LARGE" }, "): EGRESS_BODY_TOO_LARGE"],
  ])("say so for %s", async (_, error, expected) => {
    expect(await failure(`${ISSUER}/keys`, () => Promise.reject(error as Error))).toContain(
      expected,
    );
  });

  it("never repeat an error's own text, which can carry an address or a secret", async () => {
    const error = Object.assign(new Error("secret-path"), { code: "not a code: secret" });
    const message = await failure(`${ISSUER}/keys?token=secret`, () => Promise.reject(error));
    expect(message).toMatch(/: FETCH_FAILED$/);
    expect(message).not.toContain("secret");
  });
});
