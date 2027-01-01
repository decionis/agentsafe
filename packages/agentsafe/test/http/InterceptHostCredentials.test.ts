import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect as tlsConnect } from "node:tls";
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";
import { governedConfig, runIntercept } from "../../src/cli/Intercept.js";
import { GatewayConfigLoader } from "../../src/gateway/GatewayConfig.js";
import { startOnFreePorts } from "../support/Environment.js";
import { verifyAuditChain } from "../../src/verify/VerifyAuditChain.js";
import { fakeProcess, type FakeProcess } from "../support/GatewayHarness.js";
import { TestCertificateAuthority } from "../support/TestCertificateAuthority.js";

/** `intercept.hosts`: each governed host is presented its own secret, and never another's. */
const directory = mkdtempSync(join(tmpdir(), "intercept-hosts-"));
const secret = (name: string, value = `synthetic-${name}`) => {
  const path = join(directory, name);
  writeFileSync(path, value);
  return path;
};
const ERP = "erp.example";
const CRM = "crm.example";
const PLAIN = "open.example";
const TOKENS = "https://login.example/token";
const credential = (name: string) => ({
  upstreamCredential: { header: "x-api-key", file: secret(name) },
});
const minted = {
  upstreamToken: {
    tokenUrl: TOKENS,
    grant: "client_credentials",
    clientId: "agentsafe",
    clientAuth: "client_secret_basic",
    keyFile: secret("client-secret"),
  },
};

describe("agentsafe intercept, with a secret for each host", () => {
  const operator = new TestCertificateAuthority("Operator CA");
  const authority = ["--ca-cert", "/run/ca.crt", "--ca-key", "/run/ca.key"];
  let io: FakeProcess | undefined;
  let httpPort = 0;
  let httpsPort = 0;
  let sent: { readonly url: string; readonly headers: Headers }[] = [];
  let asked = 0;

  const upstreamFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    sent.push({ url: String(input), headers: new Headers(init?.headers) });
    return await Promise.resolve(Response.json({ ok: true }));
  }) as typeof fetch;
  const tokenFetch = (async () => {
    asked += 1;
    return await Promise.resolve(
      Response.json({ access_token: `minted-${asked}`, token_type: "Bearer", expires_in: 300 }),
    );
  }) as unknown as typeof fetch;

  const processWith = (file: Record<string, unknown>, env: Record<string, string> = {}) =>
    fakeProcess({
      env,
      files: {
        "/run/ca.crt": operator.certificate,
        "/run/ca.key": operator.privateKeyPem,
        "/work/agentsafe.yaml": JSON.stringify({
          version: 2,
          authority: { kind: "demo", mode: "shadow" },
          ...file,
        }),
      },
    });
  const args = (hosts: readonly string[], extra: readonly string[]) => [
    "--json",
    "--config",
    "/work/agentsafe.yaml",
    "--govern",
    hosts.join(","),
    ...extra,
  ];

  async function start(file: Record<string, unknown>, hosts = [ERP, CRM, PLAIN]): Promise<void> {
    ({
      ports: { http: httpPort, https: httpsPort },
      started: io,
    } = await startOnFreePorts(["http", "https"], async ({ http, https }) => {
      const attempt = processWith(file);
      await runIntercept(
        attempt,
        [...args(hosts, authority), "--http-port", String(http), "--https-port", String(https)],
        { gateway: { upstreamFetch, tokenFetch } },
      );
      return attempt;
    }));
    expect(io.err.join("")).toBe("");
    expect(io.exits).toEqual([]);
  }

  async function refusal(
    file: Record<string, unknown>,
    hosts: readonly string[] = [ERP, CRM],
    extra: readonly string[] = authority,
    env: Record<string, string> = {},
  ): Promise<string> {
    const attempt = processWith(file, env);
    await runIntercept(attempt, args(hosts, extra), { gateway: { upstreamFetch, tokenFetch } });
    expect(attempt.exits).toEqual([2]);
    return attempt.err.join("");
  }

  /** One request over TLS to `servername`, whatever its Host header says. */
  async function get(
    servername: string,
    headers: Record<string, string> = {},
    method = "GET",
  ): Promise<number> {
    const socket = tlsConnect({
      host: "127.0.0.1",
      port: httpsPort,
      servername,
      ca: [operator.certificate],
    });
    await once(socket, "secureConnect");
    const lines = Object.entries({ host: servername, connection: "close", ...headers }).map(
      ([name, value]) => `${name}: ${value}\r\n`,
    );
    let text = "";
    socket.on("data", (chunk: Buffer) => (text += chunk.toString("latin1")));
    if (method !== "GET") lines.push("content-length: 0\r\n");
    socket.write(`${method} /orders HTTP/1.1\r\n${lines.join("")}\r\n`);
    await once(socket, "close");
    return Number(text.split(" ")[1]);
  }

  const events = (name: string) =>
    (io?.out ?? [])
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter(({ event }) => event === name);

  beforeEach(() => {
    sent = [];
    asked = 0;
  });
  afterEach(async () => {
    const running = io;
    io = undefined;
    if (running === undefined || running.exits.length > 0) return;
    running.signals.get("SIGTERM")?.();
    for (let turn = 0; turn < 100 && running.exits.length === 0; turn += 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect(running.exits).toEqual([0]);
  });
  afterAll(() => rmSync(directory, { recursive: true, force: true }));

  it("presents each host its own, and a host without one only what the workload sent", async () => {
    await start({
      intercept: {
        hosts: {
          "ERP.example": { ...credential("erp-key"), gatewayToken: { file: secret("erp-token") } },
          [CRM]: minted,
        },
      },
    });
    const own = { authorization: "Bearer workloads-own" };
    for (const host of [ERP, CRM, PLAIN]) expect(await get(host, own)).toBe(200);
    const seen = sent.map(({ url, headers }) => ({
      url,
      key: headers.get("x-api-key"),
      token: headers.get("agentsafe-gateway-token"),
      authorization: headers.get("authorization"),
    }));
    expect(seen).toEqual([
      {
        url: "https://erp.example/orders",
        key: "synthetic-erp-key",
        token: "synthetic-erp-token",
        authorization: "Bearer workloads-own",
      },
      {
        url: "https://crm.example/orders",
        key: null,
        token: null,
        authorization: "Bearer minted-1",
      },
      {
        url: "https://open.example/orders",
        key: null,
        token: null,
        authorization: "Bearer workloads-own",
      },
    ]);
    const log = [...(io?.out ?? []), ...(io?.err ?? [])].join("");
    for (const value of ["synthetic-erp-key", "synthetic-erp-token", "minted-1", "client-secret"]) {
      expect(log).not.toContain(value);
    }
  });

  it("takes a host's replaced secret without a restart, and leaves the others'", async () => {
    await start({
      intercept: { hosts: { [ERP]: credential("erp-key"), [CRM]: credential("crm") } },
    });
    const key = async (host: string) => {
      await get(host);
      return sent.at(-1)?.headers.get("x-api-key");
    };
    expect([await key(ERP), await key(CRM)]).toEqual(["synthetic-erp-key", "synthetic-crm"]);
    secret("erp-key", "synthetic-erp-key-2");
    await expect
      .poll(async () => await key(ERP), { timeout: 10_000, interval: 100 })
      .toBe("synthetic-erp-key-2");
    expect(await key(CRM)).toBe("synthetic-crm");
  }, 20_000);

  it("follows the name the connection was made to, not the Host header", async () => {
    await start({ intercept: { hosts: { [ERP]: credential("erp-key") } } });
    await get(PLAIN, { host: ERP });
    await get(ERP, { host: PLAIN });
    for (const { url, headers } of sent) {
      expect(headers.get("x-api-key")).toBe(
        new URL(url).hostname === ERP ? "synthetic-erp-key" : null,
      );
    }
  });

  it("sends nothing over plain HTTP to a host with a secret, and governs one without as before", async () => {
    await start({ intercept: { hosts: { [ERP]: credential("erp-key") } } });
    const plain = async (host: string) => {
      const socket = connect({ host: "127.0.0.1", port: httpPort });
      socket.on("error", () => undefined);
      await once(socket, "connect");
      socket.resume();
      socket.write(`GET /orders HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
      await once(socket, "close");
    };
    await plain(ERP);
    expect(sent).toEqual([]);
    expect(JSON.stringify(events("INTERCEPT_REFUSED"))).toContain("never sent over plain HTTP");
    await plain(PLAIN);
    expect(sent.map(({ url }) => url)).toEqual(["http://open.example/orders"]);
    expect(sent[0]?.headers.has("x-api-key")).toBe(false);
  });

  it("runs one gateway for a host, however many connections arrive at once", async () => {
    await start({ intercept: { hosts: { [ERP]: credential("erp-key") } } });
    expect(events("GATEWAY_STARTED")).toEqual([]);
    await Promise.all([ERP, ERP, ERP, PLAIN, PLAIN, PLAIN].map(async (host) => await get(host)));
    expect(sent).toHaveLength(6);
    expect(
      events("GATEWAY_STARTED")
        .flatMap(({ gateway }) => (gateway === undefined ? [] : [gateway]))
        .sort(),
    ).toEqual(["https://erp.example", "https://open.example"]);
  });

  it("keeps each host's holds and evidence apart, and each chain verifies", async () => {
    const journalDir = join(directory, "evidence");
    await start({ evidence: { journalDir } });
    for (const host of [ERP, CRM, ERP, CRM]) expect(await get(host, {}, "POST")).toBe(200);
    for (const host of [ERP, CRM]) {
      const lines = readFileSync(join(journalDir, "https", host, "evidence.jsonl"), "utf8")
        .trim()
        .split("\n");
      expect(lines.length).toBeGreaterThan(1);
      expect(verifyAuditChain(lines)).toMatchObject({ ok: true });
    }
    const base = GatewayConfigLoader.load({
      env: {},
      flags: { upstream: "https://x.example" },
      version: "t",
    });
    const dirs = (["TLS", "HTTP"] as const).map(
      (protocol) =>
        governedConfig({ ...base, holds: { dir: "/holds", keyFile: "/key" } }, ERP, protocol).holds
          ?.dir,
    );
    expect(dirs).toEqual([`/holds/https/${ERP}`, `/holds/http/${ERP}`]);
  });

  it("takes one short-lived token for the whole gateway when it governs one host", async () => {
    await start({ gateway: minted }, [ERP]);
    expect(await get(ERP)).toBe(200);
    expect(sent[0]?.headers.get("authorization")).toBe("Bearer minted-1");
  });

  it("refuses to start on an entry it cannot keep to its host, and says which", async () => {
    const hosts = (entries: Record<string, unknown>) => ({ intercept: { hosts: entries } });
    const erp = { [ERP]: credential("erp-key") };
    expect(await refusal(hosts({ "epr.example": credential("erp-key") }))).toContain(
      "intercept.hosts.epr.example (not a host that is governed)",
    );
    expect(await refusal(hosts({ ...erp, "ERP.example": credential("other") }))).toContain(
      "intercept.hosts.ERP.example (named twice)",
    );
    expect(await refusal(hosts({ ...erp, " erp.example": credential("other") }))).toContain(
      "named twice",
    );
    const passed = JSON.parse(`{"__proto__": ${JSON.stringify(credential("erp-key"))}}`) as object;
    expect(await refusal(hosts(passed as Record<string, unknown>))).toContain(
      "intercept.hosts.__proto__ (a host name)",
    );
    expect(await refusal(hosts({}), ["0x7f.1"])).toContain("a host name, no port, no address");
    expect(await refusal(hosts({}), ["xn--a.example"])).toContain("a host name");
    const unsigned = {
      upstreamToken: { ...minted.upstreamToken, clientAuth: "private_key_jwt" },
    };
    expect(await refusal(hosts({ [ERP]: unsigned }))).toContain(
      `intercept.hosts.${ERP}: upstreamToken.keyFile`,
    );
    expect(await refusal(hosts({ "erp.example:443": credential("erp-key") }))).toContain(
      "a host name, no port, no address",
    );
    expect(await refusal(hosts(erp), [ERP, CRM], [])).toContain("it is sent over TLS only");
    expect(await refusal(hosts({ [ERP]: {} }))).toContain(
      "upstreamCredential, upstreamToken or gatewayToken",
    );
    expect(await refusal(hosts({ [ERP]: { ...credential("erp-key"), ...minted } }))).toContain(
      `intercept.hosts.${ERP}: upstreamToken (a minted token or a credential from a file, not both)`,
    );
    expect(
      await refusal(hosts({ [ERP]: { upstreamCredential: { header: "host", file: "/x" } } })),
    ).toContain(`intercept.hosts.${ERP}: upstreamCredential.header`);
    expect(
      await refusal(
        hosts({ [ERP]: { upstreamCredential: { header: "x-api-key", file: "/no/such/file" } } }),
      ),
    ).toContain(`(for ${ERP})`);
  });

  it("refuses one secret for the whole gateway beside those of hosts, or for several hosts", async () => {
    const env = {
      AGENTSAFE_UPSTREAM_CREDENTIAL_HEADER: "x-api-key",
      AGENTSAFE_UPSTREAM_CREDENTIAL_FILE: secret("shared"),
    };
    const file = { intercept: { hosts: { [ERP]: minted } } };
    for (const reason of [
      await refusal(file, [ERP], authority, env),
      await refusal({ gateway: minted }, [ERP, CRM]),
      await refusal({ ...file, gateway: { gatewayToken: { file: secret("shared") } } }, [ERP]),
    ]) {
      expect(reason).toContain("name each host's own in intercept.hosts");
    }
  });
});
