import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CanonicalIntentHasher, type ExecutionIntent } from "@decionis/agent-safe-pipeline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  AUTHORITY_STREAM,
  lastHead,
  runAuthority,
  type AuthorityDependencies,
} from "../../src/cli/Authority.js";
import { approvalDirectory, runLocalApproval } from "../../src/cli/LocalApproval.js";
import type { LoadPg } from "../../src/edge/EdgeReplay.js";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { verifyAuditChain } from "../../src/verify/VerifyAuditChain.js";
import { fakeProcess, type FakeProcess } from "../support/GatewayHarness.js";

/**
 * `agentsafe authority` as a process: the settings it refuses to start
 * without, the key it reads from a file only its user can read, the routes
 * it serves on your own policy, and the evidence chain it keeps across
 * restarts.
 */
const ORG = "00000000-0000-4000-8000-000000000004";
const KEY = "synthetic-authority-key-0002";

let directory = "";
let keyFile = "";
let base: string[] = [];

beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), "agentsafe-authority-cli-"));
  const operator = policySigningKey(newPolicyKeyPem());
  writeFileSync(join(directory, "policy.jwks.json"), JSON.stringify(policyJwks(operator)));
  writeFileSync(
    join(directory, "policy.jws"),
    signPolicy({
      policy: readPolicyFile(starterPolicy()),
      key: operator,
      orgId: ORG,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    }).token,
  );
  keyFile = join(directory, "api.key");
  writeFileSync(keyFile, `${KEY}\n`);
  chmodSync(keyFile, 0o600);
  base = ["--policy-bundle", "policy.jws", "--trust-jwks", "policy.jwks.json"];
});
afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

function refusal(io: FakeProcess): Record<string, unknown> {
  return JSON.parse(io.err.join("").trim().split("\n").at(-1) ?? "{}") as Record<string, unknown>;
}

async function refused(
  argv: readonly string[],
  env: Record<string, string> = {},
): Promise<{ code: number | undefined; line: Record<string, unknown> }> {
  const io = fakeProcess({ cwd: directory, env });
  await runAuthority(io, argv);
  return { code: io.exits[0], line: refusal(io) };
}

describe("agentsafe authority refuses to start", () => {
  const BUNDLE = ["--policy-bundle", "policy.jws", "--trust-jwks", "policy.jwks.json"];
  const KEYED = [...BUNDLE, "--api-key-file", "api.key"];
  it.each([
    [[], {}, "AUTHORITY_POLICY_REQUIRED", "--policy-bundle"],
    [["--policy-bundle", "policy.jws"], {}, "AUTHORITY_POLICY_REQUIRED", "--trust-jwks"],
    [
      [...BUNDLE, "--tenant", "not-a-uuid"],
      {},
      "AUTHORITY_TENANT_INVALID",
      "--tenant or DECIONIS_TENANT_ID",
    ],
    [BUNDLE, { AGENTSAFE_MODE: "PARALLEL" }, "AUTHORITY_MODE_INVALID", "--mode or AGENTSAFE_MODE"],
    [
      [...BUNDLE, "--listen", "nowhere"],
      {},
      "AUTHORITY_LISTEN_INVALID",
      "--listen or AGENTSAFE_LISTEN",
    ],
    [
      BUNDLE,
      { AGENTSAFE_AUTHORITY_API_KEY_FILE: "  " },
      "AUTHORITY_API_KEY_REQUIRED",
      "--api-key-file or AGENTSAFE_AUTHORITY_API_KEY_FILE",
    ],
    [
      [...KEYED, "--evidence-dir", "evidence"],
      {},
      "AUTHORITY_EVIDENCE_DIR_INVALID",
      "--evidence-dir or AGENTSAFE_EVIDENCE_DIR",
    ],
    [
      [...BUNDLE, "--api-key-file", "missing.key"],
      {},
      "CONFIG_SECRET_FILE_UNREADABLE",
      "--api-key-file",
    ],
  ])("given %j %j: %s", async (argv, env, reason, setting) => {
    const { code, line } = await refused(argv, env);
    expect(code).toBe(2);
    expect(line).toMatchObject({ event: "REFUSED_TO_START", reason, setting });
  });

  it("with an option it does not know", async () => {
    const { code, line } = await refused([...base, "--upstream", "x"]);
    expect(code).toBe(2);
    expect(line).toMatchObject({ reason: "ARGUMENT_INVALID" });
  });

  it("with a key file another user could read", async () => {
    const open = join(directory, "open.key");
    writeFileSync(open, KEY);
    chmodSync(open, 0o644);
    const { code, line } = await refused([...base, "--api-key-file", open]);
    expect(code).toBe(2);
    expect(line).toMatchObject({ reason: "CONFIG_SECRET_FILE_MODE", setting: "--api-key-file" });
  });

  it("with a bundle signed for another organisation", async () => {
    const { code, line } = await refused([
      ...base,
      "--api-key-file",
      keyFile,
      "--tenant",
      "00000000-0000-4000-8000-000000000005",
    ]);
    expect(code).toBe(1);
    expect(line).toMatchObject({ event: "REFUSED_TO_START", setting: "--policy-bundle" });
  });

  it("on a port another process holds", async () => {
    const holder = createServer();
    await new Promise<void>((resolve) => holder.listen(0, "127.0.0.1", resolve));
    const port = (holder.address() as { port: number }).port;
    const { code, line } = await refused([
      ...base,
      "--api-key-file",
      keyFile,
      "--tenant",
      ORG,
      "--listen",
      `127.0.0.1:${String(port)}`,
    ]);
    holder.close();
    expect(code).toBe(1);
    expect(line).toMatchObject({ reason: "EADDRINUSE", setting: "--listen" });
  });

  it("when the evidence it would go on from is not its chain's", async () => {
    const evidence = join(directory, "foreign-evidence");
    mkdirSync(evidence, { recursive: true });
    writeFileSync(join(evidence, "evidence.jsonl"), '{"stream":"another","seq":1}\n');
    const { code, line } = await refused([
      ...base,
      "--api-key-file",
      keyFile,
      "--tenant",
      ORG,
      "--evidence-dir",
      evidence,
    ]);
    expect(code).toBe(1);
    expect(line).toMatchObject({ reason: "AUTHORITY_EVIDENCE_CHAIN_INVALID" });
  });
});

describe("lastHead", () => {
  it("starts from genesis with no file, or an empty one", () => {
    expect(lastHead(join(directory, "absent.jsonl"))).toBeNull();
    const empty = join(directory, "empty.jsonl");
    writeFileSync(empty, "\n");
    expect(lastHead(empty)).toBeNull();
  });

  it.each([
    ["not JSON", "{torn"],
    ["JSON null", "null"],
    [
      "a sequence that is not a positive integer",
      `{"stream":"${AUTHORITY_STREAM}","seq":0,"hash":"sha256:${"a".repeat(64)}"}`,
    ],
    [
      "a fractional sequence",
      `{"stream":"${AUTHORITY_STREAM}","seq":1.5,"hash":"sha256:${"a".repeat(64)}"}`,
    ],
    ["a hash that is not a digest", `{"stream":"${AUTHORITY_STREAM}","seq":2,"hash":"sha256:zz"}`],
    ["no hash", `{"stream":"${AUTHORITY_STREAM}","seq":2}`],
  ])("refuses a last line that is %s", (_name, line) => {
    const file = join(directory, "torn.jsonl");
    writeFileSync(file, `${line}\n`);
    expect(() => lastHead(file)).toThrow("AUTHORITY_EVIDENCE_CHAIN_INVALID");
  });

  it("reads only the end of a long file", () => {
    const file = join(directory, "long.jsonl");
    const head = `{"stream":"${AUTHORITY_STREAM}","seq":9,"hash":"sha256:${"b".repeat(64)}"}`;
    writeFileSync(file, `${"x".repeat(200_000)}\n${head}\n`);
    expect(lastHead(file)).toEqual({ seq: 9, hash: `sha256:${"b".repeat(64)}` });
  });
});

/** A port no process holds a moment ago. */
async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const port = (probe.address() as { port: number }).port;
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

/** Starts the command and resolves with the URL it listens on. */
async function started(
  io: FakeProcess,
  argv: readonly string[],
  dependencies: AuthorityDependencies = {},
): Promise<string> {
  return await new Promise<string>((resolve, reject) => {
    void runAuthority(io, argv, { ...dependencies, listening: resolve }).then(() => {
      if (io.exits.length > 0) reject(new Error(io.err.join("")));
    });
  });
}

async function stop(io: FakeProcess): Promise<void> {
  io.signals.get("SIGTERM")?.();
  for (let attempt = 0; attempt < 100 && io.exits.length === 0; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function intentRequest(amountMinor: number): Record<string, unknown> {
  const now = Date.now();
  const intent = {
    version: "agent-safe.intent/1",
    intentId: `00000000-0000-4000-8000-${String(100_000_000_000 + amountMinor).slice(-12)}`,
    tenantId: ORG,
    capturedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 120_000).toISOString(),
    actor: { id: "synthetic-payments-agent", type: "agent" },
    action: "payment.create",
    target: "payments:ledger",
    parameters: { amount_minor: amountMinor },
    downstreamTarget: { system: "payments.example", operation: "payments.create" },
    context: {},
    idempotencyKey: undefined,
  } as unknown as ExecutionIntent;
  const captured = new CanonicalIntentHasher().capture(intent);
  const binding = JSON.parse(JSON.stringify(CanonicalIntentHasher.bindingOf(intent))) as Record<
    string,
    unknown
  >;
  // An SDK binds an empty context: no idempotency key is required on the wire.
  expect(binding["context"]).toEqual({});
  return { ...binding, intent_hash: captured.intentHash, mode: "ENFORCEMENT" };
}

describe("agentsafe authority serving", () => {
  it("decides on your own policy, keeps its chain across restarts, and stops on SIGTERM", async () => {
    const evidence = join(directory, "evidence");
    const env = {
      AGENTSAFE_MODE: "enforcement",
      AGENTSAFE_LISTEN: `127.0.0.1:${String(await freePort())}`,
      AGENTSAFE_AUTHORITY_API_KEY_FILE: "api.key",
      AGENTSAFE_EVIDENCE_DIR: evidence,
      DECIONIS_TENANT_ID: ORG.toUpperCase(),
    };
    const first = fakeProcess({ cwd: directory, env });
    const url = await started(first, base);
    expect(JSON.parse(first.err.join("").trim())).toEqual({
      event: "AUTHORITY_LISTENING",
      url,
      mode: "ENFORCEMENT",
      org_id: ORG,
      store: "memory",
    });
    const asked = await fetch(`${url}/v1/authority/grants`, {
      method: "POST",
      headers: { authorization: `Bearer ${KEY}`, "content-type": "application/json" },
      body: JSON.stringify(intentRequest(5_000)),
    });
    expect(asked.status).toBe(200);
    expect(await asked.json()).toMatchObject({ status: "ALLOW", should_execute: true });
    expect((await fetch(`${url}/_agentsafe/readyz`)).status).toBe(200);
    await stop(first);
    expect(first.exits).toEqual([0]);

    const second = fakeProcess({ cwd: directory, env });
    await started(second, base);
    await stop(second);
    const lines = readFileSync(join(evidence, "evidence.jsonl"), "utf8").trim().split("\n");
    const events = lines.map((line) => (JSON.parse(line) as { event: string }).event);
    expect(events).toEqual([
      "AUTHORITY_STARTED",
      "EDGE_DECISION",
      "AUTHORITY_STOPPED",
      "AUTHORITY_STARTED",
      "AUTHORITY_STOPPED",
    ]);
    const verified = verifyAuditChain(lines);
    expect(verified.findings).toEqual([]);
    expect(verified.streams[AUTHORITY_STREAM]?.lines).toBe(5);
  });

  it("writes its chain to standard output when no evidence directory is named", async () => {
    const io = fakeProcess({ cwd: directory });
    await started(io, [
      ...base,
      "--api-key-file",
      keyFile,
      "--tenant",
      ORG,
      "--listen",
      `127.0.0.1:${String(await freePort())}`,
    ]);
    io.signals.get("SIGINT")?.();
    io.signals.get("SIGTERM")?.();
    for (let attempt = 0; attempt < 100 && io.exits.length === 0; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    expect(io.exits).toEqual([0]);
    const events = io.out.map(
      (line) => (JSON.parse(line) as { event: string; mode?: string }).event,
    );
    expect(events).toEqual(["AUTHORITY_STARTED", "AUTHORITY_STOPPED"]);
    expect(JSON.parse(io.out[0] ?? "{}")).toMatchObject({ mode: "SHADOW", org_id: ORG });
  });
});

describe("agentsafe authority in enforcement", () => {
  it("holds an escalation for agentsafe approve, and serves the grant the application waits for", async () => {
    const port = await freePort();
    const env = {
      AGENTSAFE_MODE: "ENFORCEMENT",
      AGENTSAFE_LISTEN: `127.0.0.1:${String(port)}`,
      AGENTSAFE_AUTHORITY_API_KEY_FILE: "api.key",
      DECIONIS_TENANT_ID: ORG,
    };
    const io = fakeProcess({ cwd: directory, env });
    const url = await started(io, base);
    const channels = approvalDirectory(io);
    expect(io.files.list(channels)).toEqual([`${String(port)}.json`]);
    const channelFile = join(channels, `${String(port)}.json`);
    const channel = io.files.read(channelFile) ?? "";

    const headers = { authorization: `Bearer ${KEY}`, "content-type": "application/json" };
    const asked = await fetch(`${url}/v1/authority/grants`, {
      method: "POST",
      headers,
      body: JSON.stringify({ ...intentRequest(50_001), escalation: { mode: "MANAGED" } }),
    });
    const decision = (await asked.json()) as { managed_escalation: { escalation_id: string } };
    const id = decision.managed_escalation.escalation_id;

    const operator = fakeProcess({ files: { [channelFile]: channel }, fetch });
    await runLocalApproval(operator, [id, "--as", "synthetic-approver"], "approve");
    expect(operator.exits).toEqual([0]);
    expect(operator.out.join("")).toBe(
      `Approved by synthetic-approver: ${id} runs once when the waiting application claims its grant.\n`,
    );
    const view = await fetch(`${url}/v1/authority/escalations/${id}`, { headers });
    expect(await view.json()).toMatchObject({ status: "GRANT_READY", outcome: "ALLOW" });

    await stop(io);
    expect(io.exits).toEqual([0]);
    // The channel closes with the process.
    expect(io.files.list(channels)).toBeNull();
  });
});

describe("agentsafe authority where its approval channel cannot be written", () => {
  it("still decides and grants, says so once, and refuses a local approval", async () => {
    const port = await freePort();
    const env = {
      AGENTSAFE_MODE: "ENFORCEMENT",
      AGENTSAFE_LISTEN: `127.0.0.1:${String(port)}`,
      AGENTSAFE_AUTHORITY_API_KEY_FILE: "api.key",
      DECIONIS_TENANT_ID: ORG,
    };
    const writable = fakeProcess({ cwd: directory, env });
    // A container's home is read-only: the channel's directory cannot be made.
    const io: FakeProcess = {
      ...writable,
      files: {
        ...writable.files,
        mkdir: () => {
          throw new Error("EACCES: synthetic read-only home");
        },
      },
    };
    const url = await started(io, base);
    const said = io.err.map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(said.filter((line) => line.event === "LOCAL_APPROVAL_UNAVAILABLE")).toEqual([
      { event: "LOCAL_APPROVAL_UNAVAILABLE", directory: approvalDirectory(io) },
    ]);
    expect(said.at(-1)).toMatchObject({ event: "AUTHORITY_LISTENING", mode: "ENFORCEMENT" });

    const headers = { authorization: `Bearer ${KEY}`, "content-type": "application/json" };
    const asked = await fetch(`${url}/v1/authority/grants`, {
      method: "POST",
      headers,
      body: JSON.stringify(intentRequest(5_002)),
    });
    expect(asked.status).toBe(200);
    expect(await asked.json()).toMatchObject({ status: "ALLOW", should_execute: true });

    const approve = await fetch(
      `${url}/_agentsafe/v1/escalations/00000000-0000-4000-8000-000000000123/approve`,
      { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
    );
    expect(approve.status).toBe(409);
    expect(await approve.json()).toMatchObject({ reason_codes: ["LOCAL_APPROVAL_REFUSED"] });

    await stop(io);
    expect(io.exits).toEqual([0]);
  });
});

describe("agentsafe authority schema", () => {
  it("prints the DDL for the shared store, under the prefix named", async () => {
    const io = fakeProcess({ cwd: directory });
    await runAuthority(io, ["schema"]);
    expect(io.exits).toEqual([0]);
    const ddl = io.out.join("");
    for (const table of ["decisions", "grants", "holds"]) {
      expect(ddl).toContain(`CREATE TABLE IF NOT EXISTS agentsafe_authority_${table} (`);
    }
    const named = fakeProcess({ cwd: directory });
    await runAuthority(named, ["schema", "--table-prefix", "ops.authority"]);
    expect(named.out.join("")).toContain("CREATE TABLE IF NOT EXISTS ops.authority_grants (");
  });

  it("refuses a prefix that is not a table name, and an option it does not know", async () => {
    for (const argv of [
      ["schema", "--table-prefix", "x; DROP TABLE y"],
      ["schema", "--table", "x"],
    ]) {
      const io = fakeProcess({ cwd: directory });
      await runAuthority(io, argv);
      expect(io.exits).toEqual([2]);
      expect(refusal(io)).toMatchObject({ event: "REFUSED_TO_START", reason: "ARGUMENT_INVALID" });
    }
  });
});

describe("agentsafe authority on a shared store", () => {
  /** A `pg` stand-in: every query answers as an empty table does, or fails. */
  function fakePg(fail: boolean, ended: string[]): LoadPg {
    return async () => ({
      Pool: class {
        public async query(): Promise<{ rowCount: number; rows: never[] }> {
          if (fail) throw new Error("synthetic connection refused");
          return { rowCount: 0, rows: [] };
        }
        public on(): void {}
        public async end(): Promise<void> {
          ended.push("ended");
        }
      },
    });
  }

  let urlFile = "";
  beforeAll(() => {
    urlFile = join(directory, "database.url");
    writeFileSync(urlFile, "postgres://synthetic@db.invalid/authority\n");
    chmodSync(urlFile, 0o600);
  });

  it.each([
    [["--store", "redis"], "AUTHORITY_STORE_INVALID", "--store or AGENTSAFE_AUTHORITY_STORE"],
    [
      ["--store", "postgres"],
      "AUTHORITY_DATABASE_URL_REQUIRED",
      "--database-url-file or AGENTSAFE_AUTHORITY_DATABASE_URL_FILE",
    ],
    [
      ["--store", "postgres", "--database-url-file", "missing.url"],
      "CONFIG_SECRET_FILE_UNREADABLE",
      "--database-url-file",
    ],
  ])("refuses %j: %s", async (argv, reason, setting) => {
    const { code, line } = await refused([
      ...base,
      "--api-key-file",
      keyFile,
      "--tenant",
      ORG,
      ...argv,
    ]);
    expect(code).toBe(2);
    expect(line).toMatchObject({ reason, setting });
  });

  it("refuses to start when the database cannot be reached", async () => {
    const ended: string[] = [];
    const io = fakeProcess({ cwd: directory });
    await runAuthority(
      io,
      [
        ...base,
        "--api-key-file",
        keyFile,
        "--tenant",
        ORG,
        "--store",
        "postgres",
        "--database-url-file",
        urlFile,
      ],
      { loadPg: fakePg(true, ended) },
    );
    expect(io.exits).toEqual([1]);
    expect(refusal(io)).toMatchObject({
      reason: "AUTHORITY_STORE_UNAVAILABLE",
      setting: "--store",
    });
    expect(ended).toEqual(["ended"]);
  });

  it("serves on the shared store, and closes its pool when it stops", async () => {
    const ended: string[] = [];
    const io = fakeProcess({
      cwd: directory,
      env: {
        AGENTSAFE_AUTHORITY_STORE: "postgres",
        AGENTSAFE_AUTHORITY_DATABASE_URL_FILE: urlFile,
        AGENTSAFE_LISTEN: `127.0.0.1:${String(await freePort())}`,
      },
    });
    await started(io, [...base, "--api-key-file", keyFile, "--tenant", ORG], {
      loadPg: fakePg(false, ended),
    });
    expect(JSON.parse(io.err.join("").trim())).toMatchObject({ store: "postgres" });
    await stop(io);
    expect(io.exits).toEqual([0]);
    expect(ended).toEqual(["ended"]);
  });
});
