import { randomBytes } from "node:crypto";
import { afterAll, describe, expect, it } from "vitest";
import {
  AUTHORITY_STORE_FULL,
  MemoryAuthorityStore,
  type AuthorityStore,
  type DecisionRecord,
  type GrantRecord,
  type HoldRecord,
} from "../../src/authority/AuthorityStore.js";
import {
  PostgresAuthorityStore,
  postgresAuthorityStore,
  type SqlRowClient,
} from "../../src/authority/PostgresAuthorityStore.js";
import { loadPg } from "../../src/edge/EdgeReplay.js";

/**
 * What `agentsafe authority` relies on its store for, held by every store:
 * one decision per key, one claim per grant, one outcome per claim, one
 * answer per hold, and nothing kept past its time. The Postgres store runs
 * here against a stand-in with Postgres's semantics for the statements it
 * sends, and against a real database when AGENTSAFE_TEST_DATABASE_URL names one.
 */
const NOW = Date.parse("2026-12-26T12:00:00.000Z");

type Row = Record<string, unknown>;

/**
 * A stand-in for the statements the store sends: primary keys, `ON CONFLICT
 * DO NOTHING`, and the conditional updates. Each answer comes on a later
 * turn, so statements made together interleave.
 */
class FakePostgres implements SqlRowClient {
  public readonly tables = new Map<string, Map<string, Row>>();
  public readonly statements: string[] = [];

  public constructor(private readonly dates: boolean) {}

  public async query(
    text: string,
    values: readonly unknown[],
  ): Promise<{ rowCount: number | null; rows?: Row[] }> {
    this.statements.push(text);
    await new Promise((resolve) => setImmediate(resolve));
    const table = /(?:FROM|INTO|UPDATE) (\S+)/.exec(text)?.[1] ?? "";
    const rows = this.tables.get(table) ?? new Map<string, Row>();
    this.tables.set(table, rows);
    const key = `${String(values[0])}\u0000${String(values[1])}`;
    const at = (value: unknown): unknown => (this.dates ? new Date(String(value)) : value);
    const time = (value: unknown): number => Date.parse(String(value));
    if (text.startsWith("SELECT 1")) return { rowCount: 0, rows: [] };
    if (text.startsWith("INSERT")) {
      if (rows.has(key)) {
        if (text.includes("DO NOTHING")) return { rowCount: 0 };
        throw new Error("duplicate key value violates unique constraint");
      }
      const opened = text.indexOf("(");
      const columns = text.slice(opened + 1, text.indexOf(")", opened)).split(", ");
      const row: Row = {};
      columns.forEach((column, index) => {
        row[column] = column.endsWith("expires_at") ? at(values[index]) : values[index];
      });
      rows.set(key, row);
      return { rowCount: 1 };
    }
    if (text.startsWith("SELECT")) {
      const row = rows.get(key);
      return row === undefined ? { rowCount: 0, rows: [] } : { rowCount: 1, rows: [row] };
    }
    if (text.startsWith("UPDATE")) {
      const row = rows.get(key);
      if (row === undefined) return { rowCount: 0 };
      if (text.includes("SET claim_token_digest")) {
        if (row["claim_token_digest"] != null || !(time(row["expires_at"]) > time(values[5]))) {
          return { rowCount: 0 };
        }
        row["claim_token_digest"] = values[2];
        row["claim_correlation_id"] = values[3];
        row["lease_expires_at"] = at(values[4]);
        return { rowCount: 1 };
      }
      if (text.includes("SET outcome")) {
        if (
          row["claim_token_digest"] !== values[3] ||
          row["outcome"] != null ||
          !(time(row["lease_expires_at"]) > time(values[4]))
        ) {
          return { rowCount: 0 };
        }
        row["outcome"] = values[2];
        return { rowCount: 1 };
      }
      if (row["answer"] != null || !(time(row["expires_at"]) > time(values[3]))) {
        return { rowCount: 0 };
      }
      row["answer"] = values[2];
      return { rowCount: 1 };
    }
    // DELETE: lapsed rows of this namespace.
    let removed = 0;
    for (const [rowKey, row] of rows) {
      const lease = row["lease_expires_at"];
      if (
        rowKey.startsWith(`${String(values[0])}\u0000`) &&
        time(row["expires_at"]) <= time(values[1]) &&
        (lease == null || time(lease) <= time(values[1]))
      ) {
        rows.delete(rowKey);
        removed += 1;
      }
    }
    return { rowCount: removed };
  }
}

const DATABASE_URL = process.env["AGENTSAFE_TEST_DATABASE_URL"];
const realPrefix = `agentsafe_test_${randomBytes(4).toString("hex")}`;
let realPool: { end(): Promise<void> } | null = null;

async function realStore(): Promise<AuthorityStore> {
  const { Pool } = await loadPg();
  const pool = new Pool({ connectionString: DATABASE_URL ?? "", max: 8 });
  realPool = pool;
  for (const statement of PostgresAuthorityStore.schema(realPrefix).split(";\n")) {
    if (statement.trim() !== "") await pool.query(statement, []);
  }
  return new PostgresAuthorityStore({
    client: { query: async (text, values) => pool.query(text, [...values]) },
    namespace: "synthetic-org",
    prefix: realPrefix,
  });
}

afterAll(async () => {
  if (realPool === null) return;
  const pool = realPool as unknown as { query(text: string, values: unknown[]): Promise<unknown> };
  for (const table of ["decisions", "grants", "holds"]) {
    await pool.query(`DROP TABLE IF EXISTS ${realPrefix}_${table}`, []);
  }
  await realPool.end();
});

const stores: [string, () => Promise<AuthorityStore>][] = [
  ["memory", async () => new MemoryAuthorityStore()],
  [
    "postgres",
    async () =>
      new PostgresAuthorityStore({ client: new FakePostgres(false), namespace: "synthetic-org" }),
  ],
  [
    "postgres with timestamps as dates",
    async () =>
      new PostgresAuthorityStore({ client: new FakePostgres(true), namespace: "synthetic-org" }),
  ],
  ...(DATABASE_URL === undefined
    ? []
    : ([["a real postgres", realStore]] as [string, () => Promise<AuthorityStore>][])),
];

let counter = 0;
function unique(name: string): string {
  counter += 1;
  return `${name}-${String(counter)}`;
}

function decision(hash: string, expiresAtMs = NOW + 60_000): DecisionRecord {
  return { intentHash: hash, expiresAtMs, answer: { status: 200, body: { hash } } };
}

function grant(expiresAtMs = NOW + 60_000): GrantRecord {
  return {
    jti: unique("jti"),
    intentId: unique("intent"),
    intentHash: "sha256:synthetic",
    decisionId: "edge:synthetic",
    dossierId: "edge:synthetic",
    actorId: "synthetic-agent",
    action: "payment.create",
    issuedAtMs: NOW,
    expiresAtMs,
  };
}

function hold(expiresAtMs = NOW + 60_000): HoldRecord {
  return {
    escalationId: unique("escalation"),
    intentId: unique("intent"),
    intentHash: "sha256:synthetic",
    decisionId: "edge:synthetic",
    dossierId: "edge:synthetic",
    policyVersion: null,
    actorId: "synthetic-agent",
    action: "payment.create",
    expiresAtMs,
  };
}

const claim = (digest: string, leaseExpiresAtMs = NOW + 30_000) => ({
  tokenDigest: digest,
  correlationId: "synthetic-correlation",
  leaseExpiresAtMs,
});

describe.each(stores)("the %s store", (_name, open) => {
  it("is ready, and keeps the first decision for a key", async () => {
    const store = await open();
    await store.ready();
    const key = unique("decision");
    expect(await store.decision(key)).toBeNull();
    const first = decision("sha256:first");
    expect(await store.recordDecision(key, first)).toEqual(first);
    expect(await store.recordDecision(key, decision("sha256:second"))).toEqual(first);
    expect(await store.decision(key)).toEqual(first);
  });

  it("gives a grant one claim, while it is unexpired", async () => {
    const store = await open();
    const digest = unique("grant");
    const record = grant();
    expect(await store.grant(digest)).toBeNull();
    await store.issueGrant(digest, record);
    expect(await store.grant(digest)).toEqual({ ...record, claim: null, outcome: null });
    expect(await store.claimGrant(unique("unknown"), claim("c"), NOW)).toBe(false);
    const claims = await Promise.all(
      Array.from({ length: 8 }, (_, index) =>
        store.claimGrant(digest, claim(`claim-${String(index)}`), NOW),
      ),
    );
    expect(claims.filter(Boolean)).toHaveLength(1);
    const taken = await store.grant(digest);
    expect(taken?.claim).toMatchObject({
      correlationId: "synthetic-correlation",
      leaseExpiresAtMs: NOW + 30_000,
    });

    const expired = unique("grant");
    await store.issueGrant(expired, grant(NOW));
    expect(await store.claimGrant(expired, claim("c"), NOW)).toBe(false);
  });

  it("finalizes a claim once, by its own token, while its lease lasts", async () => {
    const store = await open();
    const digest = unique("grant");
    await store.issueGrant(digest, grant());
    expect(await store.finalizeGrant(digest, "claim", "COMMITTED", NOW)).toBe(false);
    await store.claimGrant(digest, claim("claim"), NOW);
    expect(await store.finalizeGrant(digest, "other", "COMMITTED", NOW)).toBe(false);
    expect(await store.finalizeGrant(digest, "claim", "COMMITTED", NOW + 30_000)).toBe(false);
    expect(await store.finalizeGrant(digest, "claim", "COMMITTED", NOW)).toBe(true);
    expect(await store.finalizeGrant(digest, "claim", "FAILED", NOW)).toBe(false);
    expect((await store.grant(digest))?.outcome).toBe("COMMITTED");
    expect(await store.finalizeGrant(unique("unknown"), "claim", "FAILED", NOW)).toBe(false);
  });

  it("answers a hold once, while it is held", async () => {
    const store = await open();
    const record = hold();
    expect(await store.hold(record.escalationId)).toBeNull();
    await store.openHold(record);
    expect(await store.hold(record.escalationId)).toEqual({ ...record, answer: null });
    const answer = {
      decision: "APPROVE" as const,
      approver: "synthetic-approver",
      atMs: NOW,
      granted: { status: "ALLOW" },
    };
    const answers = await Promise.all([
      store.answerHold(record.escalationId, answer, NOW),
      store.answerHold(record.escalationId, { ...answer, decision: "DENY", granted: null }, NOW),
    ]);
    expect(answers.filter(Boolean)).toHaveLength(1);
    expect((await store.hold(record.escalationId))?.answer?.approver).toBe("synthetic-approver");
    expect(await store.answerHold(unique("unknown"), answer, NOW)).toBe(false);
    const lapsed = hold(NOW);
    await store.openHold(lapsed);
    expect(await store.answerHold(lapsed.escalationId, answer, NOW)).toBe(false);
  });

  it("drops what lapsed, and keeps a grant whose claim's lease outlives it", async () => {
    const store = await open();
    const lapsedKey = unique("decision");
    const liveKey = unique("decision");
    await store.recordDecision(lapsedKey, decision("sha256:a", NOW - 120_000));
    await store.recordDecision(liveKey, decision("sha256:b", NOW));
    const lapsedGrant = unique("grant");
    const leasedGrant = unique("grant");
    await store.issueGrant(lapsedGrant, grant(NOW - 120_000));
    await store.issueGrant(leasedGrant, grant(NOW - 90_000));
    expect(await store.claimGrant(leasedGrant, claim("c", NOW), NOW - 100_000)).toBe(true);
    const lapsedHold = hold(NOW - 120_000);
    await store.openHold(lapsedHold);
    await store.prune(NOW, 60_000);
    expect(await store.decision(lapsedKey)).toBeNull();
    expect(await store.decision(liveKey)).not.toBeNull();
    expect(await store.grant(lapsedGrant)).toBeNull();
    expect(await store.grant(leasedGrant)).not.toBeNull();
    expect(await store.hold(lapsedHold.escalationId)).toBeNull();
    await store.close();
  });
});

describe("the memory store", () => {
  it("refuses more live entries than it may hold", async () => {
    const store = new MemoryAuthorityStore(1);
    await store.recordDecision("a", decision("sha256:a"));
    await expect(store.recordDecision("b", decision("sha256:b"))).rejects.toThrow(
      AUTHORITY_STORE_FULL,
    );
    await store.issueGrant("a", grant());
    await expect(store.issueGrant("b", grant())).rejects.toThrow(AUTHORITY_STORE_FULL);
    await store.openHold(hold());
    await expect(store.openHold(hold())).rejects.toThrow(AUTHORITY_STORE_FULL);
  });
});

describe("the postgres store", () => {
  it("keeps each organisation's rows apart", async () => {
    const client = new FakePostgres(false);
    const ours = new PostgresAuthorityStore({ client, namespace: "synthetic-org-a" });
    const theirs = new PostgresAuthorityStore({ client, namespace: "synthetic-org-b" });
    await ours.recordDecision("key", decision("sha256:a"));
    expect(await theirs.decision("key")).toBeNull();
  });

  it("refuses a prefix that is not a table name, and an empty namespace", () => {
    const client = new FakePostgres(false);
    expect(
      () => new PostgresAuthorityStore({ client, namespace: "x", prefix: "a; DROP TABLE b" }),
    ).toThrow("AUTHORITY_TABLE_PREFIX_INVALID");
    expect(() => new PostgresAuthorityStore({ client, namespace: "" })).toThrow(
      "AUTHORITY_NAMESPACE_INVALID",
    );
    expect(() => new PostgresAuthorityStore({ client, namespace: "x".repeat(201) })).toThrow(
      "AUTHORITY_NAMESPACE_INVALID",
    );
    expect(() => PostgresAuthorityStore.schema("Bad-Name")).toThrow(
      "AUTHORITY_TABLE_PREFIX_INVALID",
    );
  });

  it("says so when a decision it was refused cannot then be read", async () => {
    const client: SqlRowClient = { query: async () => ({ rowCount: 0, rows: [] }) };
    const store = new PostgresAuthorityStore({ client, namespace: "synthetic-org" });
    await expect(store.recordDecision("key", decision("sha256:a"))).rejects.toThrow(
      "AUTHORITY_STORE_INCONSISTENT",
    );
  });

  it("reads rows from a client that returns jsonb as objects and leaves rows out", async () => {
    const record = grant();
    const client: SqlRowClient = {
      query: async (text) =>
        text.includes("grant_record")
          ? {
              rowCount: 1,
              rows: [{ grant_record: record, claim_token_digest: null, outcome: null }],
            }
          : { rowCount: 0 },
    };
    const store = new PostgresAuthorityStore({ client, namespace: "synthetic-org" });
    expect(await store.grant("digest")).toEqual({ ...record, claim: null, outcome: null });
    expect(await store.hold("id")).toBeNull();
    expect(await store.decision("key")).toBeNull();
  });
});

describe("the shared store over a pool", () => {
  it("opens one pool on first use, with the connection string read then, and closes it", async () => {
    const opened: string[] = [];
    const ended: string[] = [];
    const client = new FakePostgres(false);
    let reads = 0;
    const store = postgresAuthorityStore({
      databaseUrl: () => {
        reads += 1;
        return "postgres://synthetic@db.invalid/authority";
      },
      namespace: "synthetic-org",
      prefix: "agentsafe_authority",
      load: async () => ({
        Pool: class {
          public constructor(options: { connectionString: string }) {
            opened.push(options.connectionString);
          }
          public query(text: string, values: unknown[]) {
            return client.query(text, values);
          }
          public on(): void {}
          public async end(): Promise<void> {
            ended.push("ended");
          }
        },
      }),
    });
    expect(store.kind).toBe("postgres");
    expect(reads).toBe(0);
    await store.ready();
    const digest = "grant";
    await store.issueGrant(digest, grant());
    expect(await store.claimGrant(digest, claim("c"), NOW)).toBe(true);
    expect(await store.finalizeGrant(digest, "c", "COMMITTED", NOW)).toBe(true);
    expect(await store.grant(digest)).toMatchObject({ outcome: "COMMITTED" });
    await store.recordDecision("key", decision("sha256:a"));
    expect(await store.decision("key")).toMatchObject({ intentHash: "sha256:a" });
    const record = hold();
    await store.openHold(record);
    expect(
      await store.answerHold(
        record.escalationId,
        { approver: "synthetic-approver", decision: "DENY", atMs: NOW, granted: null },
        NOW,
      ),
    ).toBe(true);
    expect(await store.hold(record.escalationId)).toMatchObject({ answer: { decision: "DENY" } });
    await store.prune(NOW, 60_000);
    expect(opened).toEqual(["postgres://synthetic@db.invalid/authority"]);
    expect(reads).toBe(1);
    await store.close();
    expect(ended).toEqual(["ended"]);
  });

  it("closes nothing it never opened", async () => {
    const store = postgresAuthorityStore({
      databaseUrl: () => "postgres://synthetic@db.invalid/authority",
      namespace: "synthetic-org",
      load: async () => {
        throw new Error("never loaded");
      },
    });
    await store.close();
  });
});
