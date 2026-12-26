import type { SqlClient } from "@decionis/agent-safe-pipeline";
import { loadPg, type LoadPg, type PgPool } from "../edge/EdgeReplay.js";
import type {
  AuthorityAnswer,
  AuthorityStore,
  DecisionRecord,
  GrantClaim,
  GrantRecord,
  HoldAnswer,
  HoldRecord,
  StoredGrant,
  StoredHold,
} from "./AuthorityStore.js";

/** The prefix of the three tables, unless the operator names another. */
export const DEFAULT_AUTHORITY_TABLE_PREFIX = "agentsafe_authority";

const PREFIX = /^[a-z_][a-z0-9_]{0,40}(?:\.[a-z_][a-z0-9_]{0,40})?$/;

type Row = Readonly<Record<string, unknown>>;

/** A client that also returns rows; `pg`'s pool is one. */
export interface SqlRowClient extends SqlClient {
  query(
    text: string,
    values: readonly unknown[],
  ): Promise<{ readonly rowCount: number | null; readonly rows?: readonly Row[] }>;
}

export interface PostgresAuthorityStoreOptions {
  readonly client: SqlRowClient;
  /** Whose rows these are: the organisation, so authorities for several can share a database. */
  readonly namespace: string;
  readonly prefix?: string;
}

function tables(prefix: string): {
  readonly decisions: string;
  readonly grants: string;
  readonly holds: string;
} {
  if (!PREFIX.test(prefix)) throw new Error("AUTHORITY_TABLE_PREFIX_INVALID");
  return { decisions: `${prefix}_decisions`, grants: `${prefix}_grants`, holds: `${prefix}_holds` };
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function millis(value: unknown): number {
  return value instanceof Date ? value.valueOf() : Date.parse(String(value));
}

/** A `jsonb` column as `pg` returns it: parsed already, or text from another client. */
function json<T>(value: unknown): T {
  return (typeof value === "string" ? JSON.parse(value) : value) as T;
}

/**
 * The store several replicas share. Every guarantee is one conditional
 * statement: an insert that does nothing on conflict, or an update whose
 * `WHERE` states the state it moves from, so two replicas racing for the
 * same grant or hold see exactly one of them win. Times are this process's
 * clock, passed in, so a replica never compares against a database clock it
 * does not share.
 */
export class PostgresAuthorityStore implements AuthorityStore {
  public readonly kind = "postgres";
  private readonly client: SqlRowClient;
  private readonly namespace: string;
  private readonly t: ReturnType<typeof tables>;

  public constructor(options: PostgresAuthorityStoreOptions) {
    this.t = tables(options.prefix ?? DEFAULT_AUTHORITY_TABLE_PREFIX);
    if (options.namespace.length === 0 || options.namespace.length > 200) {
      throw new Error("AUTHORITY_NAMESPACE_INVALID");
    }
    this.client = options.client;
    this.namespace = options.namespace;
  }

  /** The DDL an operator runs once, before the first replica starts. */
  public static schema(prefix = DEFAULT_AUTHORITY_TABLE_PREFIX): string {
    const t = tables(prefix);
    const index = (table: string): string => `${table.replace(".", "_")}_expires_at`;
    return [
      `CREATE TABLE IF NOT EXISTS ${t.decisions} (`,
      "  namespace text NOT NULL,",
      "  key text NOT NULL,",
      "  intent_hash text NOT NULL,",
      "  expires_at timestamptz NOT NULL,",
      "  answer jsonb NOT NULL,",
      "  PRIMARY KEY (namespace, key)",
      ");",
      `CREATE INDEX IF NOT EXISTS ${index(t.decisions)} ON ${t.decisions} (expires_at);`,
      `CREATE TABLE IF NOT EXISTS ${t.grants} (`,
      "  namespace text NOT NULL,",
      "  token_digest text NOT NULL,",
      "  grant_record jsonb NOT NULL,",
      "  expires_at timestamptz NOT NULL,",
      "  claim_token_digest text,",
      "  claim_correlation_id text,",
      "  lease_expires_at timestamptz,",
      "  outcome text,",
      "  PRIMARY KEY (namespace, token_digest)",
      ");",
      `CREATE INDEX IF NOT EXISTS ${index(t.grants)} ON ${t.grants} (expires_at);`,
      `CREATE TABLE IF NOT EXISTS ${t.holds} (`,
      "  namespace text NOT NULL,",
      "  escalation_id text NOT NULL,",
      "  hold_record jsonb NOT NULL,",
      "  expires_at timestamptz NOT NULL,",
      "  answer jsonb,",
      "  PRIMARY KEY (namespace, escalation_id)",
      ");",
      `CREATE INDEX IF NOT EXISTS ${index(t.holds)} ON ${t.holds} (expires_at);`,
      "",
    ].join("\n");
  }

  public async ready(): Promise<void> {
    for (const table of [this.t.decisions, this.t.grants, this.t.holds]) {
      await this.client.query(`SELECT 1 FROM ${table} LIMIT 1`, []);
    }
  }

  public async decision(key: string): Promise<DecisionRecord | null> {
    const result = await this.client.query(
      `SELECT intent_hash, expires_at, answer FROM ${this.t.decisions} WHERE namespace = $1 AND key = $2`,
      [this.namespace, key],
    );
    const row = result.rows?.[0];
    if (row === undefined) return null;
    return {
      intentHash: String(row["intent_hash"]),
      expiresAtMs: millis(row["expires_at"]),
      answer: json<AuthorityAnswer>(row["answer"]),
    };
  }

  public async recordDecision(key: string, record: DecisionRecord): Promise<DecisionRecord> {
    const result = await this.client.query(
      `INSERT INTO ${this.t.decisions} (namespace, key, intent_hash, expires_at, answer) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (namespace, key) DO NOTHING`,
      [
        this.namespace,
        key,
        record.intentHash,
        iso(record.expiresAtMs),
        JSON.stringify(record.answer),
      ],
    );
    if (result.rowCount === 1) return record;
    const kept = await this.decision(key);
    if (kept === null) throw new Error("AUTHORITY_STORE_INCONSISTENT");
    return kept;
  }

  public async issueGrant(tokenDigest: string, grant: GrantRecord): Promise<void> {
    await this.client.query(
      `INSERT INTO ${this.t.grants} (namespace, token_digest, grant_record, expires_at) VALUES ($1, $2, $3, $4)`,
      [this.namespace, tokenDigest, JSON.stringify(grant), iso(grant.expiresAtMs)],
    );
  }

  public async grant(tokenDigest: string): Promise<StoredGrant | null> {
    const result = await this.client.query(
      `SELECT grant_record, claim_token_digest, claim_correlation_id, lease_expires_at, outcome FROM ${this.t.grants} WHERE namespace = $1 AND token_digest = $2`,
      [this.namespace, tokenDigest],
    );
    const row = result.rows?.[0];
    if (row === undefined) return null;
    const digest = row["claim_token_digest"];
    const outcome = row["outcome"];
    return {
      ...json<GrantRecord>(row["grant_record"]),
      claim:
        typeof digest === "string"
          ? {
              tokenDigest: digest,
              correlationId: String(row["claim_correlation_id"]),
              leaseExpiresAtMs: millis(row["lease_expires_at"]),
            }
          : null,
      outcome: typeof outcome === "string" ? outcome : null,
    };
  }

  public async claimGrant(tokenDigest: string, claim: GrantClaim, nowMs: number): Promise<boolean> {
    const result = await this.client.query(
      `UPDATE ${this.t.grants} SET claim_token_digest = $3, claim_correlation_id = $4, lease_expires_at = $5 WHERE namespace = $1 AND token_digest = $2 AND claim_token_digest IS NULL AND expires_at > $6`,
      [
        this.namespace,
        tokenDigest,
        claim.tokenDigest,
        claim.correlationId,
        iso(claim.leaseExpiresAtMs),
        iso(nowMs),
      ],
    );
    return result.rowCount === 1;
  }

  public async finalizeGrant(
    tokenDigest: string,
    claimTokenDigest: string,
    outcome: string,
    nowMs: number,
  ): Promise<boolean> {
    const result = await this.client.query(
      `UPDATE ${this.t.grants} SET outcome = $3 WHERE namespace = $1 AND token_digest = $2 AND claim_token_digest = $4 AND outcome IS NULL AND lease_expires_at > $5`,
      [this.namespace, tokenDigest, outcome, claimTokenDigest, iso(nowMs)],
    );
    return result.rowCount === 1;
  }

  public async openHold(hold: HoldRecord): Promise<void> {
    await this.client.query(
      `INSERT INTO ${this.t.holds} (namespace, escalation_id, hold_record, expires_at) VALUES ($1, $2, $3, $4)`,
      [this.namespace, hold.escalationId, JSON.stringify(hold), iso(hold.expiresAtMs)],
    );
  }

  public async hold(escalationId: string): Promise<StoredHold | null> {
    const result = await this.client.query(
      `SELECT hold_record, answer FROM ${this.t.holds} WHERE namespace = $1 AND escalation_id = $2`,
      [this.namespace, escalationId],
    );
    const row = result.rows?.[0];
    if (row === undefined) return null;
    const answer = row["answer"];
    return {
      ...json<HoldRecord>(row["hold_record"]),
      answer: answer === null || answer === undefined ? null : json<HoldAnswer>(answer),
    };
  }

  public async answerHold(
    escalationId: string,
    answer: HoldAnswer,
    nowMs: number,
  ): Promise<boolean> {
    const result = await this.client.query(
      `UPDATE ${this.t.holds} SET answer = $3 WHERE namespace = $1 AND escalation_id = $2 AND answer IS NULL AND expires_at > $4`,
      [this.namespace, escalationId, JSON.stringify(answer), iso(nowMs)],
    );
    return result.rowCount === 1;
  }

  public async prune(nowMs: number, retainMs: number): Promise<void> {
    const cutoff = iso(nowMs - retainMs);
    await this.client.query(
      `DELETE FROM ${this.t.decisions} WHERE namespace = $1 AND expires_at <= $2`,
      [this.namespace, cutoff],
    );
    await this.client.query(
      `DELETE FROM ${this.t.grants} WHERE namespace = $1 AND expires_at <= $2 AND (lease_expires_at IS NULL OR lease_expires_at <= $2)`,
      [this.namespace, cutoff],
    );
    await this.client.query(
      `DELETE FROM ${this.t.holds} WHERE namespace = $1 AND expires_at <= $2`,
      [this.namespace, cutoff],
    );
  }

  public async close(): Promise<void> {
    // The client's owner closes it.
  }
}

/**
 * The shared store over a `pg` pool, opened on first use. The connection
 * string is a secret, read when the pool is opened.
 */
export function postgresAuthorityStore(options: {
  readonly databaseUrl: () => string;
  readonly namespace: string;
  readonly prefix?: string;
  readonly load?: LoadPg;
}): AuthorityStore {
  let opened: Promise<{ store: PostgresAuthorityStore; pool: PgPool }> | null = null;
  const open = async (): Promise<PostgresAuthorityStore> => {
    opened ??= (async () => {
      const { Pool } = await (options.load ?? loadPg)();
      const pool = new Pool({ connectionString: options.databaseUrl(), max: 8 });
      // An idle connection's error is the next query's failure, not the process's.
      pool.on("error", () => undefined);
      const client: SqlRowClient = {
        query: async (text, values) => pool.query(text, [...values]),
      };
      const store = new PostgresAuthorityStore({
        client,
        namespace: options.namespace,
        ...(options.prefix === undefined ? {} : { prefix: options.prefix }),
      });
      return { store, pool };
    })();
    return (await opened).store;
  };
  return {
    kind: "postgres",
    ready: async () => (await open()).ready(),
    decision: async (key) => (await open()).decision(key),
    recordDecision: async (key, record) => (await open()).recordDecision(key, record),
    issueGrant: async (digest, grant) => (await open()).issueGrant(digest, grant),
    grant: async (digest) => (await open()).grant(digest),
    claimGrant: async (digest, claim, now) => (await open()).claimGrant(digest, claim, now),
    finalizeGrant: async (digest, claimDigest, outcome, now) =>
      (await open()).finalizeGrant(digest, claimDigest, outcome, now),
    openHold: async (hold) => (await open()).openHold(hold),
    hold: async (id) => (await open()).hold(id),
    answerHold: async (id, answer, now) => (await open()).answerHold(id, answer, now),
    prune: async (now, retain) => (await open()).prune(now, retain),
    close: async () => {
      if (opened !== null) await (await opened).pool.end();
    },
  };
}
