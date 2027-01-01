import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import type { IntentActor, JsonObject } from "@decionis/agent-safe-pipeline";
import { decodeJwt } from "jose";
import { actorChain, MAX_ACTOR_CHAIN } from "./ActorChain.js";
import { parseAgentsFile, permitsAction, tokenIdentity, type AgentEntry } from "./AgentsFile.js";
import { providerRules, type IdentityProvider } from "./providers/IdentityProviders.js";
import type { VerifiedJwt, WorkloadJwtVerifier } from "./WorkloadJwtVerifier.js";

/** The header an agent presents its identity provider's token in. It ends at the gateway. */
export const AGENT_TOKEN_HEADER = "agentsafe-agent-token";
const MAX_TOKEN_LENGTH = 8_192;
const MAX_NAME_LENGTH = 500;
const MAX_PERSON_LENGTH = 200;

/** Why the gateway does not admit an agent. Its own refusals: no policy was asked. */
export type AgentRefusal =
  | "AGENT_TOKEN_REQUIRED"
  | "AGENT_TOKEN_INVALID"
  | "AGENT_UNKNOWN"
  | "AGENT_SUSPENDED"
  | "AGENT_ACTION_FORBIDDEN"
  | "AGENT_DELEGATOR_UNKNOWN"
  | "AGENT_DELEGATOR_SUSPENDED"
  | "AGENT_DELEGATOR_ACTION_FORBIDDEN"
  | "AGENT_TOKEN_AMBIGUOUS"
  | "AGENT_SCOPE_INSUFFICIENT"
  | "AGENTS_FILE_UNAVAILABLE";

/** The HTTP status each refusal is answered with. */
export const AGENT_REFUSAL_STATUS: Readonly<Record<AgentRefusal, 400 | 401 | 403 | 503>> = {
  AGENT_TOKEN_REQUIRED: 401,
  AGENT_TOKEN_INVALID: 401,
  AGENT_UNKNOWN: 403,
  AGENT_SUSPENDED: 403,
  AGENT_ACTION_FORBIDDEN: 403,
  AGENT_DELEGATOR_UNKNOWN: 403,
  AGENT_DELEGATOR_SUSPENDED: 403,
  AGENT_DELEGATOR_ACTION_FORBIDDEN: 403,
  AGENT_TOKEN_AMBIGUOUS: 400,
  AGENT_SCOPE_INSUFFICIENT: 403,
  AGENTS_FILE_UNAVAILABLE: 503,
};

/** A request refused for who is asking, and the agent it named when its token stood. */
export interface RefusedAgent {
  readonly refused: AgentRefusal;
  readonly agent: string | null;
}

/** An agent that handed its work on: who it is, and which of its credentials the token names. */
export interface Delegator {
  readonly id: string;
  readonly owner: string;
  readonly credential: string;
}

/** An agent whose token stood and whose entry is active. */
export interface AdmittedAgent {
  readonly id: string;
  readonly owner: string;
  readonly issuer: string;
  /** SHA-256 of how the file names the token it presented: which of its credentials, never the token. */
  readonly credential: string;
  /** The person or party a delegated token says the agent acts for; null for the agent's own token. */
  readonly onBehalfOf: string | null;
  /** When a delegation ends, in epoch milliseconds: the token's expiry. Null for the agent's own token. */
  readonly delegatedUntil: number | null;
  /** The agents the work came through, the nearest first: none when nobody, or a person, gave it to this one. */
  readonly delegators?: readonly Delegator[];
  /** What the token's `scope` or `scp` grants. */
  readonly scopes: readonly string[];
}

export { IDENTITY_PROVIDERS, type IdentityProvider } from "./providers/IdentityProviders.js";

/** The type an admitted agent has as an intent's actor. */
export const AGENT_ACTOR_TYPE = "AI_AGENT";

/** The admitted agent as the intent's actor; `runtime` stays the gateway that captured it. */
export function agentActor(agent: AdmittedAgent, gateway: IntentActor): IntentActor {
  return { ...gateway, id: agent.id, type: AGENT_ACTOR_TYPE };
}

/** The admitted agent as a policy reads it, at `context.agent`: the operator's file and the token's word. */
export function agentContext(agent: AdmittedAgent): JsonObject {
  const delegators = agent.delegators ?? [];
  return {
    agent: {
      id: agent.id,
      owner: agent.owner,
      issuer: agent.issuer,
      credential: agent.credential,
      ...(agent.onBehalfOf === null ? {} : { on_behalf_of: agent.onBehalfOf }),
      // Every agent the work came through, the one acting now first, and how many.
      chain: [agent.id, ...delegators.map(({ id }) => id)],
      depth: delegators.length + 1,
      ...(delegators.length === 0
        ? {}
        : { delegators: delegators.map((delegator) => ({ ...delegator })) }),
    },
  };
}

/**
 * The agents behind the one an intent was captured for, as `agentContext`
 * states them. Stated in a way that cannot be read, they are one that never
 * stands, so what was captured for them is not sent. So is a delegation
 * captured before the chain was stated, which may have had agents in it.
 */
export function statedDelegators(agent: object): readonly Delegator[] {
  const {
    delegators: stated = [],
    chain,
    on_behalf_of: party,
  } = agent as Readonly<Partial<Record<"delegators" | "chain" | "on_behalf_of", unknown>>>;
  const isDelegator = (value: unknown): value is Delegator =>
    typeof value === "object" &&
    value !== null &&
    (["id", "owner", "credential"] as const).every(
      (name) => typeof (value as Record<string, unknown>)[name] === "string",
    );
  return Array.isArray(stated) &&
    stated.every(isDelegator) &&
    (chain !== undefined || party === undefined)
    ? stated
    : [{ id: "", owner: "", credential: "" }];
}

/**
 * Whose work something is: the agent, the issuer that vouched for it, the
 * person it acts for and the agents it came through. One agent acting for
 * two people, or for two other agents, is two callers.
 */
export function callerKey(
  agent: Pick<AdmittedAgent, "id" | "issuer" | "onBehalfOf" | "delegators">,
): string {
  const through = (agent.delegators ?? []).map(({ id }) => id);
  return JSON.stringify([
    agent.id,
    agent.issuer,
    agent.onBehalfOf,
    ...(through.length === 0 ? [] : [through]),
  ]);
}

/** One issuer the gateway accepts agents' tokens from, with the keys that are its alone. */
export interface AgentIssuer {
  readonly issuer: string;
  /** What its tokens' `aud` is checked against; needed where a provider's scopes are named by it. */
  readonly audience?: string;
  readonly verifier: Pick<WorkloadJwtVerifier, "verify">;
  /** The claim that names the agent in its own token; `sub` unless the provider uses another. */
  readonly agentClaim: string;
  /**
   * What marks an agent's own token, when `agentClaim` is not `sub`: a claim
   * such as `azp` is in people's tokens too, and would make a person the agent.
   */
  readonly agentToken: { readonly claim: string; readonly value: string } | null;
  /**
   * The claim naming the client a person signed in through, such as
   * `client_id`: a token without `act` that is not marked as an agent's own is
   * then that client's, acting for the person in `sub`. Null reads none.
   */
  readonly clientClaim: string | null;
  /** When set, the provider's own rules name the agent, and the three claims above are not read. */
  readonly provider?: IdentityProvider | null;
}

export interface AgentIdentityOptions {
  readonly required: boolean;
  readonly issuers: readonly AgentIssuer[];
  /** The agents file, read on every request. */
  readonly file: string;
  readonly clock: () => number;
  readonly read?: (path: string) => Promise<string>;
}

interface Registry {
  readonly byId: ReadonlyMap<string, AgentEntry>;
  readonly byToken: ReadonlyMap<string, AgentEntry>;
}

/**
 * Which agent is asking (ADR 0017): a token verified with the keys of the
 * one issuer it names, matched to an entry in the operator's file. The file
 * is read each time, and parsed again only when its text changed, so an
 * agent suspended in it is refused on its next request; a file that cannot
 * be used refuses every agent, since an older copy may predate a suspension.
 */
export class AgentIdentity {
  private readonly issuers: ReadonlyMap<string, AgentIssuer>;
  private readonly read: (path: string) => Promise<string>;
  private cached: { readonly text: string; readonly registry: Registry } | null = null;

  public constructor(private readonly options: AgentIdentityOptions) {
    this.issuers = new Map(options.issuers.map((issuer) => [issuer.issuer, issuer]));
    this.read = options.read ?? ((path) => readFile(path, "utf8"));
  }

  public get required(): boolean {
    return this.options.required;
  }

  /** Reads the file once, so a gateway does not start on one it cannot use. */
  public async check(): Promise<void> {
    const registry = await this.load();
    for (const agent of registry.byId.values()) {
      const unknown = agent.tokens.find((token) => !this.issuers.has(token.issuer));
      if (unknown !== undefined) {
        throw new Error(`AGENTS_FILE_INVALID: ${agent.id} names an issuer not in identity.issuers`);
      }
    }
  }

  /**
   * The agent a request presents. Null when it presents none and none is
   * required; otherwise the agent, or why it is refused.
   */
  public async admit(
    headers: Readonly<Record<string, string>>,
    presented: string | undefined = headers[AGENT_TOKEN_HEADER],
  ): Promise<AdmittedAgent | RefusedAgent | null> {
    const refuse = (refused: AgentRefusal, agent: string | null = null): RefusedAgent => ({
      refused,
      agent,
    });
    if (presented === undefined) {
      return this.options.required ? refuse("AGENT_TOKEN_REQUIRED") : null;
    }
    const token = presented.trim();
    const verified = await this.verify(token);
    if (verified === null) return refuse("AGENT_TOKEN_INVALID");
    const named = AgentIdentity.nameOf(verified.jwt, verified.issuer);
    if (named === null) return refuse("AGENT_TOKEN_INVALID");
    let registry: Registry;
    try {
      registry = await this.load();
    } catch {
      return refuse("AGENTS_FILE_UNAVAILABLE");
    }
    const { issuer } = verified.issuer;
    const credential = AgentIdentity.credentialOf(issuer, named.kind, named.name);
    const agent = registry.byToken.get(credential);
    if (agent === undefined) return refuse("AGENT_UNKNOWN");
    if (agent.status !== "active") return refuse("AGENT_SUSPENDED", agent.id);
    // Each agent the work came through is one the operator runs, and active.
    const before = (named.before ?? []).map((name) =>
      AgentIdentity.credentialOf(issuer, "actor", name),
    );
    // The party the chain began with is a person, unless the file knows it as an agent.
    const roots =
      named.onBehalfOf === null
        ? []
        : AgentIdentity.rootsOf(registry, verified.issuer, named.onBehalfOf);
    const begun = roots.length > 0;
    // Two entries for two agents by one name: it does not say which began this.
    if (new Set(roots.map((root) => registry.byToken.get(root))).size > 1) {
      return refuse("AGENT_TOKEN_INVALID");
    }
    before.push(...roots.slice(0, 1));
    if (before.length >= MAX_ACTOR_CHAIN) return refuse("AGENT_TOKEN_INVALID");
    const delegators: Delegator[] = [];
    for (const link of before) {
      const entry = registry.byToken.get(link);
      if (entry === undefined) return refuse("AGENT_DELEGATOR_UNKNOWN", agent.id);
      if (entry.status !== "active") return refuse("AGENT_DELEGATOR_SUSPENDED", entry.id);
      delegators.push({ id: entry.id, owner: entry.owner, credential: link });
    }
    return {
      id: agent.id,
      owner: agent.owner,
      issuer,
      credential,
      onBehalfOf: begun ? null : named.onBehalfOf,
      ...(delegators.length === 0 ? {} : { delegators }),
      delegatedUntil: named.onBehalfOf === null ? null : verified.expiresAt,
      scopes: named.grants ?? AgentIdentity.scopesOf(verified.jwt),
    };
  }

  /**
   * Whether an agent may take this action now: null when it may. Asked when a
   * request is admitted, and again just before an allowed action is sent. The
   * credential it was admitted on must still be the agent's, so taking a
   * compromised one out of the file stops what was started with it. A null
   * action is a read, which the action list does not cover. Every agent the
   * work came through must stand for the action too, so handing work on never
   * gives the next agent more than the one before it had.
   */
  public async stands(
    agent: Pick<AdmittedAgent, "id" | "credential" | "delegators"> &
      Partial<Pick<AdmittedAgent, "issuer" | "onBehalfOf">>,
    action: string | null,
  ): Promise<AgentRefusal | null> {
    let registry: Registry;
    try {
      registry = await this.load();
    } catch {
      return "AGENTS_FILE_UNAVAILABLE";
    }
    const acting = AgentIdentity.standing(registry, agent, action);
    if (acting !== null) return `AGENT_${acting}`;
    for (const delegator of agent.delegators ?? []) {
      const refused = AgentIdentity.standing(registry, delegator, action);
      if (refused !== null) return `AGENT_DELEGATOR_${refused}`;
    }
    // Stated as a person, and the file has since come to know it as an agent.
    const issuer = this.issuers.get(agent.issuer ?? "");
    if (
      issuer !== undefined &&
      agent.onBehalfOf != null &&
      AgentIdentity.rootsOf(registry, issuer, agent.onBehalfOf).length > 0
    ) {
      return "AGENT_DELEGATOR_UNKNOWN";
    }
    return null;
  }

  private static standing(
    registry: Registry,
    agent: Pick<Delegator, "id" | "credential">,
    action: string | null,
  ): "UNKNOWN" | "SUSPENDED" | "ACTION_FORBIDDEN" | null {
    const entry = registry.byId.get(agent.id);
    if (entry === undefined) return "UNKNOWN";
    if (entry.status !== "active") return "SUSPENDED";
    if (registry.byToken.get(agent.credential) !== entry) return "UNKNOWN";
    return action === null || permitsAction(entry, action) ? null : "ACTION_FORBIDDEN";
  }

  /**
   * The token under its issuer's keys. The unverified `iss` only chooses which
   * issuer to ask; that issuer's own keys and the verified `iss` decide.
   */
  private async verify(token: string): Promise<{
    readonly issuer: AgentIssuer;
    readonly jwt: VerifiedJwt;
    readonly expiresAt: number;
  } | null> {
    if (token.length === 0 || token.length > MAX_TOKEN_LENGTH) return null;
    try {
      const claimed = decodeJwt(token).iss;
      const issuer = claimed === undefined ? undefined : this.issuers.get(claimed);
      if (issuer === undefined) return null;
      const jwt = await issuer.verifier.verify(token);
      const expiresAt = Number(jwt.claims.exp) * 1_000;
      if (jwt.issuer !== issuer.issuer || !(expiresAt > this.options.clock())) return null;
      // Bound to a key its holder must prove: no proof is asked for here, so it is not taken without one.
      if (jwt.claims["cnf"] !== undefined) return null;
      return { issuer, jwt, expiresAt };
    } catch {
      return null;
    }
  }

  /** How a verified token names its agent; null when it does not say in a form that can be read. */
  private static nameOf(
    jwt: VerifiedJwt,
    issuer: AgentIssuer,
  ): {
    readonly kind: "subject" | "actor";
    readonly name: string;
    readonly onBehalfOf: string | null;
    readonly grants?: readonly string[];
    /** The actors before the one acting now, the nearest first. */
    readonly before?: readonly string[];
  } | null {
    if (issuer.provider != null) {
      const caller = providerRules(issuer.provider).caller(jwt.claims, issuer.audience ?? "");
      return caller === null
        ? null
        : {
            kind: caller.person === null ? "subject" : "actor",
            name: caller.application,
            onBehalfOf: caller.person,
            grants: caller.grants,
            before: caller.before,
          };
    }
    const act = jwt.claims["act"];
    if (act === undefined) {
      const mark = issuer.agentToken;
      const own =
        mark === null ? issuer.clientClaim === null : jwt.claims[mark.claim] === mark.value;
      if (!own) {
        if (issuer.clientClaim === null) return null;
        const client = jwt.claims[issuer.clientClaim];
        // A client's own token, unmarked: nobody signed in, so it speaks for nobody.
        if (client === jwt.subject) return null;
        return AgentIdentity.isName(client, MAX_PERSON_LENGTH) &&
          AgentIdentity.isName(jwt.subject, MAX_PERSON_LENGTH)
          ? { kind: "actor", name: client, onBehalfOf: jwt.subject }
          : null;
      }
      const name = jwt.claims[issuer.agentClaim];
      return AgentIdentity.isName(name, MAX_NAME_LENGTH)
        ? { kind: "subject", name, onBehalfOf: null }
        : null;
    }
    const actors = actorChain(act);
    // A name another issuer gave is not one of this issuer's agents.
    if (
      actors === null ||
      actors.some(({ iss }) => iss !== undefined && iss !== jwt.issuer) ||
      !AgentIdentity.isName(jwt.subject, MAX_PERSON_LENGTH)
    ) {
      return null;
    }
    const [acting, ...before] = actors;
    return {
      kind: "actor",
      name: acting.sub,
      onBehalfOf: jwt.subject,
      before: before.map(({ sub }) => sub),
    };
  }

  /** RFC 9068's `scope`, a string of names, or `scp`, which some providers use, a string or a list. */
  private static scopesOf(jwt: VerifiedJwt): readonly string[] {
    return [jwt.claims["scope"], jwt.claims["scp"]].flatMap((value) =>
      typeof value === "string"
        ? value.split(" ").filter((name) => name !== "")
        : Array.isArray(value)
          ? value.filter((name): name is string => typeof name === "string")
          : [],
    );
  }

  /**
   * The entries that name the party in a delegated token's `sub` as an agent.
   * An `actor` entry does, for an agent's `sub` is often its name in `act`
   * too. A `subject` entry does where it holds a `sub`, and not where the
   * issuer names its agents in another claim.
   */
  private static rootsOf(registry: Registry, issuer: AgentIssuer, sub: string): readonly string[] {
    const bySub = issuer.provider == null && issuer.agentClaim === "sub";
    return (bySub ? (["subject", "actor"] as const) : (["actor"] as const))
      .map((kind) => AgentIdentity.credentialOf(issuer.issuer, kind, sub))
      .filter((credential) => registry.byToken.has(credential));
  }

  private static credentialOf(issuer: string, kind: "subject" | "actor", name: string): string {
    const identity = tokenIdentity(issuer, kind, name);
    return `sha256:${createHash("sha256").update(identity, "utf8").digest("hex")}`;
  }

  private static isName(value: unknown, max: number): value is string {
    return typeof value === "string" && value.length > 0 && value.length <= max;
  }

  private async load(): Promise<Registry> {
    const text = await this.read(this.options.file);
    if (this.cached?.text === text) return this.cached.registry;
    const agents = parseAgentsFile(text);
    const registry: Registry = {
      byId: new Map(agents.map((agent) => [agent.id, agent])),
      byToken: new Map(
        agents.flatMap((agent) =>
          agent.tokens.map((token): [string, AgentEntry] => [
            token.subject === undefined
              ? AgentIdentity.credentialOf(token.issuer, "actor", token.actor ?? "")
              : AgentIdentity.credentialOf(token.issuer, "subject", token.subject),
            agent,
          ]),
        ),
      ),
    };
    this.cached = { text, registry };
    return registry;
  }
}
