import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import type { IntentActor, JsonObject } from "@decionis/agent-safe-pipeline";
import { decodeJwt } from "jose";
import { parseAgentsFile, permitsAction, tokenIdentity, type AgentEntry } from "./AgentsFile.js";
import { entraCaller, entraGrants } from "./EntraTokens.js";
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
  AGENT_TOKEN_AMBIGUOUS: 400,
  AGENT_SCOPE_INSUFFICIENT: 403,
  AGENTS_FILE_UNAVAILABLE: 503,
};

/** A request refused for who is asking, and the agent it named when its token stood. */
export interface RefusedAgent {
  readonly refused: AgentRefusal;
  readonly agent: string | null;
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
  /** What the token's `scope` or `scp` grants. */
  readonly scopes: readonly string[];
  /** The provider whose own rules its token was read by. */
  readonly provider?: IdentityProvider | null;
}

/** Providers whose tokens need their own reading. */
export const IDENTITY_PROVIDERS = ["entra"] as const;
export type IdentityProvider = (typeof IDENTITY_PROVIDERS)[number];

/** Whether an agent's token grants every one of these scopes. */
export function grantsAll(
  agent: Pick<AdmittedAgent, "scopes" | "provider">,
  scopes: readonly string[],
): boolean {
  return scopes.every((scope) =>
    agent.provider === "entra" ? entraGrants(agent.scopes, scope) : agent.scopes.includes(scope),
  );
}

/** The type an admitted agent has as an intent's actor. */
export const AGENT_ACTOR_TYPE = "AI_AGENT";

/** The admitted agent as the intent's actor; `runtime` stays the gateway that captured it. */
export function agentActor(agent: AdmittedAgent, gateway: IntentActor): IntentActor {
  return { ...gateway, id: agent.id, type: AGENT_ACTOR_TYPE };
}

/** The admitted agent as a policy reads it, at `context.agent`: the operator's file and the token's word. */
export function agentContext(agent: AdmittedAgent): JsonObject {
  return {
    agent: {
      id: agent.id,
      owner: agent.owner,
      issuer: agent.issuer,
      credential: agent.credential,
      ...(agent.onBehalfOf === null ? {} : { on_behalf_of: agent.onBehalfOf }),
    },
  };
}

/**
 * Whose work something is: the agent, the issuer that vouched for it and the
 * person it acts for. One agent acting for two people is two callers.
 */
export function callerKey(agent: Pick<AdmittedAgent, "id" | "issuer" | "onBehalfOf">): string {
  return JSON.stringify([agent.id, agent.issuer, agent.onBehalfOf]);
}

/** One issuer the gateway accepts agents' tokens from, with the keys that are its alone. */
export interface AgentIssuer {
  readonly issuer: string;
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
    return {
      id: agent.id,
      owner: agent.owner,
      issuer,
      credential,
      onBehalfOf: named.onBehalfOf,
      delegatedUntil: named.onBehalfOf === null ? null : verified.expiresAt,
      scopes: named.grants ?? AgentIdentity.scopesOf(verified.jwt),
      provider: verified.issuer.provider ?? null,
    };
  }

  /**
   * Whether an agent may take this action now: null when it may. Asked when a
   * request is admitted, and again just before an allowed action is sent. The
   * credential it was admitted on must still be the agent's, so taking a
   * compromised one out of the file stops what was started with it. A null
   * action is a read, which the action list does not cover.
   */
  public async stands(
    agent: Pick<AdmittedAgent, "id" | "credential">,
    action: string | null,
  ): Promise<AgentRefusal | null> {
    let registry: Registry;
    try {
      registry = await this.load();
    } catch {
      return "AGENTS_FILE_UNAVAILABLE";
    }
    const entry = registry.byId.get(agent.id);
    if (entry === undefined) return "AGENT_UNKNOWN";
    if (entry.status !== "active") return "AGENT_SUSPENDED";
    if (registry.byToken.get(agent.credential) !== entry) return "AGENT_UNKNOWN";
    return action === null || permitsAction(entry, action) ? null : "AGENT_ACTION_FORBIDDEN";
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
  } | null {
    if (issuer.provider === "entra") {
      const caller = entraCaller(jwt.claims);
      if (caller === null) return null;
      return {
        kind: caller.person === null ? "subject" : "actor",
        name: caller.application,
        onBehalfOf: caller.person,
        grants: caller.grants,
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
    const name =
      typeof act === "object" && act !== null && !Array.isArray(act)
        ? (act as Record<string, unknown>)["sub"]
        : undefined;
    return AgentIdentity.isName(name, MAX_PERSON_LENGTH) &&
      AgentIdentity.isName(jwt.subject, MAX_PERSON_LENGTH)
      ? { kind: "actor", name, onBehalfOf: jwt.subject }
      : null;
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
