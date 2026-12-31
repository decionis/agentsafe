import { createHash, randomBytes } from "node:crypto";
import { JwtError, type WorkloadJwtVerifier } from "../identity/WorkloadJwtVerifier.js";
import { SESSION_HEADER, SUBJECT_TOKEN_HEADER } from "./GatewayConfig.js";

/** RFC 8693's grant type, and the token types a subject token may be stated as. */
export const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_TOKEN_TYPES: ReadonlySet<string> = new Set([
  "urn:ietf:params:oauth:token-type:jwt",
  "urn:ietf:params:oauth:token-type:id_token",
  "urn:ietf:params:oauth:token-type:access_token",
]);
/** What the exchange issues: an opaque token for this gateway, never a bearer anywhere else. */
export const ISSUED_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
/** The most sessions held at once; beyond it a new one is refused rather than an old one dropped. */
export const MAX_SESSIONS = 10_000;
/** The longest a subject token may be, in characters; a longer one is not a short-lived token. */
const MAX_TOKEN_LENGTH = 8_192;
/** How old a subject token may be: a short-lived token, minted for the conversation at hand. */
export const MAX_SUBJECT_TOKEN_AGE_SECONDS = 3_600;
/**
 * The most nested `act` levels a subject token may carry: the four links a
 * delegated grant chain may have (draft-jejelowo-oauth-delegated-grant-chains
 * §4). A deeper chain refuses the token rather than state part of it.
 */
export const MAX_ACTOR_CHAIN = 4;

/**
 * The task a token was issued in, as draft-cadena-oauth-task-basis-02 states
 * it: how the task was created, its identifier, and when. An individual
 * Internet-Draft, which can change.
 */
export interface SubjectTask {
  /** `task_basis`: one of {@link TASK_BASES}. */
  readonly basis: string;
  /** `txn`: every token of the task carries the same one. */
  readonly txn: string;
  /** `task_iat`, in epoch seconds: when the task was created, never when this token was issued. */
  readonly createdAt: number;
}

/** The values of `task_basis` the draft defines (§3.1); any other is not taken from a token. */
export const TASK_BASES: readonly unknown[] = ["human", "schedule", "agent"];

/** A subject the gateway has pinned: who, until when, and a short digest that names the session in evidence. */
export interface SubjectSession {
  readonly subject: string;
  /** Who acts for the subject, when the token names one: RFC 8693's `act.sub`. */
  readonly actor?: string;
  /**
   * Every actor the token's `act` names, the one acting now first, then each
   * one before it (RFC 8693 §4.1's nesting); present exactly when `actor` is,
   * and its first entry.
   */
  readonly actorChain?: readonly string[];
  /** The task the token was issued in, when the operator trusts the issuer to say and it did. */
  readonly task?: SubjectTask;
  readonly expiresAt: number;
  /** `sha256:` and 12 hex characters of the token's digest; never the token. */
  readonly id: string;
}

/** Why a request's session does not stand: the code a caller sees and the evidence records. */
export type SessionRefusal =
  "SUBJECT_SESSION_INVALID" | "SUBJECT_TOKEN_INVALID" | "SUBJECT_TOKEN_AMBIGUOUS";

/**
 * A verified subject token: the subject it names, who acts for that subject
 * when the token says (RFC 8693's `act` claim, as an agent platform issues
 * for an agent acting for a person), and when it expires, in epoch
 * milliseconds.
 */
export interface VerifiedSubject {
  readonly subject: string;
  readonly actor?: string;
  readonly actorChain?: readonly string[];
  /** The task the token was issued in, when the operator trusts the issuer to say and it did. */
  readonly task?: SubjectTask;
  readonly expiresAt: number;
}

/** Turns a subject token into the subject it names, or throws `JwtError`. */
export interface SubjectTokenVerifier {
  verify(token: string): Promise<VerifiedSubject>;
}

/**
 * The operator's identity provider: a signature from its key set, its issuer
 * exactly, the gateway's audience, a token at most an hour old, and the
 * subject in the configured claim, a string or a number of at most 200
 * characters. When the token carries RFC 8693's `act` claim, its `sub` is the
 * party acting for the subject, such as an agent acting for a person; an
 * `act` that is not an object with a `sub` of 1 to 200 characters refuses the
 * token, since a delegation that cannot be read is not one to pin. Who the
 * customer is, and who acts for them, is the provider's statement; the
 * gateway only pins it.
 */
export class IssuerSubjectVerifier implements SubjectTokenVerifier {
  public constructor(
    private readonly jwt: WorkloadJwtVerifier,
    private readonly issuer: string,
    private readonly claim: string,
    /** Whether this issuer is trusted to assert `task_basis`: a separate decision from its tokens. */
    private readonly taskClaims = false,
  ) {}

  public async verify(token: string): Promise<VerifiedSubject> {
    const verified = await this.jwt.verify(token);
    if (verified.issuer !== this.issuer) throw new JwtError("JWT_ISSUER_UNKNOWN");
    const raw = verified.claims[this.claim];
    const subject =
      typeof raw === "string"
        ? raw
        : typeof raw === "number" && Number.isFinite(raw)
          ? String(raw)
          : null;
    if (subject === null || subject.length === 0 || subject.length > 200) {
      throw new JwtError("JWT_SUBJECT_UNKNOWN");
    }
    const chain = IssuerSubjectVerifier.actorChainOf(verified.claims["act"]);
    const task = this.taskClaims ? IssuerSubjectVerifier.taskOf(verified.claims) : undefined;
    return {
      subject,
      ...(chain === undefined ? {} : { actor: chain[0], actorChain: chain }),
      ...(task === undefined ? {} : { task }),
      expiresAt: Number(verified.claims.exp) * 1_000,
    };
  }

  /**
   * The token's task, by the draft's §6: all three claims or none. One that is
   * missing or malformed, a value the draft does not define, or a task said to
   * begin after the token was issued leaves the task unstated rather than
   * refuse the token, so a policy that requires a value fails without it. The
   * token's `iat` was already checked against the clock, so a `task_iat` no
   * later than it is not in the future either.
   */
  private static taskOf(claims: Readonly<Record<string, unknown>>): SubjectTask | undefined {
    const { task_basis: basis, txn, task_iat: createdAt, iat } = claims;
    if (
      !TASK_BASES.includes(basis) ||
      typeof txn !== "string" ||
      txn.length === 0 ||
      txn.length > 200 ||
      typeof createdAt !== "number" ||
      createdAt < 0 ||
      createdAt > Number(iat)
    ) {
      return undefined;
    }
    return { basis: String(basis), txn, createdAt };
  }

  /**
   * The actors of RFC 8693 §4.1, outermost first: the outermost `act`'s `sub`
   * is the one acting now, and each `act` nested in it names the one before.
   * Every level must be an object with a `sub` of 1 to 200 characters, and
   * there may be at most {@link MAX_ACTOR_CHAIN}; otherwise the token is
   * refused, since a delegation that cannot be read whole is not one to pin.
   */
  private static actorChainOf(act: unknown): readonly [string, ...string[]] | undefined {
    if (act === undefined) return undefined;
    const chain: string[] = [];
    let level: unknown = act;
    while (level !== undefined) {
      if (chain.length === MAX_ACTOR_CHAIN) throw new JwtError("JWT_ACTOR_INVALID");
      const object =
        typeof level === "object" && level !== null && !Array.isArray(level)
          ? (level as Record<string, unknown>)
          : null;
      const sub = object?.["sub"];
      if (typeof sub !== "string" || sub.length === 0 || sub.length > 200) {
        throw new JwtError("JWT_ACTOR_INVALID");
      }
      chain.push(sub);
      level = object?.["act"];
    }
    return chain as [string, ...string[]];
  }
}

/** The token exchange's answer: RFC 8693 §2.2, or an RFC 6749 §5.2 error. */
export type ExchangeAnswer =
  | {
      readonly status: 200;
      readonly body: {
        readonly access_token: string;
        readonly issued_token_type: typeof ISSUED_TOKEN_TYPE;
        readonly token_type: "N_A";
        readonly expires_in: number;
      };
      /** The session, for the evidence line; its token is in the body only. */
      readonly session: SubjectSession;
    }
  | {
      readonly status: 400 | 503;
      readonly body: { readonly error: string; readonly error_description: string };
    };

/**
 * Subject-bound sessions. The app that starts an agent (a contact centre, a
 * CRM, a customer's own portal) holds a short-lived token from its identity
 * provider naming the customer in context. It gives the gateway that token,
 * and the gateway pins the subject for the session:
 *
 * - by RFC 8693 token exchange: `POST /_agentsafe/v1/sessions` returns an
 *   opaque session token, which the agent presents in `AgentSafe-Session`;
 *   the gateway keeps only the token's digest, beside the subject;
 * - or per request, the provider's token itself in `AgentSafe-Subject-Token`.
 *
 * Either way the subject comes from the provider's signature and nothing the
 * agent sends can change it: the session token maps to a subject held here,
 * and the provider's token is verified on every request. Both headers end at
 * the gateway. A session lasts as long as this gateway process: it is held in
 * memory, so behind several replicas present the provider's token per
 * request, or keep a caller on one replica.
 */
export class SubjectSessions {
  private readonly sessions = new Map<string, SubjectSession>();
  /**
   * The session each subject token was last exchanged for, by the token's
   * digest: exchanging a token again replaces its session rather than add
   * one, so one token cannot fill the gateway's sessions.
   */
  private readonly byToken = new Map<string, string>();

  public constructor(
    private readonly verifier: SubjectTokenVerifier,
    private readonly options: {
      readonly ttlSeconds: number;
      readonly clock: () => number;
      readonly maxSessions?: number;
    },
  ) {}

  /** The sessions held now, expired ones dropped first. */
  public get size(): number {
    this.expire();
    return this.sessions.size;
  }

  /**
   * RFC 8693 token exchange: a subject token in, a session token out. The
   * request is the form the RFC defines; an actor token (delegation) is not
   * accepted, and the only token issued is this gateway's session token. A
   * token that does not verify is `invalid_request`, as the RFC says, with
   * the stable code as its description and nothing from the token.
   */
  public async exchange(form: URLSearchParams): Promise<ExchangeAnswer> {
    const refuse = (error: string, description: string): ExchangeAnswer => ({
      status: 400,
      body: { error, error_description: description },
    });
    const single = (name: string): string | null => {
      const values = form.getAll(name);
      return values.length === 1 ? (values[0] ?? null) : null;
    };
    const grantType = single("grant_type");
    if (grantType !== TOKEN_EXCHANGE_GRANT) {
      return refuse("unsupported_grant_type", "TOKEN_EXCHANGE_ONLY");
    }
    const token = single("subject_token");
    const tokenType = single("subject_token_type");
    if (token === null || token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
      return refuse("invalid_request", "SUBJECT_TOKEN_MISSING");
    }
    if (tokenType === null || !JWT_TOKEN_TYPES.has(tokenType)) {
      return refuse("invalid_request", "SUBJECT_TOKEN_TYPE_UNSUPPORTED");
    }
    const requested = form.getAll("requested_token_type");
    if (requested.length > 1 || (requested.length === 1 && requested[0] !== ISSUED_TOKEN_TYPE)) {
      return refuse("invalid_request", "REQUESTED_TOKEN_TYPE_UNSUPPORTED");
    }
    if (form.has("actor_token") || form.has("actor_token_type")) {
      return refuse("invalid_request", "ACTOR_TOKEN_UNSUPPORTED");
    }
    let verified: VerifiedSubject;
    try {
      verified = await this.verifier.verify(token);
    } catch (error) {
      return refuse("invalid_request", error instanceof JwtError ? error.code : "JWT_INVALID");
    }
    this.expire();
    const tokenDigest = SubjectSessions.digest(token);
    const previous = this.byToken.get(tokenDigest);
    if (previous !== undefined) this.sessions.delete(previous);
    if (this.sessions.size >= (this.options.maxSessions ?? MAX_SESSIONS)) {
      return {
        status: 503,
        body: { error: "temporarily_unavailable", error_description: "SESSION_CAPACITY_EXCEEDED" },
      };
    }
    const now = this.options.clock();
    const expiresAt = Math.min(now + this.options.ttlSeconds * 1_000, verified.expiresAt);
    const sessionToken = randomBytes(32).toString("base64url");
    const digest = SubjectSessions.digest(sessionToken);
    const session: SubjectSession = {
      subject: verified.subject,
      ...SubjectSessions.actorsOf(verified),
      ...(verified.task === undefined ? {} : { task: verified.task }),
      expiresAt,
      id: `sha256:${digest.slice(0, 12)}`,
    };
    this.sessions.set(digest, session);
    this.byToken.set(tokenDigest, digest);
    return {
      status: 200,
      body: {
        access_token: sessionToken,
        issued_token_type: ISSUED_TOKEN_TYPE,
        token_type: "N_A",
        expires_in: Math.max(Math.floor((expiresAt - now) / 1_000), 0),
      },
      session,
    };
  }

  /**
   * The session a request presents: null when it presents none, the session
   * when it stands, and the refusal otherwise. A request may present one of
   * the two headers, never both, since two would be two answers to whose
   * session it is.
   */
  public async resolve(
    headers: Readonly<Record<string, string>>,
  ): Promise<SubjectSession | SessionRefusal | null> {
    const sessionToken = headers[SESSION_HEADER];
    const subjectToken = headers[SUBJECT_TOKEN_HEADER];
    if (sessionToken !== undefined && subjectToken !== undefined) return "SUBJECT_TOKEN_AMBIGUOUS";
    if (sessionToken !== undefined) {
      const digest = SubjectSessions.digest(sessionToken.trim());
      const session = this.sessions.get(digest);
      if (session === undefined) return "SUBJECT_SESSION_INVALID";
      if (session.expiresAt <= this.options.clock()) {
        this.sessions.delete(digest);
        return "SUBJECT_SESSION_INVALID";
      }
      return session;
    }
    if (subjectToken === undefined) return null;
    const token = subjectToken.trim();
    if (token.length === 0 || token.length > MAX_TOKEN_LENGTH) return "SUBJECT_TOKEN_INVALID";
    try {
      const verified = await this.verifier.verify(token);
      if (verified.expiresAt <= this.options.clock()) return "SUBJECT_TOKEN_INVALID";
      return {
        subject: verified.subject,
        ...SubjectSessions.actorsOf(verified),
        ...(verified.task === undefined ? {} : { task: verified.task }),
        expiresAt: verified.expiresAt,
        id: `sha256:${SubjectSessions.digest(token).slice(0, 12)}`,
      };
    } catch {
      return "SUBJECT_TOKEN_INVALID";
    }
  }

  /** Who acts for the subject, as a session holds it: both fields, or neither. */
  private static actorsOf(verified: VerifiedSubject): Pick<SubjectSession, "actor" | "actorChain"> {
    return verified.actor === undefined || verified.actorChain === undefined
      ? {}
      : { actor: verified.actor, actorChain: verified.actorChain };
  }

  private expire(): void {
    const now = this.options.clock();
    for (const [digest, session] of this.sessions) {
      if (session.expiresAt <= now) this.sessions.delete(digest);
    }
    for (const [token, digest] of this.byToken) {
      if (!this.sessions.has(digest)) this.byToken.delete(token);
    }
  }

  private static digest(token: string): string {
    return createHash("sha256").update(token, "utf8").digest("hex");
  }
}
