import { createHash, createPrivateKey, randomUUID } from "node:crypto";
import { decodeJwt, importPKCS8, SignJWT } from "jose";
import { z } from "zod";
import type { FetchLike } from "../handlers/HandlerRegistration.js";
import type { SecretHandle } from "../secrets/SecretHandle.js";
import { CredentialError } from "./CredentialError.js";
import { CLIENT_ASSERTION_TYPE } from "./PrivateKeyJwtCredential.js";

export const TOKEN_GRANTS = ["client_credentials", "token_exchange", "on_behalf_of"] as const;
export const CLIENT_AUTH_METHODS = [
  "private_key_jwt",
  "client_secret_basic",
  "client_secret_post",
] as const;
export const ASSERTION_ALGORITHMS = ["ES256", "PS256", "RS256"] as const;

/** Where a token is asked for, how the gateway proves itself there, and what it asks for. */
export interface OAuthTokenConfig {
  readonly tokenUrl: string;
  readonly grant: (typeof TOKEN_GRANTS)[number];
  readonly clientId: string;
  readonly clientAuth: (typeof CLIENT_AUTH_METHODS)[number];
  /** The PKCS #8 private key, or the client secret: an absolute path, opened as a secret. */
  readonly keyFile: string;
  readonly keyId: string | null;
  readonly algorithm: (typeof ASSERTION_ALGORITHMS)[number];
  /** The `x5t#S256` of the client's certificate, for a provider that finds the key by it. */
  readonly certificateThumbprint: string | null;
  /** The assertion's audience; the token endpoint when null. */
  readonly assertionAudience: string | null;
  readonly scope: string | null;
  readonly resource: string | null;
  readonly audience: string | null;
}

export const TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
/** Microsoft Entra's on-behalf-of flow: RFC 7523's grant with a parameter of its own. */
export const JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
const ASSERTION_LIFETIME_SECONDS = 60;
const REFRESH_MARGIN_MS = 30_000;
/** The most exchanged tokens held at once; the oldest goes first, and is minted again if needed. */
const MAX_TOKENS = 1_000;
/** The least time between two requests for one token: after a failure, or a token the upstream refused. */
const MIN_INTERVAL_MS = 5_000;
const MAX_RESPONSE_CHARS = 64 * 1024;

const TokenResponseSchema = z.object({
  access_token: z
    .string()
    .min(1)
    .max(8_000)
    .regex(/^[\x21-\x7e]+$/),
  token_type: z.string().min(1).max(32),
  expires_in: z.coerce.number().positive().optional(),
});

interface Minted {
  readonly token: string;
  readonly mintedAt: number;
  /** When to mint another, in epoch milliseconds. */
  readonly staleAt: number;
}

/**
 * The upstream's access token, minted when a request is about to be sent
 * (ADR 0018): as the gateway itself, or in exchange for the agent's own
 * token. One request to the token endpoint at a time for each token, and
 * nothing written anywhere. A token that cannot be had is an error with a
 * code, never a request without one.
 */
export class OAuthTokenSource {
  private readonly minted = new Map<string, Minted>();
  private readonly pending = new Map<string, Promise<string>>();
  private readonly failed = new Map<
    string,
    { readonly error: CredentialError; readonly until: number }
  >();

  public constructor(
    private readonly config: OAuthTokenConfig,
    private readonly key: () => SecretHandle,
    private readonly fetchImpl: FetchLike,
    private readonly clock: () => number,
    private readonly timeoutMs: number,
    private readonly release: () => void = () => undefined,
  ) {}

  /** Proves the key can be used, so a gateway does not start with one that cannot. */
  public async check(): Promise<void> {
    await this.authenticate(new URLSearchParams());
  }

  /** Whether a replacement for the key is one this can sign with, so a broken file does not displace a working key. */
  public static accepts(
    config: Pick<OAuthTokenConfig, "clientAuth" | "algorithm">,
    value: Buffer,
  ): boolean {
    if (config.clientAuth !== "private_key_jwt") return true;
    const pem = value.toString("utf8");
    if (!pem.startsWith("-----BEGIN PRIVATE KEY-----")) return false;
    try {
      const { asymmetricKeyType, asymmetricKeyDetails } = createPrivateKey(pem);
      return config.algorithm === "ES256"
        ? asymmetricKeyDetails?.namedCurve === "prime256v1"
        : asymmetricKeyType === "rsa" && (asymmetricKeyDetails?.modulusLength ?? 0) >= 2_048;
    } catch {
      return false;
    }
  }

  public get exchanges(): boolean {
    return this.config.grant !== "client_credentials";
  }

  /** The token for a request: `agentToken` is what is exchanged, and is not used otherwise. */
  public async token(agentToken: string | null): Promise<string> {
    if (this.exchanges && agentToken === null) {
      throw new CredentialError("UPSTREAM_TOKEN_NEEDS_AGENT");
    }
    // Entra exchanges a person's token alone: another is not shown to it. The
    // gateway verified this token when it admitted the request.
    if (this.config.grant === "on_behalf_of" && decodeJwt(agentToken ?? "")["idtyp"] !== "user") {
      throw new CredentialError("UPSTREAM_TOKEN_NEEDS_PERSON");
    }
    const subject = this.exchanges ? agentToken : null;
    const slot = subject === null ? "" : createHash("sha256").update(subject).digest("base64url");
    const held = this.minted.get(slot);
    if (held !== undefined && this.clock() < held.staleAt) return held.token;
    // A token server that just refused is not asked again by every request.
    const failure = this.failed.get(slot);
    if (failure !== undefined) {
      if (this.clock() < failure.until) throw failure.error;
      this.failed.delete(slot);
    }
    let pending = this.pending.get(slot);
    if (pending === undefined) {
      pending = this.mint(slot, subject)
        .catch((error: unknown) => {
          if (error instanceof CredentialError) this.remember(slot, error);
          throw error;
        })
        .finally(() => this.pending.delete(slot));
      this.pending.set(slot, pending);
    }
    return await pending;
  }

  /** Whether this token is one held now and still good. */
  public holds(token: string): boolean {
    for (const held of this.minted.values()) {
      if (held.token === token) return this.clock() < held.staleAt;
    }
    return false;
  }

  /** The upstream refused this token: another is minted, though never sooner than the least interval. */
  public forget(token: string): void {
    for (const [slot, held] of this.minted) {
      if (held.token !== token) continue;
      const until = held.mintedAt + MIN_INTERVAL_MS;
      if (this.clock() >= until) this.minted.delete(slot);
      else this.minted.set(slot, { ...held, staleAt: Math.min(held.staleAt, until) });
    }
  }

  private remember(slot: string, error: CredentialError): void {
    const oldest = this.failed.size >= MAX_TOKENS ? this.failed.keys().next().value : undefined;
    if (oldest !== undefined) this.failed.delete(oldest);
    this.failed.set(slot, { error, until: this.clock() + MIN_INTERVAL_MS });
  }

  public close(): void {
    this.minted.clear();
    this.failed.clear();
    this.release();
  }

  private async mint(slot: string, subject: string | null): Promise<string> {
    const { config } = this;
    const form = new URLSearchParams(
      subject === null
        ? { grant_type: "client_credentials" }
        : config.grant === "on_behalf_of"
          ? {
              grant_type: JWT_BEARER_GRANT_TYPE,
              assertion: subject,
              requested_token_use: "on_behalf_of",
            }
          : {
              grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
              subject_token: subject,
              subject_token_type: ACCESS_TOKEN_TYPE,
              requested_token_type: ACCESS_TOKEN_TYPE,
            },
    );
    for (const name of ["scope", "resource", "audience"] as const) {
      const value = config[name];
      if (value !== null) form.set(name, value);
    }
    const authorization = await this.authenticate(form);
    // The server counts the token's life from when it issued it, which is no earlier than this.
    const asked = this.clock();
    let response: Response;
    let text: string;
    try {
      response = await this.fetchImpl(config.tokenUrl, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
          ...(authorization === null ? {} : { authorization }),
        },
        body: form.toString(),
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      text = await response.text();
    } catch {
      throw new CredentialError("UPSTREAM_TOKEN_UNREACHABLE");
    }
    if (response.status !== 200) throw new CredentialError("UPSTREAM_TOKEN_REFUSED");
    const parsed = OAuthTokenSource.parse(text);
    if (parsed === null) throw new CredentialError("UPSTREAM_TOKEN_INVALID");
    const now = this.clock();
    const lifetime = parsed.expires_in === undefined ? null : parsed.expires_in * 1_000;
    // An answer slower than the token's life brings one that has run out: it is never sent.
    if (lifetime !== null && now >= asked + lifetime) {
      throw new CredentialError("UPSTREAM_TOKEN_INVALID");
    }
    // One whose lifetime the server does not name is used only for the least interval.
    const staleAt =
      lifetime === null
        ? now + MIN_INTERVAL_MS
        : asked + lifetime - Math.min(REFRESH_MARGIN_MS, lifetime / 2);
    this.minted.delete(slot);
    const oldest = this.minted.size >= MAX_TOKENS ? this.minted.keys().next().value : undefined;
    if (oldest !== undefined) this.minted.delete(oldest);
    this.minted.set(slot, { token: parsed.access_token, mintedAt: now, staleAt });
    return parsed.access_token;
  }

  /** Proves the gateway to the token endpoint, in the form or in the header it returns. */
  private async authenticate(form: URLSearchParams): Promise<string | null> {
    const { config } = this;
    if (config.clientAuth === "private_key_jwt") {
      form.set("client_id", config.clientId);
      form.set("client_assertion_type", CLIENT_ASSERTION_TYPE);
      try {
        form.set("client_assertion", await this.assertion());
      } catch {
        throw new CredentialError("UPSTREAM_TOKEN_KEY_INVALID");
      }
      return null;
    }
    const secret = this.key().use((value) => value.toString("utf8"));
    if (config.clientAuth === "client_secret_post") {
      form.set("client_id", config.clientId);
      form.set("client_secret", secret);
      return null;
    }
    // RFC 6749 §2.3.1: each half is form-encoded before the two are joined.
    const encoded = [config.clientId, secret].map((part) =>
      new URLSearchParams({ v: part }).toString().slice(2),
    );
    return `Basic ${Buffer.from(encoded.join(":"), "utf8").toString("base64")}`;
  }

  private async assertion(): Promise<string> {
    const { config } = this;
    const now = Math.floor(this.clock() / 1_000);
    return await this.key().use(async (pem) =>
      new SignJWT({})
        .setProtectedHeader({
          alg: config.algorithm,
          ...(config.keyId === null ? {} : { kid: config.keyId }),
          ...(config.certificateThumbprint === null
            ? {}
            : { "x5t#S256": config.certificateThumbprint }),
        })
        .setIssuer(config.clientId)
        .setSubject(config.clientId)
        .setAudience(config.assertionAudience ?? config.tokenUrl)
        .setJti(randomUUID())
        .setIssuedAt(now)
        .setExpirationTime(now + ASSERTION_LIFETIME_SECONDS)
        .sign(await importPKCS8(pem.toString("utf8"), config.algorithm)),
    );
  }

  private static parse(text: string): z.infer<typeof TokenResponseSchema> | null {
    if (text.length > MAX_RESPONSE_CHARS) return null;
    try {
      const parsed = TokenResponseSchema.parse(JSON.parse(text));
      return parsed.token_type.toLowerCase() === "bearer" ? parsed : null;
    } catch {
      return null;
    }
  }
}
