import { CredentialError } from "../credential/CredentialError.js";
import type { OAuthTokenSource } from "../credential/OAuthTokenSource.js";
import { AGENT_TOKEN_HEADER } from "../identity/AgentIdentity.js";
import type { FetchLike } from "../handlers/HandlerRegistration.js";
import {
  GATEWAY_TOKEN_HEADER,
  SESSION_HEADER,
  SUBJECT_TOKEN_HEADER,
  TENANT_KEY_HEADER,
} from "./GatewayConfig.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";

/** What came back from the upstream: the status, the headers a client may see, the bytes. */
export interface UpstreamResult {
  readonly status: number;
  readonly headers: readonly (readonly [string, string])[];
  readonly body: Buffer;
}

/** Thrown when the upstream's response body is longer than the gateway relays. */
export class UpstreamResponseTooLarge extends Error {
  public constructor() {
    super("UPSTREAM_RESPONSE_TOO_LARGE");
    this.name = "UpstreamResponseTooLarge";
  }
}

/** The whole response, or a refusal once it passes the bound. */
export async function readBoundedResponse(response: Response, maxBytes: number): Promise<Buffer> {
  if (response.body === null) return Buffer.alloc(0);
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = response.body.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) throw new UpstreamResponseTooLarge();
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
    if (size > maxBytes) await response.body.cancel().catch(() => undefined);
  }
  return Buffer.concat(chunks);
}

/** Headers that describe one hop and are never carried to the next. */
const HOP_BY_HOP: ReadonlySet<string> = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);
/** Request headers the gateway sets itself, so a client's value never stands in for them. */
const REQUEST_OWNED: ReadonlySet<string> = new Set([
  "host",
  "content-length",
  "expect",
  "accept-encoding",
  "x-forwarded-proto",
  "x-forwarded-host",
]);
/**
 * The gateway's own credentials: those a client presents to it, which end at
 * the gateway, and the token only the gateway presents to the upstream.
 */
const GATEWAY_CREDENTIALS: ReadonlySet<string> = new Set([
  TENANT_KEY_HEADER,
  SESSION_HEADER,
  SUBJECT_TOKEN_HEADER,
  AGENT_TOKEN_HEADER,
  GATEWAY_TOKEN_HEADER,
]);
/** Response headers the relay recomputes, because it relays decoded bytes of a known length. */
const RESPONSE_OWNED: ReadonlySet<string> = new Set(["content-length", "content-encoding"]);
const BODYLESS_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD"]);
/** The headers the gateway sends the upstream about the authorization; a caller may not set them. */
const EVIDENCE_HEADER_PREFIX = "x-agent-safe-";
/** The headers the gateway sends the caller about the decision; an upstream may not set them. */
const RELAY_HEADER_PREFIX = "agentsafe-";

export interface UpstreamOptions {
  readonly url: string;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly fetch: FetchLike;
  /** Releases what the transport holds open, such as a guarded egress's sockets. */
  readonly close?: () => void;
  /** Relay every cookie host-only, whatever `Domain` the upstream named (a hosted gateway). */
  readonly hostOnlyCookies?: boolean;
  /** Relay every response under a sandboxing content security policy (a hosted gateway). */
  readonly sandboxed?: boolean;
  /**
   * Mints the access token each request is sent with, in `Authorization`, in
   * place of the caller's (ADR 0018); never beside `credential`.
   */
  readonly tokens?: OAuthTokenSource;
  /**
   * The credential the gateway presents in place of its caller: the header,
   * lower-case, and its value, read at each request so a rotation applies at
   * once. A caller's own value of that header is never forwarded.
   */
  readonly credential?: { readonly header: string; readonly value: () => string };
  /**
   * The gateway's own token, sent as `agentsafe-gateway-token` so the
   * upstream can tell the request came through this gateway; read at each
   * request, like the credential. A caller's value of it is never forwarded,
   * with or without one.
   */
  readonly gatewayToken?: () => string;
}

/**
 * The policy a hosted gateway adds to every relayed response. A browser
 * renders the response as a unique, opaque origin: no script runs, so a page
 * one tenant's upstream serves cannot set a cookie for the shared domain
 * from script (which no `Set-Cookie` rewrite would see), and nothing it
 * renders is same-origin with its own host. It is added beside any policy the
 * upstream sent, and a browser enforces every policy it is given, so the
 * upstream's own can only narrow it further.
 */
export const SANDBOX_POLICY = "sandbox";

/**
 * A `Set-Cookie` value without its `Domain` attribute, so the client keeps
 * the cookie for the exact host it came from. Behind a hosted gateway every
 * tenant is a sibling host under one domain; a cookie one tenant's upstream
 * set for the parent would otherwise be sent to every other tenant. The
 * name and value are the first segment and are never touched, whatever they
 * contain.
 */
export function hostOnlyCookie(value: string): string {
  const [pair, ...attributes] = value.split(";");
  const kept = attributes.filter((attribute) => {
    const name = attribute.split("=", 1)[0]?.trim().toLowerCase();
    return name !== "domain";
  });
  return [pair, ...kept].join(";");
}

/**
 * The one way the gateway reaches the upstream. It rebuilds the request
 * from what it is given: the upstream origin from the configuration, the
 * path and query from the caller, the client's headers minus the ones that
 * belong to a hop, the body bytes verbatim. Redirects are relayed, never
 * followed, so the client, and not this process, decides where to go next.
 */
export class Upstream {
  private readonly origin: URL;

  public constructor(private readonly options: UpstreamOptions) {
    this.origin = new URL(options.url);
  }

  public get url(): string {
    return this.options.url;
  }

  public get timeoutMs(): number {
    return this.options.timeoutMs;
  }

  /** Whether a value can be sent as one header: visible characters, spaces and tabs, nothing else. */
  public static isHeaderValue(value: string): boolean {
    return value.length > 0 && value.length <= 8192 && /^[\t\x20-\x7e]+$/.test(value);
  }

  /** The upstream URL for a path and query, under the configured base path. */
  public target(path: string, search: string): string {
    const base = this.origin.pathname.replace(/\/$/, "");
    return `${this.origin.origin}${base}${path}${search}`;
  }

  /** The headers the upstream receives for a client's request, plus what the gateway adds. */
  public headersFor(
    request: InterceptedRequest,
    extra: Readonly<Record<string, string>> = {},
    token: string | null = null,
  ): Record<string, string> {
    const connectionNamed = new Set(
      (request.headers["connection"] ?? "")
        .split(",")
        .map((name) => name.trim().toLowerCase())
        .filter((name) => name !== ""),
    );
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(request.headers)) {
      // The evidence headers are the gateway's own statement to the upstream;
      // a caller's spelling of one is dropped so it can never be mistaken for it.
      if (
        HOP_BY_HOP.has(name) ||
        REQUEST_OWNED.has(name) ||
        GATEWAY_CREDENTIALS.has(name) ||
        name === this.options.credential?.header ||
        (name === "authorization" && this.options.tokens !== undefined) ||
        connectionNamed.has(name) ||
        name.startsWith(EVIDENCE_HEADER_PREFIX)
      ) {
        continue;
      }
      headers[name] = value;
    }
    const forwardedFor = request.headers["x-forwarded-for"];
    if (request.remoteAddress !== null) {
      headers["x-forwarded-for"] =
        forwardedFor === undefined
          ? request.remoteAddress
          : `${forwardedFor}, ${request.remoteAddress}`;
    }
    headers["x-forwarded-proto"] = request.encrypted ? "https" : "http";
    if (request.headers["host"] !== undefined)
      headers["x-forwarded-host"] = request.headers["host"];
    // Identity between the gateway and the upstream: the bytes relayed are
    // the bytes received, and no header describes an encoding they lack.
    headers["accept-encoding"] = "identity";
    for (const [name, value] of Object.entries(extra)) headers[name.toLowerCase()] = value;
    // Last, so nothing the caller or the gateway added stands in for it.
    return this.identified(headers, token);
  }

  /**
   * The headers of a read the gateway makes on its own behalf, of the target
   * a write names: none of any caller's, only what the gateway presents as
   * itself, its upstream credential and its gateway token, when it holds them.
   */
  public ownHeaders(token: string | null = null): Record<string, string> {
    return this.identified({ accept: "application/json", "accept-encoding": "identity" }, token);
  }

  /**
   * The access token for one request, minted or still fresh; null when the
   * gateway mints none. `agentToken` is what is exchanged for it, where that
   * is the grant. Asked before a request is built, never while it is sent.
   */
  public async token(agentToken: string | null): Promise<string | null> {
    return this.options.tokens === undefined ? null : await this.options.tokens.token(agentToken);
  }

  /** The headers, with the gateway's credential and token set over whatever they held. */
  private identified(
    headers: Record<string, string>,
    token: string | null,
  ): Record<string, string> {
    if (this.options.tokens !== undefined) {
      // A request built without asking for its token is never sent without one.
      if (token === null) throw new CredentialError("UPSTREAM_TOKEN_MISSING");
      headers["authorization"] = `Bearer ${token}`;
    }
    const credential = this.options.credential;
    if (credential !== undefined) {
      const value = credential.value();
      if (!Upstream.isHeaderValue(value)) throw new Error("UPSTREAM_CREDENTIAL_INVALID");
      headers[credential.header] = value;
    }
    if (this.options.gatewayToken !== undefined) {
      const token = this.options.gatewayToken();
      if (!Upstream.isHeaderValue(token)) throw new Error("UPSTREAM_GATEWAY_TOKEN_INVALID");
      headers[GATEWAY_TOKEN_HEADER] = token;
    }
    return headers;
  }

  /**
   * Sends one request and reads the whole answer, bounded. A transport
   * failure throws; the caller decides what a failure after dispatch means.
   */
  public async send(
    method: string,
    path: string,
    search: string,
    headers: Readonly<Record<string, string>>,
    body: Buffer,
    signal: AbortSignal,
  ): Promise<UpstreamResult> {
    const response = await this.options.fetch(this.target(path, search), {
      method,
      headers,
      ...(BODYLESS_METHODS.has(method) || body.length === 0 ? {} : { body: new Uint8Array(body) }),
      redirect: "manual",
      signal,
    });
    if (response.status === 401 && this.options.tokens !== undefined) {
      this.options.tokens.forget((headers["authorization"] ?? "").slice("Bearer ".length));
    }
    const relayed: (readonly [string, string])[] = [];
    for (const [name, value] of response.headers) {
      // Likewise on the way back: what the caller reads under `agentsafe-` is
      // the gateway's, never the upstream's.
      if (
        HOP_BY_HOP.has(name) ||
        RESPONSE_OWNED.has(name) ||
        name === "set-cookie" ||
        name.startsWith(RELAY_HEADER_PREFIX)
      ) {
        continue;
      }
      relayed.push([name, value]);
    }
    for (const cookie of response.headers.getSetCookie()) {
      relayed.push([
        "set-cookie",
        this.options.hostOnlyCookies === true ? hostOnlyCookie(cookie) : cookie,
      ]);
    }
    if (this.options.sandboxed === true) relayed.push(["content-security-policy", SANDBOX_POLICY]);
    return {
      status: response.status,
      headers: relayed,
      body: await readBoundedResponse(response, this.options.maxResponseBytes),
    };
  }

  public close(): void {
    this.options.tokens?.close();
    this.options.close?.();
  }

  /** The signal for one send: the configured ceiling, or a tighter budget the caller holds. */
  public signal(budgetMs: number = this.options.timeoutMs): AbortSignal {
    return AbortSignal.timeout(Math.max(Math.min(budgetMs, this.options.timeoutMs), 1));
  }
}
