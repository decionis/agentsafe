import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { AuthorityAnswer, AuthorityService } from "../authority/AuthorityService.js";

/** The largest request body this process reads, in bytes. */
export const MAX_AUTHORITY_BODY_BYTES = 256 * 1024;

export interface AuthorityHttpServerOptions {
  /** Whether the bearer a caller presents is the API key, compared in constant time and read per request so a rotated key holds at once. */
  readonly keyMatches: (presented: Buffer) => boolean;
  /** Whether the process can decide: false once the policy is gone. */
  readonly ready?: () => boolean;
  /** The approval channel's token for `agentsafe approve`; null when nothing can be held. */
  readonly approvalToken?: () => string | null;
}

const GRANT_RESOURCE = /^\/v1\/authority\/grants\/([^/]+)\/(claims|receipts)$/;
const ESCALATION = /^\/v1\/authority\/escalations\/([^/]+)$/;
const LOCAL_ANSWER = /^\/_agentsafe\/v1\/escalations\/([0-9a-f-]{36})\/(approve|deny)$/;
const LOCAL_APPROVER = /^[\w .@+-]{1,128}$/;

/**
 * The HTTP face of `agentsafe authority`: the bound-path routes under the
 * API key, and `/_agentsafe/healthz` and `/_agentsafe/readyz` without one.
 * Every answer is JSON; nothing a caller sent is echoed back.
 */
export class AuthorityHttpServer {
  private readonly server: Server;

  public constructor(
    private readonly service: AuthorityService,
    private readonly options: AuthorityHttpServerOptions,
  ) {
    this.server = createServer((req, res) => {
      void this.handle(req, res).catch(() => send(res, 500, { error: "INTERNAL_ERROR" }));
    });
    this.server.headersTimeout = 10_000;
    this.server.requestTimeout = 30_000;
  }

  public listen(port: number, host: string): Promise<AddressInfo> {
    return new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(port, host, () => {
        this.server.off("error", reject);
        resolve(this.server.address() as AddressInfo);
      });
    });
  }

  public close(): Promise<void> {
    return new Promise((resolve) => {
      this.server.close(() => resolve());
      this.server.closeIdleConnections();
    });
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const path = (req.url ?? "/").split("?")[0] ?? "/";
    if (path === "/_agentsafe/healthz") return send(res, 200, { status: "ok" });
    if (path === "/_agentsafe/readyz") {
      const ready = this.options.ready?.() ?? true;
      return send(res, ready ? 200 : 503, { status: ready ? "ready" : "unavailable" });
    }
    const local = LOCAL_ANSWER.exec(path);
    if (local !== null) {
      if (req.method !== "POST") return send(res, 405, { error: "METHOD_NOT_ALLOWED" });
      return await this.answerLocally(req, res, local[1] ?? "", local[2] === "approve");
    }
    const presented = req.headers.authorization;
    if (presented === undefined) {
      return send(res, 401, { error: "UNAUTHORIZED", message: "Missing API key" });
    }
    if (!this.authorized(presented)) {
      return send(res, 401, { error: "UNAUTHORIZED", message: "Invalid API key" });
    }
    const escalation = ESCALATION.exec(path);
    if (escalation !== null) {
      if (req.method !== "GET") return send(res, 405, { error: "METHOD_NOT_ALLOWED" });
      const answer = await this.service.escalation(decodeSegment(escalation[1] ?? ""));
      return send(res, answer.status, answer.body);
    }
    const resource = GRANT_RESOURCE.exec(path);
    const route =
      resource !== null
        ? resource[2] === "claims"
          ? "claim"
          : "receipt"
        : path === "/v1/authority/grants" || path === "/v1/authority/enforce-and-bind"
          ? "grant"
          : path === "/v1/execution/claim-token"
            ? "claim"
            : path === "/v1/execution/finalize-token"
              ? "receipt"
              : path === "/v1/protocol/evaluate-decision"
                ? "evaluate"
                : null;
    if (route === null) return send(res, 404, { error: "NOT_FOUND" });
    if (req.method !== "POST") return send(res, 405, { error: "METHOD_NOT_ALLOWED" });
    const type = (req.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase();
    if (type !== "application/json") return send(res, 415, { error: "UNSUPPORTED_MEDIA_TYPE" });
    const raw = await readBody(req, MAX_AUTHORITY_BODY_BYTES);
    if (raw === null) return send(res, 413, { error: "PAYLOAD_TOO_LARGE" });
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      return send(res, 400, { error: "BAD_REQUEST", message: "Invalid request body" });
    }
    const grantId = resource === null ? null : decodeSegment(resource[1] ?? "");
    const header = req.headers["idempotency-key"];
    const idempotencyKey = typeof header === "string" ? header : null;
    let answer: AuthorityAnswer;
    switch (route) {
      case "grant":
        answer = await this.service.grant(body, idempotencyKey);
        break;
      case "claim":
        answer = await this.service.claim(body, grantId);
        break;
      case "receipt":
        answer = await this.service.receipt(body, grantId);
        break;
      case "evaluate":
        answer = await this.service.evaluate(body, idempotencyKey);
        break;
    }
    send(res, answer.status, answer.body);
  }

  /**
   * `agentsafe approve` and `deny`: an operator on this machine answering a
   * held escalation. Only from a loopback peer, and only with the token this
   * process wrote to a file its user alone can read, as on the gateway.
   */
  private async answerLocally(
    req: IncomingMessage,
    res: ServerResponse,
    escalationId: string,
    approve: boolean,
  ): Promise<void> {
    const refuse = (status: number, code: string, headers: Record<string, string> = {}): void =>
      send(res, status, { reason_codes: [code] }, headers);
    const token = this.options.approvalToken?.() ?? null;
    if (token === null) return refuse(409, "LOCAL_APPROVAL_REFUSED");
    if (!fromLoopback(req.socket.remoteAddress)) return refuse(403, "LOCAL_APPROVAL_NOT_LOCAL");
    if (!sameDigest(req.headers.authorization ?? "", `Bearer ${token}`)) {
      return refuse(401, "LOCAL_APPROVAL_TOKEN_INVALID", { "www-authenticate": "Bearer" });
    }
    const raw = await readBody(req, 1024);
    let approver: unknown;
    try {
      approver = (JSON.parse(raw ?? "") as { approver?: unknown }).approver;
    } catch {
      approver = undefined;
    }
    if (typeof approver !== "string" || !LOCAL_APPROVER.test(approver)) {
      return refuse(400, "LOCAL_APPROVER_INVALID");
    }
    const answer = await this.service.answer(escalationId, approve ? "APPROVE" : "DENY", approver);
    send(res, answer.status, answer.body, answer.headers);
  }

  /** A well-formed bearer the key accepts. */
  private authorized(header: string): boolean {
    const presented = /^Bearer ([\x21-\x7e]{1,4096})$/.exec(header)?.[1];
    return presented !== undefined && this.options.keyMatches(Buffer.from(presented, "utf8"));
  }
}

/** Whether a peer is this machine: 127.0.0.0/8 or `::1`, as IPv4 or mapped into IPv6. */
function fromLoopback(address: string | undefined): boolean {
  if (address === undefined) return false;
  const v4 = address.startsWith("::ffff:") ? address.slice(7) : address;
  return address === "::1" || /^127(?:\.\d{1,3}){3}$/.test(v4);
}

/** Equality of two values of any length, in constant time, through their digests. */
function sameDigest(left: string, right: string): boolean {
  const digest = (value: string): Buffer => createHash("sha256").update(value, "utf8").digest();
  return timingSafeEqual(digest(left), digest(right));
}

function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function send(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): void {
  if (res.headersSent) return;
  const raw = JSON.stringify(body);
  res.writeHead(status, {
    ...headers,
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(raw, "utf8")),
    "cache-control": "no-store",
  });
  res.end(raw);
}

/** The body as text, or null once it passes the limit. */
function readBody(req: IncomingMessage, limit: number): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on("data", (chunk: Buffer) => {
      if (over) return;
      size += chunk.length;
      if (size > limit) {
        over = true;
        chunks.length = 0;
        resolve(null);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!over) resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", reject);
  });
}
