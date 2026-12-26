import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { AuthorityAnswer, AuthorityService } from "../authority/AuthorityService.js";

/** The largest request body this process reads, in bytes. */
export const MAX_AUTHORITY_BODY_BYTES = 256 * 1024;

export interface AuthorityHttpServerOptions {
  /** The SHA-256 of the API key a caller must present as `Authorization: Bearer`, read per request so a rotated key holds at once. */
  readonly keyDigest: () => Buffer;
  /** Whether the process can decide: false once the policy is gone. */
  readonly ready?: () => boolean;
}

const GRANT_RESOURCE = /^\/v1\/authority\/grants\/([^/]+)\/(claims|receipts)$/;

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
    const presented = req.headers.authorization;
    if (presented === undefined) {
      return send(res, 401, { error: "UNAUTHORIZED", message: "Missing API key" });
    }
    if (!this.authorized(presented)) {
      return send(res, 401, { error: "UNAUTHORIZED", message: "Invalid API key" });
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
              : null;
    if (route === null) return send(res, 404, { error: "NOT_FOUND" });
    if (req.method !== "POST") return send(res, 405, { error: "METHOD_NOT_ALLOWED" });
    const type = (req.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase();
    if (type !== "application/json") return send(res, 415, { error: "UNSUPPORTED_MEDIA_TYPE" });
    const raw = await readBody(req);
    if (raw === null) return send(res, 413, { error: "PAYLOAD_TOO_LARGE" });
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      return send(res, 400, { error: "BAD_REQUEST", message: "Invalid request body" });
    }
    const grantId = resource === null ? null : decodeSegment(resource[1] ?? "");
    let answer: AuthorityAnswer;
    switch (route) {
      case "grant": {
        const header = req.headers["idempotency-key"];
        answer = await this.service.grant(body, typeof header === "string" ? header : null);
        break;
      }
      case "claim":
        answer = await this.service.claim(body, grantId);
        break;
      case "receipt":
        answer = await this.service.receipt(body, grantId);
        break;
    }
    send(res, answer.status, answer.body);
  }

  /** A bearer whose digest equals the key's, compared in constant time. */
  private authorized(header: string): boolean {
    const presented = /^Bearer ([\x21-\x7e]{1,4096})$/.exec(header)?.[1];
    if (presented === undefined) return false;
    const digest = createHash("sha256").update(presented, "utf8").digest();
    const expected = this.options.keyDigest();
    return expected.length === digest.length && timingSafeEqual(expected, digest);
  }
}

function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function send(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) return;
  const raw = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(raw, "utf8")),
    "cache-control": "no-store",
  });
  res.end(raw);
}

/** The body as text, or null once it passes the limit. */
function readBody(req: IncomingMessage): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on("data", (chunk: Buffer) => {
      if (over) return;
      size += chunk.length;
      if (size > MAX_AUTHORITY_BODY_BYTES) {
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
