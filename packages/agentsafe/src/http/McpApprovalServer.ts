import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { LocalEscalation } from "../edge/LocalEscalation.js";

/** A listener `agentsafe approve` reaches: its port, and how to stop it. */
export interface ApprovalListener {
  readonly port: number;
  close(): void;
}

/** Starts a listener for `handle` on loopback; the port is the system's choice. */
export type ListenForApprovals = (
  handle: (request: IncomingMessage, response: ServerResponse) => void,
) => Promise<ApprovalListener>;

/** `node:http` on 127.0.0.1, on a port the system picks. */
export const listenOnLoopback: ListenForApprovals = async (handle) =>
  await new Promise((resolve, reject) => {
    const server = createServer(handle);
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      // A listening TCP server always has an address object.
      const port = (address as { port: number }).port;
      server.unref();
      resolve({ port, close: () => server.close() });
    });
  });

const ROUTE = /^\/_agentsafe\/v1\/escalations\/([0-9a-f-]{36})\/(approve|deny)$/;
const APPROVER = /^[\w .@+-]{1,128}$/;
const MAX_BODY_BYTES = 1024;

/** Whether a peer is this machine: 127.0.0.0/8 or `::1`, as IPv4 or mapped into IPv6. */
function fromLoopback(address: string | undefined): boolean {
  if (address === undefined) return false;
  const v4 = address.startsWith("::ffff:") ? address.slice(7) : address;
  return address === "::1" || /^127(?:\.\d{1,3}){3}$/.test(v4);
}

function send(
  response: ServerResponse,
  status: number,
  body: Record<string, unknown>,
  headers: Record<string, string> = {},
): void {
  response.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...headers,
  });
  response.end(`${JSON.stringify(body)}\n`);
}

function refuse(response: ServerResponse, status: number, code: string): void {
  send(response, status, { state: "ERROR", verdict: null, reason_codes: [code] });
}

/**
 * The route `agentsafe approve` and `deny` ask, for `agentsafe mcp` on your
 * own policy: the gateway's route and answers, from a loopback peer only,
 * with the token this process wrote to a file its user alone can read.
 */
function approvalHandler(
  escalation: LocalEscalation,
  token: () => string | null,
): (request: IncomingMessage, response: ServerResponse) => void {
  return (request, response) => {
    const current = token();
    if (current === null) {
      refuse(response, 503, "LOCAL_APPROVAL_STARTING");
      return;
    }
    const expected = createHash("sha256").update(`Bearer ${current}`, "utf8").digest();
    const route = ROUTE.exec(request.url ?? "");
    if (request.method !== "POST" || route === null) {
      refuse(response, 404, "NOT_FOUND");
      return;
    }
    if (!fromLoopback(request.socket.remoteAddress)) {
      refuse(response, 403, "LOCAL_APPROVAL_NOT_LOCAL");
      return;
    }
    const presented = createHash("sha256")
      .update(request.headers.authorization ?? "", "utf8")
      .digest();
    if (!timingSafeEqual(presented, expected)) {
      response.setHeader("www-authenticate", "Bearer");
      refuse(response, 401, "LOCAL_APPROVAL_TOKEN_INVALID");
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size <= MAX_BODY_BYTES) chunks.push(chunk);
    });
    request.on("end", () => {
      if (size > MAX_BODY_BYTES) {
        refuse(response, 413, "BODY_TOO_LARGE");
        return;
      }
      let approver: unknown;
      try {
        approver = (JSON.parse(Buffer.concat(chunks).toString("utf8")) as { approver?: unknown })
          .approver;
      } catch {
        approver = undefined;
      }
      if (typeof approver !== "string" || !APPROVER.test(approver)) {
        refuse(response, 400, "LOCAL_APPROVER_INVALID");
        return;
      }
      const [, holdId, action] = route as unknown as [string, string, string];
      const outcome = escalation.answer(
        holdId,
        action === "approve" ? "APPROVE" : "DENY",
        approver,
      );
      send(response, outcome.status, outcome.body, {
        "agentsafe-state": outcome.state,
        "agentsafe-execution": outcome.execution,
      });
    });
  };
}

/** The approval channel's file: written once the port is known, removed on close. */
export interface ApprovalChannelFile {
  readonly token: string;
  close(): void;
}

/**
 * Serves `agentsafe approve` and `deny` for `agentsafe mcp`: a loopback
 * listener, then the channel file naming its port and a new token. Until the
 * file is written, the listener answers nothing but "starting".
 */
export async function serveLocalApprovals(
  escalation: LocalEscalation,
  openChannel: (port: number) => ApprovalChannelFile,
  listen: ListenForApprovals = listenOnLoopback,
): Promise<{ close(): void }> {
  let token: string | null = null;
  const listener = await listen(approvalHandler(escalation, () => token));
  let channel: ApprovalChannelFile;
  try {
    channel = openChannel(listener.port);
  } catch (error) {
    listener.close();
    throw error;
  }
  token = channel.token;
  return {
    close: () => {
      channel.close();
      listener.close();
    },
  };
}
