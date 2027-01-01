import { AGENT_TOKEN_HEADER } from "../identity/AgentIdentity.js";
import {
  GATEWAY_TOKEN_HEADER,
  SESSION_HEADER,
  SUBJECT_TOKEN_HEADER,
  TENANT_KEY_HEADER,
  type GatewayConfig,
} from "./GatewayConfig.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";

/** What of a request the gateway keeps: everything but the credentials that end here. */
export class RequestCustody {
  public constructor(private readonly config: GatewayConfig) {}

  /**
   * The request as a hold keeps it: without the gateway's own credentials
   * (they end here, and the caller was admitted when it was held) or the
   * upstream credential, which the gateway sets again when it forwards.
   */
  public holdable(request: InterceptedRequest): InterceptedRequest {
    const dropped = new Set([
      TENANT_KEY_HEADER,
      SESSION_HEADER,
      SUBJECT_TOKEN_HEADER,
      AGENT_TOKEN_HEADER,
      GATEWAY_TOKEN_HEADER,
      ...(this.config.upstream.credential === null
        ? []
        : [this.config.upstream.credential.header.toLowerCase()]),
      ...(this.config.upstream.token === undefined ? [] : ["authorization"]),
    ]);
    return {
      ...request,
      headers: Object.fromEntries(
        Object.entries(request.headers).filter(([name]) => !dropped.has(name)),
      ),
    };
  }
}
