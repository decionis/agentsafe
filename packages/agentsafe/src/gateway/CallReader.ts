import {
  ApiProfiles,
  type ApiProfile,
  type ApiProfileMatch,
  type ApiRequest,
  type JsonObject,
  type JsonValue,
} from "@decionis/agent-safe-pipeline";
import type { GatewayConfig } from "./GatewayConfig.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { PlanQuery, RoutePlan, RouteTable } from "./RouteTable.js";

/**
 * How the gateway reads a call: the route its method, path and query name,
 * and what the gateway's API profile says about it.
 */
export class CallReader {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly routes: RouteTable,
  ) {}

  public plan(method: string, path: string, search: string = ""): RoutePlan {
    return this.routes.plan(method, path, CallReader.queryOf(search));
  }

  /** A query for planning only; a name the intent contract forbids is left out, and refused later. */
  private static queryOf(search: string): PlanQuery {
    const query: Record<string, string | string[]> = {};
    for (const [key, value] of new URLSearchParams(search)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
      const current = query[key];
      if (current === undefined) query[key] = value;
      else query[key] = Array.isArray(current) ? [...current, value] : [current, value];
    }
    return query;
  }

  /**
   * The facts the gateway's API profile names for this call, when the profile
   * named its action: each at the top level of the trusted context, beside the
   * operation, exactly as a native executor reading the same profile states
   * them. The body is read for facts whether or not it is embedded.
   */
  public profileFacts(request: InterceptedRequest, action: string): JsonObject {
    const matched = this.profileMatch(request);
    if (matched === null || matched.action !== action) return {};
    return {
      ...matched.facts,
      api_profile: { id: matched.profile, operation: matched.operation },
    };
  }

  public profile(): ApiProfile | null {
    const profileId = this.config.interception.profile;
    return profileId === null ? null : ApiProfiles.get(profileId);
  }

  /** What the gateway's API profile says about a call, its JSON body read when there is one. */
  public profileMatch(request: InterceptedRequest): ApiProfileMatch | null {
    const call = this.profileRequest(request);
    return call === null ? null : (this.profile()?.match(call) ?? null);
  }

  /** A call as the gateway's API profile reads it; null when the gateway has no profile. */
  public profileRequest(request: InterceptedRequest): ApiRequest | null {
    if (this.profile() === null) return null;
    let body: JsonValue | undefined;
    if (request.body.length > 0 && /json/i.test(request.headers["content-type"] ?? "")) {
      try {
        body = JSON.parse(request.body.toString("utf8")) as JsonValue;
      } catch {
        body = undefined;
      }
    }
    return {
      method: request.method,
      path: request.path,
      query: CallReader.queryOf(request.search),
      ...(body === undefined ? {} : { body }),
    };
  }
}
