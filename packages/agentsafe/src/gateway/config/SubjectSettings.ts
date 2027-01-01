import { GatewayConfigError } from "./GatewayConfigError.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import type { ConfigSource } from "./GatewayTerms.js";
import type { SubjectConfig } from "./SectionTypes.js";
import { authorityUrl } from "./UpstreamRules.js";

const DEFAULT_SESSION_TTL_SECONDS = 900;

/** Whose session a request belongs to, when the gateway pins one. */
export class SubjectSettings {
  /**
   * The subject section, when there is one: an issuer, an audience and a key
   * set, on disk or at an address the guarded egress fetches. The address is
   * https, or loopback with the authority's loopback allowance.
   */
  public static subject(
    file: GatewayFile | null,
    allowInsecureLoopback: boolean,
    sources: Record<string, ConfigSource>,
  ): SubjectConfig | null {
    const section = file?.subject;
    sources["subject"] = section === undefined ? "default" : "file";
    if (section === undefined) return null;
    if (section.jwksFile === undefined && section.jwksUrl === undefined) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "subject.jwksFile",
        "subject.jwksFile or subject.jwksUrl: the identity provider's keys",
      );
    }
    if (section.taskClaims === true && file?.mcp !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "subject.taskClaims",
        "HTTP calls only: /mcp does not state a token's task, so set one or the other",
      );
    }
    return {
      issuer: section.issuer,
      audience: section.audience,
      jwksFile: section.jwksFile ?? null,
      jwksUrl:
        section.jwksUrl === undefined
          ? null
          : authorityUrl(section.jwksUrl, "subject.jwksUrl", allowInsecureLoopback),
      claim: section.claim ?? "sub",
      sessionTtlSeconds: section.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS,
      taskClaims: section.taskClaims ?? false,
    };
  }
}
