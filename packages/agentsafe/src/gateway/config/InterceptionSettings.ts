import { isAbsolute } from "node:path";
import { ApiProfiles } from "@decionis/agent-safe-pipeline";
import { exposureDeclaration } from "../../exposure/ExposureDeclaration.js";
import { AGENT_TOKEN_HEADER } from "../../identity/AgentIdentity.js";
import { namespaceNamesProblem } from "../../xml/XmlProjection.js";
import type { GatewayConfig } from "./GatewayConfigTypes.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import {
  CONSEQUENTIAL_METHODS,
  DEFAULT_REFUSAL_WINDOW_MS,
  GATEWAY_TOKEN_HEADER,
  SESSION_HEADER,
  SUBJECT_TOKEN_HEADER,
  TENANT_KEY_HEADER,
  type ConfigSource,
  type PrivacyMode,
  type UnmatchedPolicy,
} from "./GatewayTerms.js";
import type { RouteConfig, SubjectConfig } from "./SectionTypes.js";
import { parseFailurePolicy, parsePrivacy, parseUnmatched, type Resolve } from "./SettingLayers.js";

const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAX_EMBEDDED_BODY_BYTES = 64 * 1024;

/** What the gateway governs, before the settings that depend on whether it pins a subject. */
export type GovernedRequests = Pick<
  GatewayConfig["interception"],
  | "routes"
  | "unmatched"
  | "maxBodyBytes"
  | "maxEmbeddedBodyBytes"
  | "principalHeader"
  | "profile"
  | "privacy"
  | "digestKeyFile"
>;

/** Which requests the gateway governs, and what of each the authority receives. */
export class InterceptionSettings {
  public static governed(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    sources: Record<string, ConfigSource>,
    resolve: Resolve,
  ): GovernedRequests {
    const routes = InterceptionSettings.routes(file);
    sources["interception.routes"] = file?.interception?.routes === undefined ? "default" : "file";
    const unmatched = resolve<UnmatchedPolicy>(
      "interception.unmatched",
      [
        {
          source: "environment",
          raw: parseUnmatched(env[ENVIRONMENT.unmatched], ENVIRONMENT.unmatched),
        },
        {
          source: "file",
          raw: parseUnmatched(file?.interception?.unmatched, "interception.unmatched"),
        },
      ],
      "GOVERN",
    );
    const maxBodyBytes = resolve(
      "interception.maxBodyBytes",
      [{ source: "file", raw: file?.interception?.maxBodyBytes }],
      DEFAULT_MAX_BODY_BYTES,
    );
    const maxEmbeddedBodyBytes = resolve(
      "interception.maxEmbeddedBodyBytes",
      [{ source: "file", raw: file?.interception?.maxEmbeddedBodyBytes }],
      Math.min(DEFAULT_MAX_EMBEDDED_BODY_BYTES, maxBodyBytes),
    );
    if (maxEmbeddedBodyBytes > maxBodyBytes) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.maxEmbeddedBodyBytes",
        "at most interception.maxBodyBytes",
      );
    }
    const principalHeader = resolve<string | null>(
      "interception.principalHeader",
      [
        { source: "environment", raw: env[ENVIRONMENT.principalHeader]?.trim() },
        { source: "file", raw: file?.interception?.principalHeader },
      ],
      null,
    );

    const profile = resolve<string | null>(
      "interception.profile",
      [
        { source: "environment", raw: env[ENVIRONMENT.profile]?.trim() || undefined },
        { source: "file", raw: file?.interception?.profile },
      ],
      null,
    );
    if (profile !== null && ApiProfiles.get(profile) === null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.profile",
        `one of ${ApiProfiles.ids().join(", ")}`,
      );
    }

    const privacy = resolve<PrivacyMode>(
      "interception.privacy",
      [
        { source: "environment", raw: parsePrivacy(env[ENVIRONMENT.privacy], ENVIRONMENT.privacy) },
        {
          source: "file",
          raw: parsePrivacy(file?.interception?.privacy, "interception.privacy"),
        },
      ],
      "FULL",
    );
    if (privacy === "FACTS") {
      InterceptionSettings.factsOnly(
        profile,
        routes,
        principalHeader,
        sources["interception.unmatched"] === "default" ? null : unmatched,
      );
    }
    const digestKeyFile = file?.interception?.digestKeyFile ?? null;
    if (digestKeyFile !== null) {
      if (privacy !== "FACTS") {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "interception.digestKeyFile",
          "only with privacy: facts, whose digests it keys",
        );
      }
      if (!isAbsolute(digestKeyFile)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "interception.digestKeyFile",
          "an absolute path",
        );
      }
    }
    return {
      routes,
      unmatched,
      maxBodyBytes,
      maxEmbeddedBodyBytes,
      principalHeader,
      profile,
      privacy,
      digestKeyFile,
    };
  }

  private static routes(file: GatewayFile | null): readonly RouteConfig[] {
    return (file?.interception?.routes ?? []).map((route, index): RouteConfig => {
      const routeFailure = parseFailurePolicy(
        route.failurePolicy,
        `interception.routes[${index}].failurePolicy`,
      );
      // Money out fails closed on every path: a route that releases money is
      // never forwarded ungoverned, so failing it open is refused by name.
      if (route.exposure !== undefined && routeFailure === "FAIL_OPEN") {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `interception.routes[${index}].failurePolicy`,
          "a route that releases money (exposure) always fails closed",
        );
      }
      const namespaces = route.xml?.namespaces ?? {};
      const namespaceProblem = namespaceNamesProblem(namespaces);
      if (route.xml !== undefined && namespaceProblem !== null) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `interception.routes[${index}].xml.namespaces`,
          namespaceProblem,
        );
      }
      // The exposure reader takes amounts from JSON bodies only; a route that
      // releases money and is written in XML would be refused on every call.
      if (route.xml !== undefined && route.exposure !== undefined) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `interception.routes[${index}].xml`,
          "a route that releases money (exposure) reads JSON bodies only",
        );
      }
      return {
        path: route.path,
        action: route.action,
        methods: route.methods ?? [...CONSEQUENTIAL_METHODS],
        ...(route.policyId === undefined ? {} : { policyId: route.policyId }),
        ...(route.policyVersion === undefined ? {} : { policyVersion: route.policyVersion }),
        ...(route.exposure === undefined ? {} : { exposure: exposureDeclaration(route.exposure) }),
        ...(routeFailure === undefined ? {} : { failurePolicy: routeFailure }),
        ...(route.xml === undefined ? {} : { xml: { namespaces } }),
      };
    });
  }

  /**
   * Facts-only mode sends the authority a profile's operation and facts, so
   * it governs by a profile alone. Every setting that would put a raw part of
   * the request in front of the authority, or govern a call no operation
   * names, is refused by name rather than quietly overridden: a route (its
   * target is the raw path), a principal header (a raw header value), and an
   * explicit passthrough of unmatched calls (facts-only refuses them).
   */
  private static factsOnly(
    profile: string | null,
    routes: readonly RouteConfig[],
    principalHeader: string | null,
    unmatched: UnmatchedPolicy | null,
  ): void {
    if (profile === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "interception.profile",
        "facts-only privacy governs by an API profile's operations",
      );
    }
    if (routes.length > 0) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.routes",
        "facts-only privacy governs by the profile alone; a route sends the raw path",
      );
    }
    if (principalHeader !== null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.principalHeader",
        "facts-only privacy sends no header value; name the agent in actor.id",
      );
    }
    if (unmatched === "PASSTHROUGH") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.unmatched",
        "facts-only privacy refuses a call no profile operation names",
      );
    }
  }

  /**
   * Scoping is only as good as what it covers, so pinning subjects with a
   * profile refuses what the profile cannot check unless the file says not.
   */
  public static refuseUnknownReads(
    file: GatewayFile | null,
    subject: SubjectConfig | null,
    profile: string | null,
    resolve: Resolve,
  ): boolean {
    const refuseUnknownReads = resolve(
      "interception.refuseUnknownReads",
      [{ source: "file", raw: file?.interception?.refuseUnknownReads }],
      subject !== null && profile !== null,
    );
    if (refuseUnknownReads && (subject === null || profile === null)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.refuseUnknownReads",
        "needs subject and interception.profile: reads are checked against a session",
      );
    }
    return refuseUnknownReads;
  }

  /**
   * The tenant key and the subject session headers are the gateway's own
   * credentials: they are stripped before forwarding, and the value of a
   * principal header is sent to the authority, so none of them can be the
   * header that names a principal.
   */
  public static refuseOwnCredential(principalHeader: string | null): void {
    const ownCredential = [
      TENANT_KEY_HEADER,
      SESSION_HEADER,
      SUBJECT_TOKEN_HEADER,
      AGENT_TOKEN_HEADER,
      GATEWAY_TOKEN_HEADER,
    ].find((header) => header === principalHeader?.toLowerCase());
    if (ownCredential !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.principalHeader",
        `${ownCredential} is the gateway's own credential`,
      );
    }
  }

  /** The whole section, with the settings nothing else depends on. */
  public static interception(
    file: GatewayFile | null,
    governed: GovernedRequests,
    refuseUnknownReads: boolean,
    resolve: Resolve,
  ): GatewayConfig["interception"] {
    const { routes, unmatched, maxBodyBytes, maxEmbeddedBodyBytes, profile, privacy } = governed;
    const { principalHeader, digestKeyFile } = governed;
    return {
      http: resolve("interception.http", [{ source: "file", raw: file?.interception?.http }], true),
      routes,
      unmatched,
      maxBodyBytes,
      maxEmbeddedBodyBytes,
      principalHeader: principalHeader === null ? null : principalHeader.toLowerCase(),
      profile,
      privacy,
      digestKeyFile,
      refuseUnknownReads,
      observeRefusals: resolve(
        "interception.observeRefusals",
        [{ source: "file", raw: file?.interception?.observeRefusals }],
        true,
      ),
      refusalWindowMs: resolve(
        "interception.refusalWindowMs",
        [{ source: "file", raw: file?.interception?.refusalWindowMs }],
        DEFAULT_REFUSAL_WINDOW_MS,
      ),
    };
  }
}
