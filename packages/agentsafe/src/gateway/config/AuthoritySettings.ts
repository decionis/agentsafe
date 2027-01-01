import { z } from "zod";
import { EdgeConfigLoader, type EdgeConfig } from "../../config/EdgeConfigLoader.js";
import type { GatewayConfig, GatewayFlags, StoredCredentials } from "./GatewayConfigTypes.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { ParsedGatewayFile } from "./GatewayFileReader.js";
import { AUTHORITY_KINDS_V2, type GatewayFile } from "./GatewayFileSchema.js";
import {
  DEFAULT_AUTHORITY_ENDPOINT,
  LOCAL_TENANT_ID,
  type AuthorityKind,
  type ConfigSource,
  type FailurePolicy,
  type GatewayMode,
} from "./GatewayTerms.js";
import { OwnPolicy } from "./OwnPolicy.js";
import {
  parseAuthority,
  parseBoolean,
  parseFailurePolicy,
  parseInteger,
  parseMode,
  type Resolve,
} from "./SettingLayers.js";
import { authorityUrl } from "./UpstreamRules.js";

const DEFAULT_TIMEOUT_MS = 4_000;

/** What the authority's settings are read from: each layer, and the file's `authority` section. */
export interface AuthorityLayers {
  readonly flags: GatewayFlags;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly file: ParsedGatewayFile;
  readonly section: GatewayFile["authority"];
  readonly credentials: StoredCredentials | null;
  readonly production: boolean;
}

/** The authority, and whether any setting named who decides rather than left it to be inferred. */
export interface ResolvedAuthority {
  readonly authority: GatewayConfig["authority"];
  readonly kindNamed: boolean;
}

/** Who decides, in which mode, where, and for which organization. */
export class AuthoritySettings {
  /** The file's `authority` section, under either of its names. */
  public static section(file: GatewayFile | null): GatewayFile["authority"] {
    const authoritySection = file?.authority ?? file?.decionis;
    if (file?.authority !== undefined && file.decionis !== undefined) {
      throw new GatewayConfigError("CONFIG_INVALID", "authority", "given twice, as decionis too");
    }
    return authoritySection;
  }

  public static load(
    from: AuthorityLayers,
    sources: Readonly<Record<string, ConfigSource>>,
    resolve: Resolve,
  ): ResolvedAuthority {
    const { flags, env, production, credentials } = from;
    const parsedFile = from.file;
    const file = parsedFile.document;
    const authoritySection = from.section;
    const policyLayer = OwnPolicy.layer(flags, authoritySection);
    const policyFromFlags = OwnPolicy.fromFlags(flags);
    const policyFromFile = OwnPolicy.fromFile(authoritySection);
    const edgeEnv = OwnPolicy.edgeEnvironment(env, policyLayer);
    const keyInEnvironment =
      env[ENVIRONMENT.apiKey] !== undefined || env[`${ENVIRONMENT.apiKey}_FILE`] !== undefined;
    const keyFromCredentials = credentials !== null && !keyInEnvironment;
    const apiKeyPresent = keyInEnvironment || credentials !== null;
    const endpointGiven =
      authoritySection?.endpoint !== undefined && authoritySection.endpoint !== "local";
    const kind = resolve<AuthorityKind>(
      "authority.kind",
      [
        {
          source: "flag",
          raw:
            parseAuthority(flags.authority, "--authority") ??
            (policyFromFlags ? "EDGE" : undefined),
        },
        {
          source: "environment",
          raw: parseAuthority(env[ENVIRONMENT.authority], ENVIRONMENT.authority),
        },
        {
          source: "file",
          raw:
            parseAuthority(authoritySection?.kind, "authority.kind") ??
            (policyFromFile ? "EDGE" : undefined) ??
            (authoritySection?.endpoint === "local" ? "LOCAL" : undefined),
        },
        {
          source: apiKeyPresent ? (keyFromCredentials ? "credentials" : "environment") : "file",
          raw: apiKeyPresent || endpointGiven ? "DECIONIS" : undefined,
        },
      ],
      "LOCAL",
    );
    const kindNamed =
      flags.authority !== undefined ||
      policyFromFlags ||
      env[ENVIRONMENT.authority] !== undefined ||
      authoritySection?.kind !== undefined ||
      policyFromFile ||
      authoritySection?.endpoint === "local";
    if (parsedFile.version === 2 && !kindNamed) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "authority.kind",
        `version 2 names who decides: ${AUTHORITY_KINDS_V2.join(", ")}`,
      );
    }
    // The file's own word counts only while nothing above the file replaced it.
    const namedPolicy = parsedFile.namesPolicy && sources["authority.kind"] === "file";
    if (policyLayer !== null && kind !== "EDGE") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        policyLayer.flag ? "--policy-bundle" : "authority.policyBundle",
        "your own policy is decided by the edge authority: authority.kind edge, or no kind",
      );
    }
    // Your own policy with no key of the environment's: a stored login does
    // not turn it into a Decionis deployment, and nothing goes to Decionis.
    // Named in a version 2 file, it is your own policy whatever keys are set.
    const bundleIsYours =
      edgeEnv["AGENTSAFE_EDGE_BUNDLE_SOURCE"] === "file" &&
      edgeEnv["AGENTSAFE_EDGE_BUNDLE_JWKS_PATH"] !== undefined;
    if (namedPolicy && !bundleIsYours) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "authority.policyBundle",
        "authority.kind policy needs your signed bundle and authority.trustJwks",
      );
    }
    const ownPolicy = kind === "EDGE" && bundleIsYours && (namedPolicy || !keyInEnvironment);
    const login = ownPolicy ? null : credentials;
    const ownPolicySettings = ownPolicy ? OwnPolicy.settings(env, policyLayer) : null;
    if (kind === "LOCAL" && production) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority",
        "the local demo authority is refused in production; set DECIONIS_API_KEY, or name policy or decionis in authority.kind",
      );
    }
    const mode = AuthoritySettings.mode(flags, env, authoritySection, kind, resolve);
    // Asked of an enforcing gateway only: shadow refuses nothing.
    if (parsedFile.version === 2 && mode === "ENFORCEMENT") {
      if (parsedFile.identity === null) {
        throw new GatewayConfigError(
          "CONFIG_MISSING",
          "identity.required",
          "an enforcing version 2 gateway says whether every agent must present an identity",
        );
      }
    }
    // A workspace an example provisioned without an account holds a key the
    // authority accepts in shadow only; starting it in enforcement would fail
    // every action closed, so the refusal is at start, by name.
    const provisional =
      kind !== "LOCAL" && keyFromCredentials && login !== null && login.provisional === true;
    if (provisional && mode === "ENFORCEMENT") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority.mode",
        "the stored login is a provisional workspace, which evaluates in shadow only; run agentsafe login with a key from your Decionis organization to enforce",
      );
    }
    const failurePolicy = AuthoritySettings.failurePolicy(flags, env, authoritySection, resolve);
    const endpointRaw = resolve<string>(
      "authority.endpoint",
      [
        { source: "environment", raw: env[ENVIRONMENT.endpoint] },
        { source: "file", raw: endpointGiven ? authoritySection?.endpoint : undefined },
        { source: "credentials", raw: login?.endpoint ?? undefined },
      ],
      DEFAULT_AUTHORITY_ENDPOINT,
    );
    const allowInsecureLoopback = resolve(
      "authority.allowInsecureLoopback",
      [
        {
          source: "environment",
          raw: parseBoolean(
            env[ENVIRONMENT.allowInsecureLoopback],
            ENVIRONMENT.allowInsecureLoopback,
          ),
        },
        { source: "file", raw: authoritySection?.allowInsecureLoopback },
      ],
      false,
    );
    if (allowInsecureLoopback && production) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.allowInsecureLoopback,
        "forbidden in production",
      );
    }
    const endpoint =
      kind === "LOCAL" || ownPolicy
        ? "local"
        : authorityUrl(endpointRaw, "authority.endpoint", allowInsecureLoopback);
    const tenantRaw = resolve<string | null>(
      "authority.tenantId",
      [
        { source: "environment", raw: env[ENVIRONMENT.tenantId]?.trim() },
        { source: "file", raw: authoritySection?.tenantId },
        { source: "credentials", raw: login?.tenantId ?? undefined },
      ],
      null,
    );
    // The edge authority hands escalations, and what it cannot decide, to
    // Decionis, and fetches its bundles there: it needs the same key and organization.
    if (kind !== "LOCAL" && !ownPolicy && !apiKeyPresent) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.apiKey,
        "a Decionis key, or run agentsafe login",
      );
    }
    if (kind !== "LOCAL" && !ownPolicy && tenantRaw === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.tenantId,
        "the key's organization id",
      );
    }
    if (kind !== "LOCAL" && tenantRaw !== null && !z.string().uuid().safeParse(tenantRaw).success) {
      throw new GatewayConfigError("CONFIG_INVALID", ENVIRONMENT.tenantId, "a UUID");
    }
    const tenantId = kind === "LOCAL" ? LOCAL_TENANT_ID : (tenantRaw ?? LOCAL_TENANT_ID);
    const loadedEdge = AuthoritySettings.edge(env, edgeEnv, file, kind, tenantId);
    const edge = ownPolicy ? OwnPolicy.edge(loadedEdge, edgeEnv) : loadedEdge;
    // Every intent this gateway captures names the key's organization, and the
    // module refuses a decision about another organization's intent: a bundle
    // issued to anyone else would hand every decision to Decionis, or block it.
    if (edge !== null && edge.orgId !== tenantId) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "AGENTSAFE_EDGE_ORG_ID",
        `the bundles must be issued to ${ENVIRONMENT.tenantId}, the organization every intent names`,
      );
    }
    const timeoutMs = resolve(
      "authority.timeoutMs",
      [
        {
          source: "environment",
          raw: parseInteger(env[ENVIRONMENT.timeoutMs], ENVIRONMENT.timeoutMs, 15_000),
        },
        { source: "file", raw: authoritySection?.timeoutMs },
      ],
      DEFAULT_TIMEOUT_MS,
    );
    return {
      authority: {
        kind,
        endpoint,
        mode,
        failurePolicy,
        tenantId,
        timeoutMs,
        allowInsecureLoopback,
        provisional,
        edge,
        ownPolicy,
        ownPolicySettings,
      },
      kindNamed,
    };
  }

  /**
   * Shadow is the default beside a real authority, because it changes
   * nothing downstream; the demo authority governs nothing real, so it
   * enforces by default and the terminal shows a refusal on the first try.
   */
  private static mode(
    flags: GatewayFlags,
    env: Readonly<Record<string, string | undefined>>,
    authoritySection: GatewayFile["authority"],
    kind: AuthorityKind,
    resolve: Resolve,
  ): GatewayMode {
    return resolve<GatewayMode>(
      "authority.mode",
      [
        { source: "flag", raw: parseMode(flags.mode, "--mode") },
        { source: "environment", raw: parseMode(env[ENVIRONMENT.mode], ENVIRONMENT.mode) },
        {
          source: "environment",
          raw: parseMode(env[ENVIRONMENT.legacyMode], ENVIRONMENT.legacyMode),
        },
        { source: "file", raw: parseMode(authoritySection?.mode, "authority.mode") },
      ],
      kind === "LOCAL" ? "ENFORCEMENT" : "SHADOW",
    );
  }

  private static failurePolicy(
    flags: GatewayFlags,
    env: Readonly<Record<string, string | undefined>>,
    authoritySection: GatewayFile["authority"],
    resolve: Resolve,
  ): FailurePolicy {
    return resolve<FailurePolicy>(
      "authority.failurePolicy",
      [
        { source: "flag", raw: parseFailurePolicy(flags.failurePolicy, "--failure-policy") },
        {
          source: "environment",
          raw: parseFailurePolicy(env[ENVIRONMENT.failurePolicy], ENVIRONMENT.failurePolicy),
        },
        {
          source: "file",
          raw: parseFailurePolicy(authoritySection?.failurePolicy, "authority.failurePolicy"),
        },
      ],
      "FAIL_CLOSED",
    );
  }

  /** The edge module's settings; null unless the edge authority decides. */
  private static edge(
    env: Readonly<Record<string, string | undefined>>,
    edgeEnv: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    kind: AuthorityKind,
    tenantId: string,
  ): EdgeConfig | null {
    return EdgeConfigLoader.load({
      prefix: "AGENTSAFE_EDGE",
      env: edgeEnv,
      enabled: kind === "EDGE",
      selector: "authority.kind",
      selected: kind.toLowerCase(),
      // The bundles are issued to the organization the key belongs to.
      defaultOrgId: tenantId,
      // Native records are queued on disk beside the evidence chain.
      journal: {
        setting: ENVIRONMENT.evidenceDir,
        given:
          (env[ENVIRONMENT.evidenceDir]?.trim() ?? "") !== "" ||
          file?.evidence?.journalDir !== undefined,
      },
      fail: (setting, detail) => {
        throw new GatewayConfigError("CONFIG_INVALID", setting, detail);
      },
    });
  }
}
