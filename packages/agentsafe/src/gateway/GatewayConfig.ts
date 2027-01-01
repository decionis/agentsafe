import { AcceptanceSettings } from "./config/AcceptanceSettings.js";
import { AuthoritySettings } from "./config/AuthoritySettings.js";
import { EscalationSettings } from "./config/EscalationSettings.js";
import { GatewayConfigError } from "./config/GatewayConfigError.js";
import type { GatewayConfig, GatewayConfigInput } from "./config/GatewayConfigTypes.js";
import { ENVIRONMENT } from "./config/GatewayEnvironment.js";
import { GatewayFileReader } from "./config/GatewayFileReader.js";
import type { InterceptHost } from "./config/GatewayFileSchema.js";
import type { ConfigSource } from "./config/GatewayTerms.js";
import { GuardrailSettings } from "./config/GuardrailSettings.js";
import { HoldSettings } from "./config/HoldSettings.js";
import { HostedSettings } from "./config/HostedSettings.js";
import { IdentitySettings } from "./config/IdentitySettings.js";
import { InterceptHostSettings } from "./config/InterceptHostSettings.js";
import { InterceptionSettings } from "./config/InterceptionSettings.js";
import { ListenerSettings } from "./config/ListenerSettings.js";
import { McpSettings } from "./config/McpSettings.js";
import { OutputSettings } from "./config/OutputSettings.js";
import { OwnPolicy } from "./config/OwnPolicy.js";
import { SecretSettings } from "./config/SecretSettings.js";
import type { GuardrailConfig } from "./config/SectionTypes.js";
import { settingResolver } from "./config/SettingLayers.js";
import { SubjectSettings } from "./config/SubjectSettings.js";
import { UpstreamSettings } from "./config/UpstreamSettings.js";

export { AGENT_TOKEN_HEADER } from "../identity/AgentIdentity.js";
export { renderConfigFile } from "./config/ConfigFileTemplate.js";
export { GatewayConfigError } from "./config/GatewayConfigError.js";
export type {
  GatewayConfig,
  GatewayConfigInput,
  GatewayFlags,
  StoredCredentials,
} from "./config/GatewayConfigTypes.js";
export { GATEWAY_ENVIRONMENT } from "./config/GatewayEnvironment.js";
export {
  GatewayFileSchema,
  GatewayFileV2Schema,
  type GatewayFile,
  type InterceptHost,
} from "./config/GatewayFileSchema.js";
export {
  ACCEPTANCE_KEY_SECRET,
  ACCEPTANCE_TOKEN_SECRET,
  ACTION_NAME,
  AGENT_CHALLENGE,
  CONSEQUENTIAL_METHODS,
  DEFAULT_AUTHORITY_ENDPOINT,
  DEFAULT_LISTEN,
  DEFAULT_REFUSAL_WINDOW_MS,
  GATEWAY_TOKEN_HEADER,
  GATEWAY_TOKEN_SECRET,
  LOCAL_TENANT_ID,
  MAX_HOLD_TTL_SECONDS,
  MAX_REFUSAL_WINDOW_MS,
  MAX_SHADOW_VERDICT_WAIT_MS,
  MCP_PATH,
  MCP_SESSION_KEY_SECRET,
  MCP_UPSTREAM_CLIENT_KEY_SECRET,
  MCP_UPSTREAM_CREDENTIAL_SECRET,
  SESSION_HEADER,
  SUBJECT_TOKEN_HEADER,
  TENANT_KEY_HEADER,
  UPSTREAM_CLIENT_KEY_SECRET,
  type AuthorityKind,
  type ConfigSource,
  type ConsequentialMethod,
  type FailurePolicy,
  type GatewayMode,
  type OutputFormat,
  type PrivacyMode,
  type UnmatchedPolicy,
} from "./config/GatewayTerms.js";
export type { AgentIdentityConfig, AgentIssuerConfig } from "./config/IdentitySettings.js";
export {
  DEPRECATIONS_REMOVED_IN,
  type ConfigDeprecation,
  type GuardrailConfig,
  type McpGatewayConfig,
  type McpOAuthConfig,
  type OwnPolicySettings,
  type RouteConfig,
  type SubjectConfig,
} from "./config/SectionTypes.js";
export { parseBoolean, parseListen } from "./config/SettingLayers.js";
export {
  checkedUpstreamUrl,
  credentialHeaderAllowed,
  loopbackUpstream,
} from "./config/UpstreamRules.js";

/**
 * Resolves the gateway's configuration. Precedence is the command line,
 * then the environment, then the file, then the stored login for the
 * credential alone, then the defaults; each setting says which layer it
 * came from. Every refusal names the setting and never a value.
 * Each section of settings has a class of its own under `config/`; they are
 * read here in the order their refusals are reported in.
 */
export class GatewayConfigLoader {
  public static load(input: GatewayConfigInput): GatewayConfig {
    const flags = input.flags ?? {};
    const env = input.env;
    const production = env["NODE_ENV"] === "production";
    const parsedFile = GatewayFileReader.read(input.file);
    const file = parsedFile.document;
    const credentials = production ? null : (input.credentials ?? null);
    const sources: Record<string, ConfigSource> = {};
    const resolve = settingResolver(sources);
    const authoritySection = AuthoritySettings.section(file);

    const listen = ListenerSettings.listen(flags, env, file, resolve);
    const upstream = UpstreamSettings.target(flags, env, file, resolve);
    const { hosted } = upstream;
    const { authority, kindNamed } = AuthoritySettings.load(
      { flags, env, file: parsedFile, section: authoritySection, credentials, production },
      sources,
      resolve,
    );
    const { kind, mode, failurePolicy, allowInsecureLoopback, ownPolicy } = authority;
    const governed = InterceptionSettings.governed(env, file, sources, resolve);
    const { routes, principalHeader, profile } = governed;

    const subject = SubjectSettings.subject(file, allowInsecureLoopback, sources);
    const mcp = McpSettings.mcp(file, env, sources, principalHeader, mode, {
      hosted,
      identityRequired: parsedFile.identity?.required === true,
      allowInsecureLoopback,
    });
    McpSettings.checkReach(mcp, hosted, upstream.publicOnly);
    const containment = AcceptanceSettings.containment(env, file, resolve);
    const acceptance = AcceptanceSettings.acceptance(env, file, resolve);
    const refuseUnknownReads = InterceptionSettings.refuseUnknownReads(
      file,
      subject,
      profile,
      resolve,
    );
    InterceptionSettings.refuseOwnCredential(principalHeader);
    const { tenantKeys, hostedTenant, hostedDedicated, proofRequired } = HostedSettings.tenancy(
      env,
      file,
      hosted,
      kind,
      resolve,
    );

    const credential = UpstreamSettings.credential(env, file, principalHeader, resolve);
    const gatewayToken = UpstreamSettings.gatewayToken(env, file, resolve);
    // A gateway that holds the upstream's credential is the agent's only way
    // in, so with subjects pinned, a call it cannot check is never let through.
    if (credential !== null && subject !== null && !refuseUnknownReads) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.refuseUnknownReads",
        "a gateway that holds the upstream credential and pins subjects refuses what it cannot check",
      );
    }
    // A hosted gateway runs on Decionis's side, so the edge module, which
    // decides inside the customer's own deployment, has no place in it.
    if (hosted && kind === "EDGE") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority.kind",
        "a hosted gateway decides with Decionis; the edge authority runs in your own deployment",
      );
    }
    // Hosted enforcement is the tenant's opt-in, and runs only where every
    // control its design asks for is on (design.agentsafe-hosted-shadow.md
    // §14): a process of its own, a Decionis organization, failing closed, a
    // proven upstream, a credential the gateway holds in place of the agent,
    // and evidence written before anything executes.
    if (hosted && mode === "ENFORCEMENT") {
      HostedSettings.requireEnforcement({
        dedicated: hostedDedicated,
        tenant: hostedTenant,
        kind,
        failurePolicy,
        routesFailingOpen: routes.flatMap((route, index) =>
          route.failurePolicy === "FAIL_OPEN" ? [index] : [],
        ),
        proofRequired,
        credential,
        evidence: file?.evidence?.enabled ?? true,
      });
    }

    const rateLimit = HostedSettings.rateLimit(env, file, hosted, resolve);
    const escalation = EscalationSettings.escalation(file, env, mode, kind, resolve);
    if (ownPolicy) {
      OwnPolicy.refuseNeeds({
        exposureRoutes: routes.flatMap((route, index) =>
          route.exposure === undefined ? [] : [index],
        ),
        acceptance: acceptance !== null,
        escalation,
      });
    }
    const holds = HoldSettings.holds(file, mode, escalation);
    const tokenFacts = {
      hosted,
      identityRequired: parsedFile.identity?.required === true,
      allowInsecureLoopback,
    };
    const upstreamToken = UpstreamSettings.token(
      file?.gateway?.upstreamToken,
      "gateway.upstreamToken",
      {
        ...tokenFacts,
        credential: credential !== null,
        noExchange:
          ownPolicy && mode === "ENFORCEMENT"
            ? "an operator approves your own policy's holds with no agent present, so there is no token to exchange; use client_credentials"
            : profile !== null
              ? "the gateway reads a profile's targets as itself, with no agent's token; use client_credentials"
              : null,
      },
    );
    const required = SecretSettings.required({
      authority,
      credential,
      gatewayToken,
      upstreamToken,
      mcp,
      acceptance,
      escalation,
    });
    const output = OutputSettings.output(flags, env, file, production, resolve);

    const identity = IdentitySettings.identity(parsedFile.identity, {
      hosted,
      acceptance: file?.acceptance !== undefined,
      allowInsecureLoopback,
    });
    IdentitySettings.checkEntra(identity, { upstreamToken, mcp });
    return {
      listen,
      hosted,
      hostedTenant,
      hostedDedicated,
      tenantKeys,
      rateLimit,
      upstream: {
        url: upstream.url,
        insecure: upstream.insecure,
        publicOnly: upstream.publicOnly,
        proofRequired,
        credential,
        gatewayToken,
        ...(upstreamToken === null ? {} : { token: upstreamToken }),
        ...UpstreamSettings.description(env, file, resolve, upstream.url, production),
      },
      authority,
      boundary: {
        id: resolve<string | null>(
          "boundary.id",
          [
            { source: "environment", raw: env[ENVIRONMENT.boundaryId]?.trim() },
            { source: "file", raw: file?.boundary?.id },
          ],
          null,
        ),
      },
      guardrail: GuardrailSettings.guardrail(env, file, resolve),
      interception: InterceptionSettings.interception(file, governed, refuseUnknownReads, resolve),
      subject,
      mcp,
      containment: { targets: containment },
      acceptance,
      actor: {
        id: resolve(
          "actor.id",
          [
            { source: "environment", raw: env[ENVIRONMENT.actorId]?.trim() },
            { source: "file", raw: file?.actor?.id },
          ],
          "agentsafe-gateway",
        ),
        type: resolve(
          "actor.type",
          [
            { source: "environment", raw: env[ENVIRONMENT.actorType]?.trim() },
            { source: "file", raw: file?.actor?.type },
          ],
          "GATEWAY",
        ),
        runtime: `agentsafe/${input.version}`,
      },
      intentTtlSeconds: HoldSettings.intentTtlSeconds(file, resolve),
      holds,
      shadowVerdictWaitMs: HoldSettings.shadowVerdictWaitMs(env, file, resolve),
      escalation,
      evidence: OutputSettings.evidence(env, file, resolve),
      output,
      production,
      secrets: { required },
      sources,
      deprecations: GatewayFileReader.deprecations(parsedFile.version, kindNamed),
      ...(identity === null ? {} : { identity }),
    };
  }

  /** The hosts `intercept.hosts` gives a secret of their own, as the file spells them. */
  public static interceptHosts(file: unknown): Readonly<Record<string, InterceptHost>> {
    return InterceptHostSettings.interceptHosts(file);
  }

  /**
   * What to load for one governed host with an entry in `intercept.hosts`:
   * the file and environment as they are, with that host's secrets in place
   * of any the gateway was given for its one upstream.
   */
  public static forInterceptHost(
    input: GatewayConfigInput,
    host: InterceptHost,
  ): GatewayConfigInput {
    return InterceptHostSettings.forInterceptHost(input, host);
  }

  /**
   * The tenant keys a running gateway may be given in place of its own: held
   * to the same rule as the configuration's, one or two distinct digests,
   * and at least one when it is hosted.
   */
  public static admittedKeys(digests: readonly string[], hosted: boolean): readonly string[] {
    return HostedSettings.admittedKeys(digests, hosted);
  }

  /**
   * The guardrail `AGENTSAFE_GUARDRAIL_*` names on its own, for a process with
   * no configuration file (`agentsafe mcp`): the same settings, held to the
   * same rules, with the default bounds. Null when none is set.
   */
  public static environmentGuardrail(
    env: Readonly<Record<string, string | undefined>>,
  ): GuardrailConfig | null {
    return GuardrailSettings.environmentGuardrail(env);
  }
}
