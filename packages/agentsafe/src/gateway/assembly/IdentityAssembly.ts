import { readFileSync } from "node:fs";
import { EgressPolicy } from "../../egress/EgressPolicy.js";
import { GuardedFetch } from "../../egress/GuardedFetch.js";
import type { FetchLike } from "../../handlers/HandlerRegistration.js";
import { AgentIdentity } from "../../identity/AgentIdentity.js";
import { providerRules } from "../../identity/providers/IdentityProviders.js";
import { WorkloadJwtVerifier } from "../../identity/WorkloadJwtVerifier.js";
import type { SecurityEvents } from "../../incident/SecurityEvents.js";
import type { GatewayConfig } from "../GatewayConfig.js";
import type { GatewayDependencies } from "../GatewayContract.js";
import {
  IssuerSubjectVerifier,
  MAX_SUBJECT_TOKEN_AGE_SECONDS,
  SubjectSessions,
} from "../SubjectSessions.js";

/** Who the gateway can recognize: its agents, its subjects, and the key sets that say so. */
export interface IdentityParts {
  readonly agents: AgentIdentity | null;
  readonly sessions: SubjectSessions | null;
  /** Every key set that is refreshed while the gateway runs. */
  readonly keys: readonly WorkloadJwtVerifier[];
}

/** Reads the identity providers' keys and the agents file, and refuses what it cannot read. */
export class IdentityAssembly {
  public static async parts(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    clock: () => number,
  ): Promise<IdentityParts> {
    const jwks =
      config.subject === null
        ? null
        : await IdentityAssembly.issuerKeys(
            config.subject,
            "subject",
            dependencies.subjectJwksFetch,
            security,
          );
    const agentIssuers = await Promise.all(
      (config.identity?.issuers ?? []).map(async (issuer, index) => ({
        issuer: issuer.issuer,
        agentClaim: issuer.agentClaim,
        agentToken: issuer.agentToken,
        clientClaim: issuer.clientClaim,
        provider: issuer.provider,
        audience: issuer.audience,
        verifier: await IdentityAssembly.issuerKeys(
          issuer,
          `identity.issuers[${String(index)}]`,
          dependencies.agentJwksFetch,
          security,
          issuer.provider === null
            ? MAX_SUBJECT_TOKEN_AGE_SECONDS
            : providerRules(issuer.provider).maxTokenAgeSeconds,
        ),
      })),
    );
    const agents =
      config.identity === undefined
        ? null
        : new AgentIdentity({
            required: config.identity.required,
            issuers: agentIssuers,
            file: config.identity.agents,
            clock,
          });
    try {
      await agents?.check();
    } catch (error) {
      const said = error instanceof Error ? error.message : "";
      throw new Error(
        said.startsWith("AGENTS_FILE_INVALID") ? said : "AGENTS_FILE_UNAVAILABLE: identity.agents",
      );
    }
    const sessions =
      config.subject === null || jwks === null
        ? null
        : new SubjectSessions(
            new IssuerSubjectVerifier(
              jwks,
              config.subject.issuer,
              config.subject.claim,
              config.subject.taskClaims,
            ),
            { ttlSeconds: config.subject.sessionTtlSeconds, clock },
          );
    const keys = [
      ...(jwks === null ? [] : [jwks]),
      ...agentIssuers.map((issuer) => issuer.verifier),
    ];
    return { agents, sessions, keys };
  }

  /**
   * An identity provider's key set, for subjects or for agents: the file
   * when there is one, else one fetch from the address at start, refused by
   * name when it fails; refreshed from the address through the guarded
   * egress, sealed to its origin, with the last good set kept on a failure.
   */
  private static async issuerKeys(
    subject: {
      readonly audience: string;
      readonly jwksFile: string | null;
      readonly jwksUrl: string | null;
    },
    setting: string,
    transport: FetchLike | undefined,
    security: SecurityEvents,
    maxTokenAgeSeconds: number = MAX_SUBJECT_TOKEN_AGE_SECONDS,
  ): Promise<WorkloadJwtVerifier> {
    const egress =
      subject.jwksUrl === null
        ? null
        : new GuardedFetch({
            policy: new EgressPolicy([
              { origin: new URL(subject.jwksUrl).origin, pathPrefixes: ["/"], ca: null, pins: [] },
            ]),
            events: security,
            maxResponseBytes: 256 * 1024,
            ...(transport === undefined ? {} : { transport }),
          });
    const refresh =
      egress === null || subject.jwksUrl === null
        ? undefined
        : { url: subject.jwksUrl, fetch: egress.fetch, intervalSeconds: 300, events: security };
    let text: string | null = null;
    if (subject.jwksFile !== null) {
      try {
        text = readFileSync(subject.jwksFile, "utf8");
      } catch {
        throw new Error(`JWKS_UNAVAILABLE: ${setting}.jwksFile`);
      }
    } else if (refresh !== undefined) {
      try {
        const response = await refresh.fetch(refresh.url, {
          method: "GET",
          headers: { accept: "application/json" },
          signal: AbortSignal.timeout(10_000),
        });
        text = response.status === 200 ? await response.text() : null;
      } catch {
        text = null;
      }
      if (text === null) throw new Error(`JWKS_UNAVAILABLE: ${setting}.jwksUrl`);
    }
    return new WorkloadJwtVerifier({
      audiences: [subject.audience],
      keys: WorkloadJwtVerifier.parseJwks(text ?? ""),
      clockToleranceSeconds: 60,
      maxTokenAgeSeconds,
      ...(refresh === undefined ? {} : { refresh }),
    });
  }
}
