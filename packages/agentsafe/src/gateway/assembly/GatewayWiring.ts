import {
  ActionRegistry,
  IntentCapture,
  SafeExecutor,
  ShadowPipeline,
  type DecisionAuthority,
} from "@decionis/agent-safe-pipeline";
import type { McpHttpFront } from "../../adapters/mcp/McpHttpFront.js";
import { LocalEscalation } from "../../edge/LocalEscalation.js";
import { ExposureGate } from "../../exposure/ExposureGate.js";
import { AGENT_ACTOR_TYPE } from "../../identity/AgentIdentity.js";
import { ActionSpaceDrift } from "../../posture/ActionSpaceDrift.js";
import {
  deploymentFingerprint,
  type DeploymentFingerprint,
} from "../../posture/DeploymentFingerprint.js";
import { EscalationResolver } from "../../service/EscalationResolver.js";
import { AcceptanceDesk } from "../AcceptanceDesk.js";
import { ActivationFunnel } from "../Activation.js";
import { AgentGate } from "../AgentGate.js";
import { CallReader } from "../CallReader.js";
import { CapturedCaller } from "../CapturedCaller.js";
import { Enforcement } from "../Enforcement.js";
import { RequestHolder, httpForwardHandler, registerHttpActions } from "../ForwardHandler.js";
import { GatewayBanner } from "../GatewayBanner.js";
import { GatewayRecorder } from "../GatewayRecorder.js";
import { GovernedRequests } from "../GovernedRequests.js";
import { GrantExecution } from "../GrantExecution.js";
import { HeldResumption } from "../HeldResumption.js";
import { HoldRegister } from "../HoldRegister.js";
import { IntentBinder } from "../IntentBinder.js";
import { McpSessions } from "../McpSessions.js";
import { McpSignIn } from "../McpSignIn.js";
import { MoneyReleases } from "../MoneyReleases.js";
import { OwnPolicyApprovals } from "../OwnPolicyApprovals.js";
import { PendingReads } from "../PendingReads.js";
import { RequestCustody } from "../RequestCustody.js";
import { RetryRecords } from "../RetryRecords.js";
import { ShadowObserver } from "../ShadowObserver.js";
import { ShadowReports } from "../ShadowReports.js";
import { SubjectGate } from "../SubjectGate.js";
import { TargetReader } from "../TargetReader.js";
import { TargetWatch } from "../TargetWatch.js";
import { TenantDoor } from "../TenantDoor.js";
import { UpstreamFailures } from "../UpstreamFailures.js";
import { UpstreamRelay } from "../UpstreamRelay.js";
import type { GatewayParts } from "./GatewayParts.js";

/** The gateway's own parts, wired: what the facade hands each of its calls to. */
export interface GatewayServices {
  readonly fingerprint: DeploymentFingerprint;
  readonly actionSpace: ActionSpaceDrift;
  readonly activation: ActivationFunnel;
  readonly recorder: GatewayRecorder;
  readonly reports: ShadowReports;
  readonly door: TenantDoor;
  readonly agentGate: AgentGate;
  readonly calls: CallReader;
  readonly subjects: SubjectGate;
  readonly relay: UpstreamRelay;
  readonly retries: RetryRecords;
  readonly holds: HoldRegister;
  readonly approvals: OwnPolicyApprovals;
  readonly resumption: HeldResumption;
  readonly governed: GovernedRequests;
  readonly acceptance: AcceptanceDesk;
  readonly observing: PendingReads;
  readonly banner: GatewayBanner;
  readonly signIn: McpSignIn;
  readonly mcp: McpHttpFront | null;
  /** Each stops persisting one chain's head. */
  readonly stopFollowing: (() => void)[];
}

/** Connects the gateway's classes to one another, in the one order they can be built in. */
export class GatewayWiring {
  public static of(parts: GatewayParts): GatewayServices {
    const { config, agents, boundary, clock, metrics, security, upstream, version, workload } =
      parts;
    const callers = new CapturedCaller(config, agents);
    const recorder = new GatewayRecorder(
      config,
      parts.io,
      parts.demo !== null,
      parts.chain,
      parts.emitLine,
      callers,
      clock,
    );
    const reports = new ShadowReports(config, recorder, clock);
    const digestKey = IntentBinder.digestKeyOf(config);
    const exposure = GatewayWiring.exposureGate(parts, recorder);
    const fingerprint = deploymentFingerprint(config, {
      version,
      imageDigest: workload?.digest ?? null,
    });
    metrics.fingerprint.set(1, { digest: fingerprint.digest });
    const actionSpace = new ActionSpaceDrift(
      fingerprint.document.action_manifest_digest,
      (release, decision) =>
        recorder.link({
          event: "ACTION_SPACE_DRIFT",
          fingerprint: fingerprint.digest,
          loaded: fingerprint.document.action_manifest_digest,
          release,
          decision_id: decision.decisionId,
        }),
    );
    // Every first decision, observed or enforced, passes the action-space
    // check before it is used; the check only reports.
    const decides = actionSpace.observing(parts.decider);
    // The loader allows an intent over five minutes only for a hold the
    // policy routes; the capture takes the window it was given.
    const capture = new IntentCapture({
      audit: parts.audit,
      ttlSeconds: config.intentTtlSeconds,
      maxTtlSeconds: config.intentTtlSeconds,
    });
    const holds = new HoldRegister(config, recorder, metrics, clock);
    const retries = new RetryRecords(config, callers, recorder, metrics, clock);
    const door = new TenantDoor(config, metrics, security, clock);
    // A funnel handed on keeps reporting through the gateway that made it:
    // the same tenant's output, so a milestone is still reported once.
    const activation =
      parts.activation ??
      new ActivationFunnel(
        (milestone, at) => recorder.report({ event: "ACTIVATION", milestone, at }),
        clock,
      );
    const holder = new RequestHolder();
    const registry = registerHttpActions(
      new ActionRegistry(),
      parts.routes.actions(),
      httpForwardHandler(upstream, holder, digestKey),
    );
    // The executor refuses an intent captured through another boundary: an
    // authority issued at one door is not presentable at the next.
    const executor = new SafeExecutor(registry, parts.verifier, parts.audit, {
      boundaryId: boundary.boundaryId,
      ...(workload?.digest === undefined ? {} : { workloadDigest: workload.digest }),
    });
    const shadow =
      config.authority.mode === "SHADOW"
        ? new ShadowPipeline(decides, { audit: parts.audit, timeoutMs: config.authority.timeoutMs })
        : null;
    const resolver =
      config.authority.mode === "ENFORCEMENT"
        ? new EscalationResolver(config.escalation, parts.gate, parts.audit, {}, null, decides)
        : null;
    const calls = new CallReader(config, parts.routes);
    const custody = new RequestCustody(config);
    const observing = new PendingReads();
    const agentGate = new AgentGate(
      config,
      agents,
      callers,
      upstream,
      recorder,
      security,
      metrics,
      clock,
    );
    const failures = new UpstreamFailures(config, agentGate, security);
    const profile = calls.profile();
    // A shadow gateway changes nothing about a call, so it reads nothing for one.
    const reader =
      resolver === null || profile === null
        ? null
        : new TargetReader({
            profile,
            upstream,
            clock,
            failure: (error) => failures.failureOf(error).code,
          });
    const { journal } = parts;
    const stopFollowing =
      journal === null
        ? []
        : [
            journal.follow(parts.evidence, security),
            journal.follow(parts.chain, security),
            journal.follow(security.chain, security),
          ];
    const subjects = new SubjectGate(
      config,
      parts.sessions,
      calls,
      agentGate,
      upstream,
      failures,
      recorder,
      metrics,
      clock,
    );
    const relay = new UpstreamRelay(
      upstream,
      agentGate,
      subjects,
      failures,
      recorder,
      metrics,
      clock,
    );
    const binder = new IntentBinder(
      config,
      capture,
      calls,
      custody,
      agents,
      boundary,
      workload,
      digestKey,
      clock,
    );
    const acceptance = new AcceptanceDesk(
      config,
      parts.acceptance,
      parts.secrets,
      parts.routes,
      calls,
      binder,
      callers,
      observing,
      boundary,
      fingerprint,
      recorder,
      clock,
    );
    if (acceptance.runs !== null) recorder.follow(acceptance.runs);
    const targets = new TargetWatch(config, reader, calls, observing, recorder, metrics, clock);
    const releases = new MoneyReleases(config, exposure, agents, calls, recorder, metrics);
    const execution = new GrantExecution(
      executor,
      holder,
      custody,
      agentGate,
      callers,
      subjects,
      targets,
      reader,
      parts.effects,
      releases,
      exposure,
      retries,
      recorder,
      metrics,
      clock,
    );
    const mcpLocal = GatewayWiring.mcpLocal(parts, decides, recorder);
    const approvals = new OwnPolicyApprovals(
      config,
      holds,
      custody,
      callers,
      targets,
      execution,
      parts.edge?.grants,
      mcpLocal,
      recorder,
      metrics,
      clock,
    );
    const observer = new ShadowObserver(
      config,
      shadow,
      upstream,
      agentGate,
      callers,
      subjects,
      failures,
      releases,
      reports,
      observing,
      recorder,
      metrics,
      clock,
    );
    const enforcement = new Enforcement(
      config,
      resolver,
      executor,
      execution,
      approvals,
      holds,
      custody,
      targets,
      calls,
      agentGate,
      failures,
      relay,
      activation,
      recorder,
      metrics,
      clock,
    );
    const governed = new GovernedRequests(
      agents,
      agentGate,
      callers,
      subjects,
      retries,
      targets,
      releases,
      parts.guardrail,
      binder,
      acceptance,
      shadow,
      observer,
      enforcement,
      activation,
      recorder,
      metrics,
      clock,
    );
    const resumption = new HeldResumption(
      config,
      agentGate,
      callers,
      holds,
      approvals,
      resolver,
      execution,
      recorder,
      metrics,
      clock,
    );
    const banner = new GatewayBanner(
      config,
      version,
      parts.demo !== null,
      parts.edge !== null,
      boundary,
      workload,
      fingerprint,
      parts.replaced,
      agents,
      activation,
      reports,
      recorder,
      clock,
    );
    const signIn = new McpSignIn(config, agents, agentGate, parts.sessions);
    const mcp =
      parts.mcp === null || config.mcp === null
        ? null
        : new McpSessions(
            config,
            capture,
            parts.guardrail,
            boundary,
            workload,
            shadow,
            resolver,
            mcpLocal,
            approvals,
            agents,
            signIn,
            recorder,
            version,
            clock,
          ).front(config.mcp, parts.mcp, {
            authority: decides,
            verifier: parts.verifier,
            audit: parts.audit,
          });
    return {
      fingerprint,
      actionSpace,
      activation,
      recorder,
      reports,
      door,
      agentGate,
      calls,
      subjects,
      relay,
      retries,
      holds,
      approvals,
      resumption,
      governed,
      acceptance,
      observing,
      banner,
      signIn,
      mcp,
      stopFollowing,
    };
  }

  /** The cumulative-limit check, when a route releases money; null otherwise. */
  private static exposureGate(parts: GatewayParts, recorder: GatewayRecorder): ExposureGate | null {
    const { config, agents, exposureLedger, metrics } = parts;
    return exposureLedger === null
      ? null
      : new ExposureGate({
          ledger: exposureLedger,
          orgId: config.authority.tenantId,
          actorType: config.actor.type,
          ...(agents === null ? {} : { otherActorTypes: [AGENT_ACTOR_TYPE] }),
          evidence: (fields) => {
            recorder.link(fields);
          },
          count: (outcome) => metrics.exposure.inc({ outcome }),
        });
  }

  /**
   * With your own policy enforced and an `mcp` section: the calls `/mcp`
   * holds for `agentsafe approve` or `deny`, shared by every agent session;
   * null otherwise.
   */
  private static mcpLocal(
    parts: GatewayParts,
    decides: DecisionAuthority,
    recorder: GatewayRecorder,
  ): LocalEscalation | null {
    const { config, edge, clock } = parts;
    return config.mcp === null ||
      !config.authority.ownPolicy ||
      config.authority.mode !== "ENFORCEMENT" ||
      edge === null
      ? null
      : new LocalEscalation({
          authority: decides,
          grants: edge.grants,
          link: (fields) => {
            recorder.link(fields);
          },
          clock,
        });
  }
}
