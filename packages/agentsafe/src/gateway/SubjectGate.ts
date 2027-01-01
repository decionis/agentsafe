import type {
  ApiOperationDefinition,
  ApiSubjectCheck,
  JsonValue,
} from "@decionis/agent-safe-pipeline";
import type { AgentGate } from "./AgentGate.js";
import type { CallReader } from "./CallReader.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { PlanQuery } from "./RouteTable.js";
import type { SessionRefusal, SubjectSession, SubjectSessions } from "./SubjectSessions.js";
import type { Upstream, UpstreamResult } from "./Upstream.js";
import type { UpstreamFailures } from "./UpstreamFailures.js";

/** What a governed request's answer is checked against: its session, and the operation that names the answer's subject. */
interface AnswerScope {
  readonly session: SubjectSession;
  readonly operation: string;
  readonly action: string;
}

/**
 * The gate for the people agents act for: the session a request presents,
 * the reads checked against its subject, and the answers withheld when they
 * name another.
 */
export class SubjectGate {
  /**
   * For each governed request whose operation names where the subject sits
   * in its answer: the session and operation the answer is checked against,
   * wherever it is relayed (enforced, observed in shadow, forwarded failing
   * open, or after a resumed escalation, which holds the same request).
   */
  private readonly answerScopes = new WeakMap<InterceptedRequest, AnswerScope>();

  public constructor(
    private readonly config: GatewayConfig,
    private readonly sessions: SubjectSessions | null,
    private readonly calls: CallReader,
    private readonly agentGate: AgentGate,
    private readonly upstream: Upstream,
    private readonly failures: UpstreamFailures,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /** The session a request presents, when the gateway pins subjects; null when it presents none. */
  public async sessionOf(
    request: InterceptedRequest,
  ): Promise<SubjectSession | SessionRefusal | null> {
    return this.sessions === null ? null : await this.sessions.resolve(request.headers);
  }

  /** What this request's answer is checked against, wherever it is relayed. */
  public scope(request: InterceptedRequest, scope: AnswerScope): void {
    this.answerScopes.set(request, scope);
  }

  /**
   * A read a profile operation names, checked against the session's subject
   * and never decided. Before it is sent: the request must present a session
   * that stands, and when the operation says where the subject sits in the
   * call, it must be the session's. After: when the operation says where the
   * subject sits in each item of a successful answer, every item must name
   * the session's subject, or the whole answer is refused and none of it is
   * relayed; nothing is filtered, since a partial answer would look complete.
   * An answer that is not a success is relayed as it came. Every refusal is
   * a reason code and a line on the gateway's evidence chain.
   */
  public async check(request: InterceptedRequest, operationId: string): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "checked" });
    this.recorder.count("checked");
    const profile = this.calls.profile();
    const operation = profile?.operation(operationId) ?? null;
    if (profile === null || operation === null) {
      return this.subjectRefused(request, operationId, null, "READ_OPERATION_UNMATCHED", null);
    }
    const agent = await this.agentGate.agentOf(request.headers);
    if (agent !== null && "refused" in agent) {
      return this.agentGate.agentRefused(request, operation.action, agent.refused, agent.agent);
    }
    const session = await this.sessionOf(request);
    if (session === null || typeof session === "string") {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        session ?? "SUBJECT_SESSION_REQUIRED",
        null,
      );
    }
    const query = SubjectGate.strictQuery(request.search);
    if (query === null) {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        "QUERY_PARAMETER_REFUSED",
        session,
      );
    }
    const matched = profile.match({ method: request.method, path: request.path, query });
    if (matched === null || matched.operation !== operationId) {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        "READ_OPERATION_UNMATCHED",
        session,
      );
    }
    const asked = profile.checkRequest(matched, query, session.subject);
    if (asked !== "MATCH") {
      return this.subjectRefused(request, operation.action, operationId, asked, session);
    }
    let result: UpstreamResult;
    try {
      result = await this.upstream.send(
        request.method.toUpperCase(),
        request.path,
        request.search,
        this.upstream.headersFor(
          request,
          {},
          await this.agentGate.tokenFor(
            request,
            async () => await this.agentGate.readerStopped(agent),
          ),
        ),
        request.body,
        this.upstream.signal(),
      );
    } catch (error) {
      return GatewayAnswer.failed(this.failures.failureOf(error));
    }
    const answered = this.answerRefusal(operationId, session, result);
    if (answered !== null) {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        answered,
        session,
        result.status,
      );
    }
    return GatewayAnswer.relay(result, {
      "agentsafe-execution": "PASSTHROUGH",
      "agentsafe-subject": "CHECKED",
    });
  }

  /**
   * Why a successful answer may not be relayed for this session, or null when
   * it may: every item the operation's response pointer reaches must name the
   * session's subject, and beside a list only the envelope's keys may stand.
   * An answer that is not a success is relayed as it came.
   */
  private answerRefusal(
    operationId: string,
    session: SubjectSession,
    result: UpstreamResult,
  ): ApiSubjectCheck | null {
    if (result.status < 200 || result.status >= 300) return null;
    let body: JsonValue | undefined;
    try {
      body =
        result.body.length === 0
          ? undefined
          : (JSON.parse(result.body.toString("utf8")) as JsonValue);
    } catch {
      body = undefined;
    }
    const answered =
      this.calls.profile()?.checkResponse(operationId, body, session.subject) ?? null;
    return answered === null || answered === "MATCH" ? null : answered;
  }

  /**
   * A forwarded answer, relayed: as it came, or, when the request's operation
   * names where the subject sits in its answer and the answer names another
   * subject, withheld. The effect, if any, has happened; the response says
   * the call reached the upstream (`WITHHELD`) and with what status, so a
   * caller never takes it for a call that was not made.
   */
  public answer(
    request: InterceptedRequest,
    result: UpstreamResult,
    extra: Readonly<Record<string, string>>,
  ): GatewayResponse {
    const scope = this.answerScopes.get(request);
    const refused =
      scope === undefined ? null : this.answerRefusal(scope.operation, scope.session, result);
    if (scope !== undefined && refused !== null) {
      return this.subjectRefused(
        request,
        scope.action,
        scope.operation,
        refused,
        scope.session,
        result.status,
      );
    }
    return GatewayAnswer.relay(result, extra);
  }

  /** The profile operation that named a governed call, when the gateway pins subjects and it names one; else null. */
  public scopedOperation(
    request: InterceptedRequest,
    action: string,
  ): ApiOperationDefinition | null {
    if (this.sessions === null) return null;
    const matched = this.calls.profileMatch(request);
    if (matched === null || matched.action !== action) return null;
    const operation = this.calls.profile()?.operation(matched.operation) ?? null;
    return operation?.subject === undefined ? null : operation;
  }

  /**
   * A checked read's query, decoded as RFC 3986 writes it: each name and
   * value percent-decoded once, and a `+` refused rather than read as a space
   * or a plus, since an upstream may read it either way and a subject check
   * must see what the upstream sees. Null when a component does not decode,
   * holds a `+`, or is a name the intent contract forbids.
   */
  private static strictQuery(search: string): PlanQuery | null {
    const query: Record<string, string | string[]> = {};
    const text = search.startsWith("?") ? search.slice(1) : search;
    for (const pair of text.split("&")) {
      if (pair === "") continue;
      if (pair.includes("+")) return null;
      const at = pair.indexOf("=");
      let name: string;
      let value: string;
      try {
        name = decodeURIComponent(at === -1 ? pair : pair.slice(0, at));
        value = at === -1 ? "" : decodeURIComponent(pair.slice(at + 1));
      } catch {
        return null;
      }
      if (name === "__proto__" || name === "constructor" || name === "prototype") return null;
      const current = query[name];
      query[name] =
        current === undefined
          ? value
          : Array.isArray(current)
            ? [...current, value]
            : [current, value];
    }
    return query;
  }

  /**
   * RFC 8693 token exchange at the gateway: the identity provider's subject
   * token in, a session token for this gateway out. The answer is the RFC's,
   * never cached; issuing and refusing are both lines on the evidence chain,
   * with the session's short digest and never a token or the subject.
   */
  public async exchange(form: URLSearchParams): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "control" });
    if (this.sessions === null) {
      return GatewayAnswer.oauth(404, {
        error: "invalid_request",
        error_description: "SUBJECT_NOT_CONFIGURED",
      });
    }
    const answer = await this.sessions.exchange(form);
    if (answer.status === 200) {
      this.recorder.link({
        event: "SUBJECT_SESSION_ISSUED",
        session: answer.session.id,
        expires_at: new Date(answer.session.expiresAt).toISOString(),
      });
      return GatewayAnswer.oauth(200, answer.body);
    }
    this.recorder.link({
      event: "SUBJECT_SESSION_REFUSED",
      reason_codes: [answer.body.error_description],
    });
    return GatewayAnswer.oauth(answer.status, answer.body);
  }

  /**
   * A subject refusal: the gateway's own answer, a report line and a line on
   * the evidence chain naming the operation, the reason and the session by
   * its short digest. `WITHHELD`, with the upstream's status, when the call
   * reached the upstream and its answer was not relayed; `NOT_FORWARDED`
   * otherwise.
   */
  public subjectRefused(
    request: InterceptedRequest,
    action: string,
    operation: string | null,
    code: string,
    session: SubjectSession | null,
    upstreamStatus: number | null = null,
  ): GatewayResponse {
    const execution = upstreamStatus === null ? "NOT_FORWARDED" : "WITHHELD";
    const status =
      code === "SUBJECT_TOKEN_AMBIGUOUS"
        ? 400
        : code === "SUBJECT_SESSION_REQUIRED" ||
            code === "SUBJECT_SESSION_INVALID" ||
            code === "SUBJECT_TOKEN_INVALID"
          ? 401
          : 403;
    this.metrics.requests.inc({ kind: "subject_refused" });
    this.recorder.count("subject_refused");
    this.recorder.link({
      event: "SUBJECT_REFUSED",
      operation,
      reason_codes: [code],
      session: session?.id ?? null,
      execution,
    });
    this.recorder.report({
      event: "INTERCEPTED",
      at: new Date(this.clock()).toISOString(),
      method: request.method.toUpperCase(),
      path: request.path,
      action,
      state: "REFUSED",
      verdict: null,
      reason_codes: [code],
      execution,
      mode: this.config.authority.mode,
      authority: this.recorder.authorityName,
      intent_id: null,
      intent_hash: null,
      decision_id: null,
      dossier_id: null,
      upstream_status: upstreamStatus,
      finalization: null,
      latency_ms: 0,
      authority_ms: null,
    });
    return GatewayAnswer.own(
      status,
      {
        state: "REFUSED",
        verdict: null,
        reason_codes: [code],
        execution,
        ...(upstreamStatus === null ? {} : { upstream_status: upstreamStatus }),
      },
      status === 401 ? { "www-authenticate": "AgentSafe-Session" } : {},
    );
  }
}
