import type { AgentGate } from "./AgentGate.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { SubjectGate } from "./SubjectGate.js";
import type { Upstream } from "./Upstream.js";
import type { UpstreamFailures } from "./UpstreamFailures.js";

/** Sends a request on as it came, outside any decision, and relays what came back. */
export class UpstreamRelay {
  public constructor(
    private readonly upstream: Upstream,
    private readonly agentGate: AgentGate,
    private readonly subjects: SubjectGate,
    private readonly failures: UpstreamFailures,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /**
   * A request that is not consequential: forwarded unchanged, counted, not
   * evaluated, and relayed as `PASSTHROUGH`, so a caller can tell an answer
   * that came through the gateway from one that never reached it.
   */
  public async passthrough(request: InterceptedRequest): Promise<GatewayResponse> {
    const agent = await this.agentGate.agentOf(request.headers);
    if (agent !== null && "refused" in agent) {
      const action = `http.${request.method.toLowerCase()}`;
      return this.agentGate.agentRefused(request, action, agent.refused, agent.agent);
    }
    return await this.forwardUnchanged(
      request,
      { "agentsafe-execution": "PASSTHROUGH" },
      async () =>
        await this.agentGate.tokenFor(
          request,
          async () => await this.agentGate.readerStopped(agent),
        ),
    );
  }

  /**
   * Forwards a request as it came, counted as a passthrough, and relays the
   * answer with the gateway's own headers; a failure is the gateway's own
   * response, which carries its own.
   */
  public async forwardUnchanged(
    request: InterceptedRequest,
    extra: Readonly<Record<string, string>>,
    token: () => Promise<string | null>,
  ): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "passthrough" });
    this.recorder.count("passthrough");
    const startedAt = this.clock();
    try {
      const result = await this.upstream.send(
        request.method.toUpperCase(),
        request.path,
        request.search,
        this.upstream.headersFor(request, {}, await token()),
        request.body,
        this.upstream.signal(),
      );
      this.metrics.observeForwardLatency(this.clock() - startedAt);
      return this.subjects.answer(request, result, extra);
    } catch (error) {
      return GatewayAnswer.failed(this.failures.failureOf(error));
    }
  }
}
