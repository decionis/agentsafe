import type { GatewayMode } from "./GatewayTerms.js";
import type { RouteConfig } from "./SectionTypes.js";

/** The file `agentsafe init` writes: the smallest working configuration, commented. */
export function renderConfigFile(options: {
  readonly upstream: string;
  readonly listen: string;
  readonly mode: GatewayMode;
  readonly workspace?: { readonly endpoint: string; readonly tenantId: string };
  /** Who decides, when no workspace is named: `decionis` where a key is at hand, else `demo`. */
  readonly authority?: "decionis" | "demo";
  readonly routes: readonly RouteConfig[];
}): string {
  const routes =
    options.routes.length === 0
      ? [
          "  # Name the consequential actions. Until a route names one, every",
          "  # POST, PUT, PATCH and DELETE is governed as http.<method>.",
          "  routes: []",
          "  #  - path: /payments/**",
          "  #    action: payment.create",
          "  #    methods: [POST]",
        ]
      : [
          "  routes:",
          ...options.routes.flatMap((route) => [
            `    - path: ${route.path}`,
            `      action: ${route.action}`,
            `      methods: [${route.methods.join(", ")}]`,
            ...(route.policyId === undefined
              ? []
              : [`      policyId: ${JSON.stringify(route.policyId)}`]),
            ...(route.policyVersion === undefined
              ? []
              : [`      policyVersion: ${JSON.stringify(route.policyVersion)}`]),
          ]),
        ];
  return [
    "# AgentSafe gateway configuration. Precedence: command-line flags, then",
    "# environment variables, then this file, then the defaults.",
    "version: 2",
    "",
    "gateway:",
    `  listen: "${options.listen}"`,
    `  upstream: ${JSON.stringify(options.upstream)}`,
    "",
    "authority:",
    ...(options.workspace
      ? [
          "  kind: decionis",
          `  endpoint: ${JSON.stringify(options.workspace.endpoint)}`,
          `  tenantId: ${JSON.stringify(options.workspace.tenantId)}`,
        ]
      : [
          "  # Who decides. demo is a synthetic policy on loopback, refused in",
          "  # production. policy is your own signed policy (policyBundle and",
          "  # trustJwks, both absolute paths). decionis needs DECIONIS_API_KEY.",
          `  kind: ${options.authority ?? "demo"}`,
        ]),
    `  mode: ${options.mode.toLowerCase()}`,
    "  failurePolicy: failClosed",
    "",
    "identity:",
    "  # Whether every request must carry an agent's verified token. true needs",
    "  # identity.issuers and identity.agents (docs/gateway/agent-identity.md).",
    "  required: false",
    "",
    "interception:",
    "  http: true",
    "  # An unsafe request no route names is governed; say passthrough to narrow.",
    "  unmatched: govern",
    ...routes,
    "",
    "presence:",
    "  # Decionis orchestrates the human ceremony on an ESCALATE when this is",
    "  # true and approverId names who approves; the gateway holds otherwise.",
    "  managed: false",
    "",
    "evidence:",
    "  enabled: true",
    "",
  ].join("\n");
}
