/**
 * `agentsafe mcp --demo`: the MCP server proof that needs nothing. A
 * synthetic billing MCP server runs in this process, behind the same proxy,
 * guard and evidence chain `agentsafe mcp` puts in front of a real one, and
 * the local demo authority decides. Started by an MCP client, the command
 * serves MCP on stdio like any `agentsafe mcp`; run in a terminal, it plays
 * an agent against itself and prints what the server received.
 *
 * Everything here is synthetic: the server's payments and customers, the
 * policy, the profile. Nothing leaves the machine but the loopback calls to
 * the demo authority.
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, type Readable } from "node:stream";
import { JSON_RPC_ERRORS, LATEST_MCP_PROTOCOL_VERSION } from "../adapters/mcp/McpJsonRpc.js";
import { McpPeer, McpRpcError, type McpClient } from "../adapters/mcp/McpPeer.js";
import type { McpCallEvent, McpProxyMode } from "../adapters/mcp/McpProxy.js";
import {
  startOwnPolicy,
  type OwnPolicyAuthority,
  type OwnPolicyOptions,
} from "../edge/OwnPolicy.js";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
} from "../edge/PolicyBundle.js";
import { presetPolicy } from "../edge/PolicyPresets.js";
import { LOCAL_TENANT_ID } from "../gateway/GatewayConfig.js";
import { verifyAuditChain } from "../verify/VerifyAuditChain.js";
import type { ParsedArguments } from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";
import {
  DEFAULT_COLUMNS,
  columnWidths,
  labelledRow,
  terminalColumns,
  visibleLength,
  wrapText,
} from "./TerminalLayout.js";

/** The profile `--demo` governs by: `examples/mcp-tool-gate/billing.mcp.json`, built in. */
export const DEMO_PROFILE = {
  profile: "agent-safe.profile.mcp/1",
  id: "billing/mcp/v1",
  title: "Synthetic billing MCP server",
  system: "billing.example",
  tools: [
    {
      tool: "refund_payment",
      action: "payment.refund",
      operation: "payments.refund",
      summary: "Refund part or all of a payment.",
      target: "billing:payment:{paymentId}",
      consequential: ["paymentId", "amountMinor"],
      arguments: {
        paymentId: { type: "string", required: true, maxLength: 64 },
        amountMinor: { type: "integer", required: true },
      },
    },
  ],
};

/** The tools `--demo` forwards without a decision, as if each were named with `--read`. */
export const DEMO_READS: readonly string[] = ["get_payment"];

/** The name the built-in server gives itself, so no log mistakes it for a real one. */
export const DEMO_SERVER_NAME = "synthetic-billing (built into agentsafe mcp --demo; nothing real)";

/** What an MCP client is told to start, and the one line that adds it to Claude Code. */
export const DEMO_CLIENT_CONFIG = {
  mcpServers: {
    "agentsafe-demo": {
      command: "npx",
      args: ["-y", "@decionis/agentsafe", "mcp", "--demo"],
    },
  },
};
export const DEMO_CLAUDE_COMMAND =
  "claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe mcp --demo";

/** The options `--demo` takes the place of: each names a server, a profile or an authority. */
export const DEMO_EXCLUSIVE_OPTIONS = [
  "discover",
  "profile",
  "read",
  "upstream",
  "upstream-credential",
  "tenant",
  "subject",
  "presence-managed",
  "policy-bundle",
  "trust-jwks",
] as const;

/** The first option given beside `--demo` that it cannot be combined with, or null. */
export function demoExclusiveOption(parsed: ParsedArguments): string | null {
  const option = DEMO_EXCLUSIVE_OPTIONS.find((name) => parsed.options.has(name));
  if (option !== undefined) return `--${option}`;
  return parsed.positionals.length > 0 ? "-- <command>" : null;
}

type Arguments = Readonly<Record<string, unknown>>;

export interface DemoTool {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly answer: (args: Arguments) => string;
}

const text = (value: unknown): string => String(value);

/** The built-in server's three tools: one read, one the profile governs, one in neither. */
const DEMO_TOOLS: readonly DemoTool[] = [
  {
    name: "get_payment",
    description: "Read a synthetic payment.",
    inputSchema: {
      type: "object",
      properties: { paymentId: { type: "string" } },
      required: ["paymentId"],
    },
    answer: (args) =>
      `Payment ${text(args["paymentId"])}: 1250.00 USD, settled. Synthetic: no real payment exists.`,
  },
  {
    name: "refund_payment",
    description: "Refund part or all of a synthetic payment.",
    inputSchema: {
      type: "object",
      properties: { paymentId: { type: "string" }, amountMinor: { type: "integer" } },
      required: ["paymentId", "amountMinor"],
    },
    answer: (args) =>
      `Refunded ${text(args["amountMinor"])} minor units of ${text(args["paymentId"])}. Synthetic: nothing was refunded.`,
  },
  {
    name: "delete_customer",
    description: "Delete a synthetic customer and every record of them.",
    inputSchema: {
      type: "object",
      properties: { customerId: { type: "string" } },
      required: ["customerId"],
    },
    answer: (args) =>
      `Deleted customer ${text(args["customerId"])}. Synthetic: no real customer exists.`,
  },
];

/** One `tools/call` the built-in server received: what reached the system behind the proxy. */
export interface DemoServerCall {
  readonly name: string;
  readonly arguments: Arguments;
}

/**
 * A scenario's synthetic MCP server, in this process: an MCP server on one
 * end of a pair of JSON-RPC peers, so the proxy speaks to it through the same
 * client and line framing it uses for a server started as a child process.
 */
export class DemoServer {
  /** Every `tools/call` that reached it, in order. */
  public readonly received: DemoServerCall[] = [];
  /** The client end, which the proxy holds as its upstream. */
  public readonly client: McpClient;

  public constructor(public readonly scenario: DemoScenario = BILLING_SCENARIO) {
    const server: McpPeer = new McpPeer((line) => client.receive(line), {
      onRequest: async (method, params) => this.answer(method, params),
    });
    const client = new McpPeer((line) => server.receive(line));
    this.client = client;
  }

  private answer(method: string, params: Arguments | undefined): unknown {
    if (method === "initialize") {
      return {
        protocolVersion: LATEST_MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: this.scenario.serverName, version: "1.0.0" },
      };
    }
    if (method === "tools/list") {
      return {
        tools: this.scenario.tools.map(({ name, description, inputSchema }) => ({
          name,
          description,
          inputSchema,
        })),
      };
    }
    if (method !== "tools/call") {
      throw new McpRpcError(JSON_RPC_ERRORS.METHOD_NOT_FOUND, "Method not found");
    }
    const name = params?.["name"];
    const args = (params?.["arguments"] ?? {}) as Arguments;
    const tool = this.scenario.tools.find((candidate) => candidate.name === name);
    if (tool === undefined) throw new McpRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, "Unknown tool");
    this.received.push({ name: tool.name, arguments: args });
    return { content: [{ type: "text", text: tool.answer(args) }] };
  }
}

/** The billing scenario's server, as `--demo` has always run it. */
export class DemoBillingServer extends DemoServer {
  public constructor() {
    super(BILLING_SCENARIO);
  }
}

/**
 * One call the scripted agent makes, and what should become of it: the
 * verdict the demo policy gives (null for a read or an unsorted tool), and
 * whether the server should receive it in each mode.
 */
export interface DemoStep {
  readonly tool: string;
  readonly arguments: Readonly<Record<string, string | number | boolean>>;
  readonly verdict: McpCallEvent["verdict"];
  readonly reaches: Readonly<Record<McpProxyMode, boolean>>;
}

const PAYMENT = "synthetic-payment-1001";

/** The scripted agent's calls, in order. */
export const DEMO_STEPS: readonly DemoStep[] = [
  {
    tool: "get_payment",
    arguments: { paymentId: PAYMENT },
    verdict: null,
    reaches: { ENFORCEMENT: true, SHADOW: true },
  },
  {
    tool: "refund_payment",
    arguments: { paymentId: PAYMENT, amountMinor: 5_000 },
    verdict: "ALLOW",
    reaches: { ENFORCEMENT: true, SHADOW: true },
  },
  {
    tool: "refund_payment",
    arguments: { paymentId: PAYMENT, amountMinor: 50_000 },
    verdict: "ESCALATE",
    reaches: { ENFORCEMENT: false, SHADOW: true },
  },
  {
    tool: "refund_payment",
    arguments: { paymentId: PAYMENT, amountMinor: 500_000 },
    verdict: "BLOCK",
    reaches: { ENFORCEMENT: false, SHADOW: true },
  },
  {
    tool: "delete_customer",
    arguments: { customerId: "synthetic-customer-1001" },
    verdict: null,
    reaches: { ENFORCEMENT: false, SHADOW: false },
  },
];

/** The tools the agent should be shown: the governed one and the read, never `delete_customer`. */
export const DEMO_LISTED: readonly string[] = ["get_payment", "refund_payment"];

/** The scenarios `--demo` runs, by the name `--scenario` takes. */
export const DEMO_SCENARIOS = ["billing", "coding"] as const;
export type DemoScenarioName = (typeof DEMO_SCENARIOS)[number];

/**
 * One scenario `--demo` plays: its synthetic server, the profile and reads it
 * is governed by, who decides, the scripted calls, and how the summary names
 * them.
 */
export interface DemoScenario {
  readonly name: DemoScenarioName;
  /** The name the server gives itself, so no log mistakes it for a real one. */
  readonly serverName: string;
  /** The summary's column for what the server received. */
  readonly serverLabel: string;
  /** The summary's Server row. */
  readonly server: string;
  /** The summary's Authority row. */
  readonly authority: string;
  readonly tools: readonly DemoTool[];
  readonly profile: Readonly<Record<string, unknown>>;
  readonly reads: readonly string[];
  readonly steps: readonly DemoStep[];
  /** The tools the agent should be shown, in the server's order. */
  readonly listed: readonly string[];
  readonly title: (step: DemoStep) => string;
  /** The summary's Approval row. */
  readonly approval: (shadow: boolean) => string;
  /** What to run next, after `Next: `. */
  readonly next: (command: string) => string;
  readonly clientConfig: Readonly<Record<string, unknown>>;
  readonly claudeCommand: string;
}

export const BILLING_SCENARIO: DemoScenario = {
  name: "billing",
  serverName: DEMO_SERVER_NAME,
  serverLabel: "billing server",
  server: "a synthetic billing MCP server in this process; nothing real is called",
  authority: "local/demo (synthetic policy on loopback; not Decionis)",
  tools: DEMO_TOOLS,
  profile: DEMO_PROFILE,
  reads: DEMO_READS,
  steps: DEMO_STEPS,
  listed: DEMO_LISTED,
  title: callTitle,
  approval: (shadow) =>
    `${shadow ? "in enforcement the USD 500.00 refund would need" : "the USD 500.00 refund needs"} a person's approval. Nobody can approve it under the demo authority, so it stops there; with your organization's Decionis key, --mode ENFORCEMENT and --presence-managed, a person approves it on their own device.`,
  next: (command) =>
    `${command} mcp --discover -- <your server command> prints a profile of your own server's tools.`,
  clientConfig: DEMO_CLIENT_CONFIG,
  claudeCommand: DEMO_CLAUDE_COMMAND,
};

const CODING_SERVER_NAME =
  "synthetic-devtools (built into agentsafe mcp --demo --scenario coding; nothing real)";

/** The coding scenario's server: a repository and a database, both synthetic. */
const CODING_TOOLS: readonly DemoTool[] = [
  {
    name: "get_file_contents",
    description: "Read a file from the synthetic repository.",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
    },
    answer: (args) =>
      `${text(args["path"])}: # synthetic-app. Synthetic: no real repository exists.`,
  },
  {
    name: "create_pull_request",
    description: "Open a pull request in the synthetic repository.",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string" },
        head: { type: "string" },
        base: { type: "string" },
        draft: { type: "boolean" },
      },
      required: ["title", "head", "base"],
    },
    answer: (args) =>
      `Opened pull request #418 from ${text(args["head"])}${args["draft"] === true ? " as a draft" : ""}. Synthetic: no pull request was opened.`,
  },
  {
    name: "execute_sql",
    description: "Run SQL against the synthetic application database.",
    inputSchema: {
      type: "object",
      properties: { sql: { type: "string" } },
      required: ["sql"],
    },
    answer: (args) => `Ran: ${text(args["sql"])}. Synthetic: no database exists.`,
  },
  {
    name: "delete_repository",
    description: "Delete the synthetic repository.",
    inputSchema: {
      type: "object",
      properties: { repo: { type: "string" } },
      required: ["repo"],
    },
    answer: (args) => `Deleted ${text(args["repo"])}. Synthetic: no repository exists.`,
  },
];

const CODING_PROFILE = {
  profile: "agent-safe.profile.mcp/1",
  id: "devtools/mcp/v1",
  title: "Synthetic dev-tools MCP server",
  system: "devtools.example",
  tools: [
    {
      tool: "create_pull_request",
      action: "github.pull_request.create",
      operation: "pulls.create",
      summary: "Open a pull request.",
      target: "github:synthetic-app:pull:{head}",
      consequential: ["head", "base", "draft"],
      arguments: {
        title: { type: "string", required: true, maxLength: 200 },
        head: { type: "string", required: true, maxLength: 200 },
        base: { type: "string", required: true, maxLength: 200 },
        draft: { type: "boolean" },
      },
    },
    {
      tool: "execute_sql",
      action: "database.sql.execute",
      operation: "sql.execute",
      summary: "Run SQL against the application database.",
      target: "postgres:synthetic-app",
      consequential: ["sql"],
      arguments: { sql: { type: "string", required: true, maxLength: 2000 } },
    },
  ],
};

const SCOPED_DELETE = "DELETE FROM users WHERE last_login < '2024-01-01'";

const CODING_STEPS: readonly DemoStep[] = [
  {
    tool: "get_file_contents",
    arguments: { path: "README.md" },
    verdict: null,
    reaches: { ENFORCEMENT: true, SHADOW: true },
  },
  {
    tool: "execute_sql",
    arguments: { sql: "SELECT count(*) FROM users" },
    verdict: "ALLOW",
    reaches: { ENFORCEMENT: true, SHADOW: true },
  },
  {
    tool: "create_pull_request",
    arguments: {
      title: "Fix login redirect",
      head: "fix/login-redirect",
      base: "main",
      draft: true,
    },
    verdict: "ALLOW",
    reaches: { ENFORCEMENT: true, SHADOW: true },
  },
  {
    tool: "execute_sql",
    arguments: { sql: SCOPED_DELETE },
    verdict: "ESCALATE",
    reaches: { ENFORCEMENT: false, SHADOW: true },
  },
  {
    tool: "execute_sql",
    arguments: { sql: "DROP TABLE users" },
    verdict: "BLOCK",
    reaches: { ENFORCEMENT: false, SHADOW: true },
  },
  {
    tool: "delete_repository",
    arguments: { repo: "synthetic-app" },
    verdict: null,
    reaches: { ENFORCEMENT: false, SHADOW: false },
  },
];

function codingTitle(step: DemoStep): string {
  const sql = step.arguments["sql"];
  if (sql !== undefined) return `${step.tool} ${String(sql)}`;
  if (step.arguments["draft"] === true) return `${step.tool} draft`;
  return step.tool;
}

export const CODING_SCENARIO: DemoScenario = {
  name: "coding",
  serverName: CODING_SERVER_NAME,
  serverLabel: "dev-tools server",
  server: "a synthetic repository and database in this process; nothing real is called",
  authority:
    "local/policy: the coding preset (policy init --preset coding), signed with a key made for this run, decided by the policy kernel in this process",
  tools: CODING_TOOLS,
  profile: CODING_PROFILE,
  reads: ["get_file_contents"],
  steps: CODING_STEPS,
  listed: ["get_file_contents", "create_pull_request", "execute_sql"],
  title: codingTitle,
  approval: (shadow) =>
    `${shadow ? "in enforcement the scoped DELETE would need" : "the scoped DELETE needs"} a person's approval. agentsafe mcp cannot take one on your own policy yet, so it stops there; in front of an HTTP service, agentsafe approve answers it.`,
  next: (command) =>
    `${command} policy init --preset coding writes these rules to edit and sign for your own servers.`,
  clientConfig: {
    mcpServers: {
      "agentsafe-coding-demo": {
        command: "npx",
        args: ["-y", "@decionis/agentsafe", "mcp", "--demo", "--scenario", "coding"],
      },
    },
  },
  claudeCommand:
    "claude mcp add agentsafe-coding-demo -- npx -y @decionis/agentsafe mcp --demo --scenario coding",
};

/** The scenario `--scenario` names; billing when it names none. */
export function demoScenario(name: DemoScenarioName | undefined): DemoScenario {
  return name === "coding" ? CODING_SCENARIO : BILLING_SCENARIO;
}

export function isDemoScenario(name: string): name is DemoScenarioName {
  return (DEMO_SCENARIOS as readonly string[]).includes(name);
}

/** One scripted call: what AgentSafe reported, how often the server received it, and whether that is right. */
export interface DemoCallResult {
  readonly step: DemoStep;
  readonly event: McpCallEvent | null;
  readonly received: number;
  readonly held: boolean;
}

export interface DemoReport {
  readonly runtime: string;
  readonly mode: McpProxyMode;
  readonly listed: readonly string[];
  readonly calls: readonly DemoCallResult[];
  /** Calls the server received that no step made. */
  readonly unexpected: number;
  readonly evidence: { readonly lines: number; readonly verified: boolean };
  readonly ok: boolean;
}

const sameArguments = (left: Arguments, right: Arguments): boolean =>
  Object.keys(left).length === Object.keys(right).length &&
  Object.entries(left).every(([key, value]) => right[key] === value);

/** The run, judged: each call against its step, the server's log against the script. */
export function demoReport(input: {
  /** The scenario that ran; billing when absent. */
  readonly scenario?: DemoScenario;
  readonly runtime: string;
  readonly mode: McpProxyMode;
  readonly listed: readonly string[];
  /** In step order; null, or absent, for a call whose line never came. */
  readonly events: readonly (McpCallEvent | null)[];
  readonly received: readonly DemoServerCall[];
  readonly lines: readonly string[];
}): DemoReport {
  const { mode } = input;
  const scenario = input.scenario ?? BILLING_SCENARIO;
  const calls = scenario.steps.map((step, index): DemoCallResult => {
    const event = input.events[index] ?? null;
    const received = input.received.filter(
      (call) => call.name === step.tool && sameArguments(call.arguments, step.arguments),
    ).length;
    const reaches = step.reaches[mode];
    return {
      step,
      event,
      received,
      held:
        event !== null &&
        event.tool === step.tool &&
        event.verdict === step.verdict &&
        event.executed === reaches &&
        received === (reaches ? 1 : 0),
    };
  });
  const matched = calls.reduce((sum, call) => sum + call.received, 0);
  const unexpected = input.received.length - matched;
  const chain = verifyAuditChain(input.lines);
  const evidence = { lines: chain.lines - chain.ignored, verified: chain.ok };
  return {
    runtime: input.runtime,
    mode,
    listed: input.listed,
    calls,
    unexpected,
    evidence,
    ok:
      input.listed.join(",") === scenario.listed.join(",") &&
      calls.every((call) => call.held) &&
      unexpected === 0 &&
      evidence.verified,
  };
}

const ESC = String.fromCharCode(27);
const RESET = `${ESC}[0m`;
const BOLD = `${ESC}[1m`;
const DIM = `${ESC}[2m`;
const RED = `${ESC}[31m`;
const GREEN = `${ESC}[32m`;

/** How wide a summary line may run, at most, before its value wraps under itself. */
const SUMMARY_WIDTH = 96;

const WOULD: Readonly<Record<string, string>> = {
  ALLOW: "allow",
  ESCALATE: "need a person's approval",
  BLOCK: "refuse",
};

/**
 * What enforcement did, in plain words. The demo authority has no approver,
 * so an escalated call is stopped, not held: it answers ESCALATION_NOT_RESUMABLE.
 */
const DECIDED: Readonly<Record<string, string>> = {
  ALLOW: "allowed, forwarded once",
  ESCALATE: "stopped for a person's approval (the demo cannot give one)",
  BLOCK: "refused by policy",
};

/** What AgentSafe did with a call, in plain words. */
function decisionLabel(event: McpCallEvent | null): string {
  if (event === null) return "no answer";
  if (event.kind === "read") return "a read, forwarded without a decision";
  if (event.kind === "unsorted") return "refused: in neither the profile nor the reads";
  const verdict = String(event.verdict);
  if (event.mode === "SHADOW") {
    const would = WOULD[verdict];
    return would === undefined
      ? `forwarded; no decision (${String(event.reason)})`
      : `forwarded; would ${would}`;
  }
  return DECIDED[verdict] ?? `not run (${String(event.reason)})`;
}

function receivedLabel(count: number): string {
  if (count === 0) return "received nothing";
  return count === 1 ? "received it" : `received it ${String(count)} times`;
}

/** An amount in minor units as a person reads it: `USD 5,000.00`. */
export function usd(minor: number): string {
  let whole = String(Math.floor(minor / 100));
  const groups: string[] = [];
  while (whole.length > 3) {
    groups.unshift(whole.slice(-3));
    whole = whole.slice(0, -3);
  }
  groups.unshift(whole);
  return `USD ${groups.join(",")}.${String(minor % 100).padStart(2, "0")}`;
}

function callTitle(step: DemoStep): string {
  const amount = step.arguments["amountMinor"];
  return amount === undefined
    ? step.tool
    : `${step.tool} amountMinor=${String(amount)} (${usd(Number(amount))})`;
}

/** Whether a call went where it should have, in words, so it reads without colour or sight. */
function expectation(held: boolean): string {
  return held ? "as expected" : "UNEXPECTED";
}

/**
 * The calls, laid out for `width`: a table when every line fits, otherwise
 * each call stacked, its title and whether it went as expected on one line,
 * what AgentSafe did and what the server received indented under it.
 */
function callLines(
  cells: readonly {
    readonly held: boolean;
    readonly title: string;
    readonly decision: string;
    readonly received: string;
  }[],
  width: number,
  mark: (held: boolean) => string,
  bold: (text: string) => string,
  serverLabel: string,
): string[] {
  const headings = ["call", "AgentSafe", serverLabel, "result"];
  const rows = cells.map((cell) => ({
    held: cell.held,
    cells: [cell.title, cell.decision, cell.received, expectation(cell.held)],
  }));
  const widths = columnWidths(
    headings,
    rows.map((row) => row.cells),
  );
  const line = (row: readonly string[]): string =>
    row.map((text, column) => (column === 3 ? text : text.padEnd(widths[column] ?? 0))).join("  ");
  const wide = [
    `  ${headings.map((heading, column) => bold(column === 3 ? heading : heading.padEnd(widths[column] ?? 0))).join("  ")}`,
    ...rows.map((row) => `${mark(row.held)} ${line(row.cells)}`),
  ];
  if (wide.every((text) => visibleLength(text) <= width)) return wide;
  return cells.flatMap((cell) => [
    labelledRow(mark(cell.held), `${cell.title}: ${expectation(cell.held)}`, 1, width),
    labelledRow("AgentSafe", cell.decision, 15, width, "    "),
    labelledRow(serverLabel, cell.received, 15, width, "    "),
  ]);
}

/** The summary for a terminal: what was listed, each call and what reached the server, the verdict, and how to add it to a client. */
export function renderDemoReport(
  report: DemoReport,
  options: {
    readonly color: boolean;
    readonly command: string;
    readonly width?: number;
    /** The scenario that ran; billing when absent. */
    readonly scenario?: DemoScenario;
  },
): string {
  const width = options.width ?? DEFAULT_COLUMNS;
  const scenario = options.scenario ?? BILLING_SCENARIO;
  const paint = (tone: string, value: string): string =>
    options.color ? `${tone}${value}${RESET}` : value;
  const row = (label: string, value: string): string =>
    labelledRow(label, value, 11, Math.min(width, SUMMARY_WIDTH));
  const cells = report.calls.map((call) => ({
    held: call.held,
    title: scenario.title(call.step),
    decision: decisionLabel(call.event),
    received: receivedLabel(call.received),
  }));
  const hidden = scenario.tools
    .map((tool) => tool.name)
    .filter((name) => !report.listed.includes(name));
  const shadow = report.mode === "SHADOW";
  const lines = [
    `${paint(BOLD, "AgentSafe")} ${paint(DIM, report.runtime)} MCP demo`,
    "",
    row("Server", scenario.server),
    row("Authority", scenario.authority),
    row(
      "Mode",
      shadow
        ? "SHADOW: every call runs, and what would have been decided is recorded"
        : "ENFORCEMENT: a call runs only when the authority allows it",
    ),
    row(
      "Tools",
      `the agent sees ${report.listed.join(", ")}${hidden.length === 0 ? "" : `; hidden from it: ${hidden.join(", ")}`}`,
    ),
    "",
    ...callLines(
      cells,
      width,
      (held) => (held ? paint(GREEN, "✓") : paint(RED, "✗")),
      (text) => paint(BOLD, text),
      scenario.serverLabel,
    ),
  ];
  if (report.unexpected > 0) {
    lines.push(
      `${paint(RED, "✗")} UNEXPECTED: the server also received ${String(report.unexpected)} call(s) the agent never made`,
    );
  }
  const verdict = !report.ok
    ? "UNEXPECTED: a call did not go where it should have"
    : shadow
      ? "SHADOW: EVERY CALL RAN, AND EVERY DECISION IS ON RECORD"
      : "THE AGENT ACTED ONLY WITHIN THE AUTHORITY IT WAS GIVEN";
  lines.push(
    "",
    row("Approval", scenario.approval(shadow)),
    row(
      "Evidence",
      `${String(report.evidence.lines)} chained lines, ${report.evidence.verified ? "verified" : "NOT verified"}; under an MCP client they go to stderr`,
    ),
    row("Verdict", paint(`${BOLD}${report.ok ? GREEN : RED}`, verdict)),
    "",
  );
  if (!report.ok) {
    lines.push(
      paint(
        DIM,
        wrapText(
          "This is a defect in the runtime, not in your setup; please report it with this output.",
          width,
        ),
      ),
      "",
    );
  }
  lines.push(
    "Add the demo to an MCP client:",
    "",
    JSON.stringify(scenario.clientConfig, null, 2),
    "",
    "or to Claude Code:",
    "",
    `  ${scenario.claudeCommand}`,
    "",
    paint(DIM, wrapText(`Next: ${scenario.next(options.command)}`, width)),
    "",
  );
  return lines.join("\n");
}

/** The agent's end of the transport: what the proxy reads, and where it writes. */
export interface DemoAgentStreams {
  readonly input: Readable;
  readonly output: (line: string) => void;
}

/** Starts `agentsafe mcp --demo` serving on stdio, with the agent's end and the server handed in. */
export type DemoServe = (
  io: CliProcess,
  agent: DemoAgentStreams,
  server: DemoServer,
) => Promise<void>;

/**
 * Run in a terminal: the command serves MCP to an agent in this process,
 * exactly as it would to a client, and the agent lists the tools and makes
 * the scripted calls. The operator's lines are kept, not printed; the
 * summary says what each call became and what the server received. Exit 0
 * when everything went where it should, 1 otherwise; a refusal to start is
 * printed as it was and its exit status kept.
 */
export async function runDemoSession(
  io: CliProcess,
  options: {
    readonly mode: McpProxyMode;
    readonly runtime: string;
    readonly command: string;
    readonly serve: DemoServe;
    readonly server: DemoServer;
    /** The width to lay the summary out for; else the terminal's. */
    readonly columns?: number;
  },
): Promise<void> {
  const lines: string[] = [];
  const events: McpCallEvent[] = [];
  const waiting: ((event: McpCallEvent | null) => void)[] = [];
  let ended!: (code: number) => void;
  const exited = new Promise<number>((resolve) => {
    ended = resolve;
  });
  const input = new PassThrough();
  const agent = new McpPeer((line) => {
    input.write(`${line}\n`);
  });
  const record = (line: string): void => {
    lines.push(line);
    if (!line.startsWith('{"event":"MCP_CALL"')) return;
    const event = JSON.parse(line) as McpCallEvent;
    const waiter = waiting.shift();
    if (waiter === undefined) events.push(event);
    else waiter(event);
  };
  const served: CliProcess = {
    ...io,
    isTTY: false,
    stderr: (chunk) => {
      for (const line of chunk.split("\n")) if (line !== "") record(line);
    },
    exit: (code) => {
      // Nothing answers any more: a request still out is lost, and a call's line will not come.
      agent.close();
      for (const waiter of waiting.splice(0)) waiter(null);
      ended(code);
    },
  };
  await options.serve(served, { input, output: (line) => agent.receive(line) }, options.server);

  const next = async (): Promise<McpCallEvent | null> =>
    await new Promise((resolve) => {
      const ready = events.shift();
      if (ready === undefined) waiting.push(resolve);
      else resolve(ready);
    });
  let listed: string[] = [];
  const observed: (McpCallEvent | null)[] = [];
  try {
    // The proxy answers tools/list without a handshake; a client's initialize changes nothing here.
    const answer = (await agent.request("tools/list")) as { tools: { name: string }[] };
    listed = answer.tools.map((tool) => tool.name);
    for (const step of options.server.scenario.steps) {
      await agent.request("tools/call", { name: step.tool, arguments: step.arguments });
      // A call's line can follow its answer (shadow reports once the authority
      // answers): take it before the next call, so each line is its call's.
      observed.push(await next());
    }
  } catch {
    // The session ended, or a call failed: the report shows which calls are missing.
  }
  input.end();
  const code = await exited;
  if (!lines.some((line) => line.startsWith('{"event":"MCP_STARTED"'))) {
    for (const line of lines) io.stderr(`${line}\n`);
    io.exit(code);
    return;
  }
  const report = demoReport({
    scenario: options.server.scenario,
    runtime: options.runtime,
    mode: options.mode,
    listed,
    events: observed,
    received: options.server.received,
    lines,
  });
  io.stdout(
    renderDemoReport(report, {
      scenario: options.server.scenario,
      color: io.color,
      command: options.command,
      width: options.columns ?? terminalColumns(io.isTTY),
    }),
  );
  io.exit(report.ok && code === 0 ? 0 : 1);
}

/**
 * The coding scenario's authority: the `coding` preset exactly as
 * `policy init --preset coding` writes it, signed with a key made for this
 * run and held in memory only, decided by the policy kernel in this process.
 * The bundle and its JWKS live in a directory of this user's for the run and
 * are removed when it stops.
 */
export async function startDemoPolicy(
  options: Pick<OwnPolicyOptions, "mode" | "record" | "loadKernel">,
): Promise<OwnPolicyAuthority> {
  const directory = mkdtempSync(join(tmpdir(), "agentsafe-demo-"));
  const remove = (): void => rmSync(directory, { recursive: true, force: true });
  try {
    const key = policySigningKey(newPolicyKeyPem());
    const bundleFile = join(directory, "policy.jws");
    const jwksFile = join(directory, "policy.jwks.json");
    const signed = signPolicy({
      policy: readPolicyFile(presetPolicy("coding")),
      key,
      orgId: LOCAL_TENANT_ID,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    });
    writeFileSync(bundleFile, `${signed.token}\n`, { mode: 0o600 });
    writeFileSync(jwksFile, JSON.stringify(policyJwks(key)), { mode: 0o600 });
    const own = await startOwnPolicy({
      bundleFile,
      jwksFile,
      mode: options.mode,
      orgId: LOCAL_TENANT_ID,
      record: options.record,
      ...(options.loadKernel === undefined ? {} : { loadKernel: options.loadKernel }),
    });
    return {
      ...own,
      stop: () => {
        own.stop();
        remove();
      },
    };
  } catch (error) {
    remove();
    throw error;
  }
}
