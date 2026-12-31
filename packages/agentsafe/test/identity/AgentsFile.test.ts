import { describe, expect, it } from "vitest";
import {
  AgentsFileError,
  MAX_AGENTS_BYTES,
  parseAgentsFile,
  permitsAction,
} from "../../src/identity/AgentsFile.js";

/** The agents file (`agent-safe.agents/1`): what it accepts, and how an action is matched. */
const agent = (overrides: Record<string, unknown> = {}) => ({
  id: "billing",
  owner: "finance",
  tokens: [{ issuer: "https://login.example", subject: "app-1" }],
  allowed_actions: ["payment.create"],
  status: "active",
  ...overrides,
});
const file = (...agents: unknown[]) => JSON.stringify({ version: "agent-safe.agents/1", agents });
const refusal = (text: string): string => {
  try {
    parseAgentsFile(text);
  } catch (error) {
    expect(error).toBeInstanceOf(AgentsFileError);
    return (error as Error).message.replace("AGENTS_FILE_INVALID: ", "");
  }
  return "ACCEPTED";
};

describe("the agents file", () => {
  it("reads YAML and JSON", () => {
    expect(parseAgentsFile(file(agent()))).toHaveLength(1);
    const yaml = `version: agent-safe.agents/1
agents:
  - id: billing
    owner: finance
    tokens: [{ issuer: "https://login.example", actor: billing-bot }]
    allowed_actions: ["payment.*"]
    status: suspended
`;
    expect(parseAgentsFile(yaml)[0]).toMatchObject({ id: "billing", status: "suspended" });
  });

  it("refuses what it does not know, by place and never by value", () => {
    expect(refusal("{")).toBe("not YAML or JSON");
    expect(refusal(JSON.stringify({ version: "2", agents: [agent()] }))).toBe("version");
    expect(refusal(file())).toBe("agents");
    expect(refusal(file(agent({ status: "paused" })))).toBe("agents.0.status");
    expect(refusal(file(agent({ allowed_actions: [] })))).toBe("agents.0.allowed_actions");
    expect(refusal(file(agent({ allowed_actions: ["pay*"] })))).toBe("agents.0.allowed_actions.0");
    expect(refusal(file(agent({ allowed_actions: ["*.create"] })))).toBe(
      "agents.0.allowed_actions.0",
    );
    expect(refusal(file(agent({ secret: "x" })))).toBe("agents.0");
    expect(refusal(" ".repeat(MAX_AGENTS_BYTES + 1))).toBe("too large");
  });

  it("refuses YAML aliases, which can grow a small file without bound", () => {
    expect(refusal("a: &a [1]\nb: *a\n")).toBe("not YAML or JSON");
  });

  it("wants each token named by subject or actor, not both and not neither", () => {
    const issuer = "https://login.example";
    expect(refusal(file(agent({ tokens: [{ issuer }] })))).toBe("agents.0.tokens.0");
    expect(refusal(file(agent({ tokens: [{ issuer, subject: "a", actor: "b" }] })))).toBe(
      "agents.0.tokens.0",
    );
  });

  it("refuses one id, or one token, for two agents", () => {
    expect(refusal(file(agent(), agent({ tokens: [{ issuer: "i", subject: "b" }] })))).toBe(
      "agents.1.id given twice",
    );
    expect(refusal(file(agent(), agent({ id: "other" })))).toBe(
      "agents.1.tokens names a token twice",
    );
    const actor = [{ issuer: "https://login.example", actor: "app-1" }];
    expect(refusal(file(agent(), agent({ id: "other", tokens: actor })))).toBe("ACCEPTED");
  });

  it("matches an action exactly, by a whole prefix, or any", () => {
    const allows = (pattern: string, action: string) =>
      permitsAction({ allowed_actions: [pattern] }, action);
    expect(allows("payment.create", "payment.create")).toBe(true);
    expect(allows("payment.create", "payment.create.bulk")).toBe(false);
    expect(allows("payment.*", "payment.create")).toBe(true);
    expect(allows("payment.*", "payment")).toBe(false);
    expect(allows("payment.*", "payments.create")).toBe(false);
    expect(allows("*", "anything.at.all")).toBe(true);
  });
});
