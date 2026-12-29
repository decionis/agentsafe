import { createHash } from "node:crypto";
import { JsonObjectSchema, type JsonObject } from "@decionis/agent-safe-pipeline";
import type { z } from "zod";
import type { McpToolBinding } from "./McpInvocation.js";

/** The names a binding may carry: what `agent-safe.profile.mcp/1` accepts as a tool's name. */
const TOOL_NAME = /^[a-z0-9][\w.:/-]{0,199}$/i;
/** The longest action an intent may name. */
const MAX_ACTION_LENGTH = 120;
/** The most arguments named as consequential, the bound a profile holds. */
const MAX_CONSEQUENTIAL = 64;

export interface McpPolicyTools {
  /** One binding for each tool the policy decides on, in the server's order. */
  readonly bindings: readonly McpToolBinding[];
  /** Tools whose name no intent can carry: neither listed nor called. */
  readonly hidden: readonly string[];
}

/**
 * An MCP server's tools under the operator's own signed policy, with no
 * profile: every tool the server lists is governed, except those the operator
 * named as reads. Nothing here decides or guesses what a tool does. The policy
 * reads `context.mcp_tool` and the arguments, and an action no rule matches
 * waits for a person, so a tool nobody described is held, not forwarded.
 *
 * The server's own marks (`readOnlyHint`) are a hint from the party being
 * governed, so they move nothing out of the policy's reach. The arguments are
 * accepted as the agent sent them, whole: each is in the intent, in its hash
 * and in what the policy reads, and the server validates them as its own.
 */
export function policyTools(
  serverName: string,
  listed: readonly Record<string, unknown>[],
  reads: ReadonlySet<string>,
): McpPolicyTools {
  const names = new Map<string, Record<string, unknown>>();
  const hidden: string[] = [];
  for (const tool of listed) {
    const name = tool["name"] as string;
    if (reads.has(name) || names.has(name)) continue;
    if (TOOL_NAME.test(name)) names.set(name, tool);
    else hidden.push(name);
  }
  // A grant authorizes one action and the guard runs the one tool registered
  // under it, so two names that fold to one action are each told apart.
  const folded = new Map<string, number>();
  for (const name of names.keys()) folded.set(fold(name), (folded.get(fold(name)) ?? 0) + 1);
  const server = serverName.toLowerCase().replace(/[^a-z0-9]/g, "") || "server";
  const bindings = [...names].map(([name, tool]): McpToolBinding => {
    const action = fold(name);
    const plain = folded.get(action) === 1 && action.length <= MAX_ACTION_LENGTH;
    return {
      tool: name,
      action: plain ? action : `${action.slice(0, MAX_ACTION_LENGTH - 13)}.${digest(name)}`,
      system: server,
      operation: name,
      target: `${server}:${name}`,
      consequential: requiredArguments(tool["inputSchema"]),
      argumentsSchema: JsonObjectSchema as z.ZodType<JsonObject>,
    };
  });
  return { bindings, hidden };
}

/** `tool.<name>`, in the characters an action may hold. */
function fold(name: string): string {
  return `tool.${name.toLowerCase().replaceAll("/", "_")}`;
}

function digest(name: string): string {
  return createHash("sha256").update(name).digest("hex").slice(0, 12);
}

/** The arguments the server says a call must carry, for a reviewer to read first; all are bound. */
function requiredArguments(schema: unknown): string[] {
  const required = (schema as { required?: unknown } | null | undefined)?.required;
  if (!Array.isArray(required)) return [];
  return [...new Set(required.filter((name): name is string => typeof name === "string"))].slice(
    0,
    MAX_CONSEQUENTIAL,
  );
}
