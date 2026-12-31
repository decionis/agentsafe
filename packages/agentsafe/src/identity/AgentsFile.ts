import { parse as parseYaml } from "yaml";
import { z } from "zod";

export const AGENTS_VERSION = "agent-safe.agents/1";
export const MAX_AGENTS = 1_000;
export const MAX_AGENTS_BYTES = 1024 * 1024;

const identifier = z.string().trim().min(1).max(200);

/**
 * How a token names this agent: `subject` in a token of the agent's own, or
 * `actor` in one delegated to it (RFC 8693's outermost `act.sub`). One or the
 * other: a token that carries `act` is never matched by `subject`.
 */
const AgentTokenSchema = z
  .strictObject({
    issuer: z.string().min(1).max(500),
    subject: z.string().min(1).max(500).optional(),
    actor: z.string().min(1).max(200).optional(),
  })
  .refine((token) => (token.subject === undefined) !== (token.actor === undefined), {
    message: "subject or actor, one of them",
  });

/** An action by name, every action under a prefix (`payment.*`), or every action (`*`). */
const actionPattern = z
  .string()
  .max(120)
  .regex(/^(?:\*|[a-z][\w:-]*(?:\.[\w:-]+)*(?:\.\*)?)$/i);

export const AgentsFileSchema = z.strictObject({
  version: z.literal(AGENTS_VERSION),
  agents: z
    .array(
      z.strictObject({
        id: identifier,
        /** Who answers for the agent: a team or a person, as the operator names them. */
        owner: identifier,
        tokens: z.array(AgentTokenSchema).min(1).max(20),
        allowed_actions: z.array(actionPattern).min(1).max(200),
        status: z.enum(["active", "suspended"]),
      }),
    )
    .min(1)
    .max(MAX_AGENTS),
});

export type AgentEntry = z.infer<typeof AgentsFileSchema>["agents"][number];

/** Why an agents file cannot be used: the entry it concerns, never a value from it. */
export class AgentsFileError extends Error {
  public constructor(detail: string) {
    super(`AGENTS_FILE_INVALID: ${detail}`);
    this.name = "AgentsFileError";
  }
}

/** How a token's names are compared: exactly, issuer and kind included. */
export function tokenIdentity(issuer: string, kind: "subject" | "actor", name: string): string {
  return JSON.stringify([issuer, kind, name]);
}

/** The agents in a file: YAML or JSON, checked whole, with no id and no token identity twice. */
export function parseAgentsFile(text: string): readonly AgentEntry[] {
  if (Buffer.byteLength(text, "utf8") > MAX_AGENTS_BYTES) throw new AgentsFileError("too large");
  let raw: unknown;
  try {
    raw = parseYaml(text, { maxAliasCount: 0 });
  } catch {
    throw new AgentsFileError("not YAML or JSON");
  }
  const parsed = AgentsFileSchema.safeParse(raw);
  if (!parsed.success) {
    throw new AgentsFileError(parsed.error.issues[0]?.path.join(".") || "version");
  }
  const ids = new Set<string>();
  const identities = new Set<string>();
  parsed.data.agents.forEach((agent, index) => {
    if (ids.has(agent.id)) throw new AgentsFileError(`agents.${String(index)}.id given twice`);
    ids.add(agent.id);
    for (const token of agent.tokens) {
      const identity =
        token.subject === undefined
          ? tokenIdentity(token.issuer, "actor", token.actor ?? "")
          : tokenIdentity(token.issuer, "subject", token.subject);
      if (identities.has(identity)) {
        throw new AgentsFileError(`agents.${String(index)}.tokens names a token twice`);
      }
      identities.add(identity);
    }
  });
  return parsed.data.agents;
}

/** Whether an agent's list names this action. */
export function permitsAction(agent: Pick<AgentEntry, "allowed_actions">, action: string): boolean {
  return agent.allowed_actions.some(
    (pattern) =>
      pattern === "*" ||
      pattern === action ||
      (pattern.endsWith(".*") && action.startsWith(pattern.slice(0, -1))),
  );
}
