import { describe, expect, it } from "vitest";
import { bindMcpInvocation } from "../../../src/adapters/mcp/McpIntentBinder.js";
import { policyTools } from "../../../src/adapters/mcp/McpPolicyTools.js";

const NO_READS: ReadonlySet<string> = new Set();

function tool(name: string, inputSchema?: unknown): Record<string, unknown> {
  return { name, ...(inputSchema === undefined ? {} : { inputSchema }) };
}

describe("policyTools: a server's tools under your own policy, with no profile", () => {
  it("governs every listed tool but the named reads, whatever the server says of itself", () => {
    const { bindings, hidden } = policyTools(
      "Dev Tools!",
      [
        tool("execute_sql", { type: "object", required: ["sql"] }),
        { ...tool("get_file"), annotations: { readOnlyHint: true } },
        tool("list_files"),
      ],
      new Set(["list_files"]),
    );
    expect(hidden).toEqual([]);
    expect(bindings).toMatchObject([
      {
        tool: "execute_sql",
        action: "tool.execute_sql",
        system: "devtools",
        operation: "execute_sql",
        target: "devtools:execute_sql",
        consequential: ["sql"],
      },
      { tool: "get_file", action: "tool.get_file", consequential: [] },
    ]);
  });

  it("names a server that gives itself no usable name", () => {
    expect(policyTools("***", [tool("a")], NO_READS).bindings[0]?.system).toBe("server");
  });

  it("gives each tool an action of its own, the same whatever order the server lists them in", () => {
    const names = ["getIssue", "GetIssue", "getissue", "files/read", "files_read", "delete"];
    const actions = (order: readonly string[]) =>
      new Map(
        policyTools(
          "s",
          order.map((name) => tool(name)),
          NO_READS,
        ).bindings.map((binding) => [binding.tool, binding.action]),
      );
    const forward = actions(names);
    expect(new Set(forward.values()).size).toBe(names.length);
    expect(forward.get("delete")).toBe("tool.delete");
    expect(forward.get("getIssue")).toMatch(/^tool\.getissue\.[0-9a-f]{12}$/);
    expect(new Map([...actions([...names].reverse())].sort())).toEqual(
      new Map([...forward].sort()),
    );
  });

  it("keeps a long name's action inside the bound an intent holds, and still its own", () => {
    const long = `a${"b".repeat(150)}`;
    const { bindings } = policyTools("s", [tool(`${long}1`), tool(`${long}2`)], NO_READS);
    expect(bindings.map((binding) => binding.action.length)).toEqual([120, 120]);
    expect(new Set(bindings.map((binding) => binding.action)).size).toBe(2);
    const edge = `a${"b".repeat(114)}`;
    expect(policyTools("s", [tool(edge)], NO_READS).bindings[0]?.action).toBe(`tool.${edge}`);
  });

  it("hides a tool whose name no intent can carry, and takes a name listed twice once", () => {
    const { bindings, hidden } = policyTools(
      "s",
      [tool("ok"), tool("ok"), tool("drop table"), tool("{x}"), tool("c".repeat(201)), tool("")],
      NO_READS,
    );
    expect(bindings.map((binding) => binding.tool)).toEqual(["ok"]);
    expect(hidden).toEqual(["drop table", "{x}", "c".repeat(201), ""]);
  });

  it("names at most 64 required arguments once each, and reads a malformed schema as none", () => {
    const required = [...Array.from({ length: 70 }, (_, index) => `a${String(index)}`), "a0", 7];
    const [many, none, odd] = policyTools(
      "s",
      [tool("many", { required }), tool("none", null), tool("odd", { required: "sql" })],
      NO_READS,
    ).bindings;
    expect(many?.consequential).toHaveLength(64);
    expect(many?.consequential[0]).toBe("a0");
    expect(none?.consequential).toEqual([]);
    expect(odd?.consequential).toEqual([]);
  });

  it("binds every argument the agent sent, declared by the server or not", () => {
    const [binding] = policyTools("s", [tool("act", { required: ["id"] })], NO_READS).bindings;
    if (binding === undefined) throw new Error("no binding");
    const args = { id: 1, extra: { nested: [null, true, "x"] } };
    const bound = bindMcpInvocation({ tool: "act", arguments: args }, binding, {
      idempotencyKey: "k-1",
    });
    expect(bound.proposal).toEqual({ action: "tool.act", target: "s:act", parameters: args });
    expect(bound.context["mcp_consequential"]).toEqual(["id"]);
  });
});
