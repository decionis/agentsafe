import { POLICY_OPERATORS, starterPolicy } from "./PolicyBundle.js";

/**
 * The policies `agentsafe policy init --preset <name>` writes: the writes
 * developers fear handing an agent, as rules in the standard Decionis format
 * the policy kernel and hosted evaluation share. Each is a starting point to
 * edit, signed with `agentsafe policy sign` like any policy file.
 *
 * Every rule reads what the kernel really sees about an action:
 *
 * - `context.mcp_tool`, the MCP tool's name, when the call came through
 *   `agentsafe mcp`;
 * - `context.agent_safe.action.type`, the action (`http.<method>` for an HTTP
 *   request no route names);
 * - `context.agent_safe.action.parameters`, an MCP tool's arguments, or an
 *   HTTP request's `method`, `path`, `query` and `body`.
 *
 * SQL and shell rules read text. They catch an agent's mistakes; they are not
 * a parser that holds against someone crafting input to slip past them. So
 * every allow rule is anchored and refuses a second statement or shell
 * chaining, and anything a rule does not recognise waits for a person: the
 * policy core escalates an action no rule matches. `MATCHES` is a
 * case-insensitive subset of JavaScript regular expressions without
 * lookaround, which is why "a DELETE with no WHERE" is two rules by priority
 * rather than one pattern.
 */

/** The presets, by the name `--preset` takes. */
export const POLICY_PRESETS = [
  "coding",
  "infrastructure",
  "support",
  "database",
  "payments",
  "strict",
] as const;
export type PolicyPreset = (typeof POLICY_PRESETS)[number];

/** The preset `policy init` writes when `--preset` names none: the one 1.3.0 wrote. */
export const DEFAULT_POLICY_PRESET: PolicyPreset = "payments";

/** What each preset is for, as `policy init` says it. */
export const POLICY_PRESET_SUMMARIES: Readonly<Record<PolicyPreset, string>> = {
  coding: "a coding agent with database, GitHub and shell tools",
  infrastructure: "an agent running kubectl, terraform and cloud CLIs",
  support: "a support or operations agent with Slack, email and ticket tools",
  database: "an agent using a hosted database MCP server such as Supabase or Neon",
  payments: "the demo's refund thresholds",
  strict: "reads only; deletes and shell refused; every other write waits for a person",
};

export function isPolicyPreset(name: string): name is PolicyPreset {
  return (POLICY_PRESETS as readonly string[]).includes(name);
}

/** The policy file for `preset`, as `policy init` writes it. */
export function presetPolicy(preset: PolicyPreset): string {
  switch (preset) {
    case "coding":
      return codingPolicy();
    case "infrastructure":
      return infrastructurePolicy();
    case "support":
      return supportPolicy();
    case "database":
      return databasePolicy();
    case "payments":
      return starterPolicy();
    case "strict":
      return strictPolicy();
  }
}

const TOOL = "context.mcp_tool";
const PARAMETERS = "context.agent_safe.action.parameters";
/** Where the SQL is: an MCP tool's `sql` or `query`, or an HTTP request body's (a SQL-over-HTTP API). */
const SQL_FIELDS = [
  `${PARAMETERS}.sql`,
  `${PARAMETERS}.query`,
  `${PARAMETERS}.body.sql`,
  `${PARAMETERS}.body.query`,
] as const;
const COMMAND = `${PARAMETERS}.command`;
const METHOD = `${PARAMETERS}.method`;

/** No second command: `;`, `&`, `|`, backticks, `$(`, redirects or a line break. */
const NO_CHAIN = "[^;&|`$<>\\n\\r]*$";

function header(preset: PolicyPreset, lines: readonly string[]): string {
  return `# AgentSafe policy preset: ${preset} (${POLICY_PRESET_SUMMARIES[preset]}).
${lines.map((line) => `# ${line}`).join("\n")}
#
#   agentsafe policy sign policy.yaml
#   agentsafe mcp --policy-bundle policy.jws --trust-jwks policy.jwks.json -- <your MCP server>
#   agentsafe proxy --upstream <url> --policy-bundle policy.jws --trust-jwks policy.jwks.json
#
# Both start in shadow: every call runs and the decision is recorded. Add --mode enforcement
# once the decisions look right.
#
# Rules are tried from the highest priority down; the first that matches decides. An action no
# rule matches waits for a person (ESCALATE). Fields: context.mcp_tool is an MCP tool's name;
# context.agent_safe.action.type is the action; .parameters are an MCP tool's arguments, or an
# HTTP request's method, path, query and body. MATCHES is a case-insensitive JavaScript regular
# expression without lookaround. Operators: ${POLICY_OPERATORS.join(", ")}.
# Actions: AUTO_APPROVE (ALLOW), ESCALATE, AUTO_REJECT (BLOCK).
# Tool names differ between MCP servers: check yours with agentsafe mcp --discover -- <server>.
version: ${preset}-1
rules:
`;
}

/** A pattern as a YAML single-quoted scalar, where a backslash is literal. */
function quoted(pattern: string): string {
  return `'${pattern.replaceAll("'", "''")}'`;
}

function matches(field: string, pattern: string): string {
  return `{ field: ${field}, operator: MATCHES, value: ${quoted(pattern)} }`;
}

function within(field: string, values: readonly (string | boolean)[]): string {
  return `{ field: ${field}, operator: IN, values: [${values.map((value) => (typeof value === "string" ? quoted(value) : String(value))).join(", ")}] }`;
}

function equals(field: string, value: string | boolean): string {
  return `{ field: ${field}, operator: EQ, value: ${typeof value === "string" ? quoted(value) : String(value)} }`;
}

interface Rule {
  readonly id: string;
  readonly name: string;
  readonly action: "AUTO_APPROVE" | "ESCALATE" | "AUTO_REJECT";
  readonly priority: number;
  /** One condition, or `any` of several, or `all` of several. */
  readonly when: string | { readonly any: readonly string[] } | { readonly all: readonly string[] };
  readonly comment?: string;
}

function rule(input: Rule): string {
  const lines: string[] = [];
  if (input.comment !== undefined) lines.push(`  # ${input.comment}`);
  lines.push(`  - rule_id: ${input.id}`, `    name: ${quoted(input.name)}`);
  if (typeof input.when === "string") {
    lines.push(`    when: ${input.when}`);
  } else {
    const [group, conditions] =
      "any" in input.when ? ["any", input.when.any] : ["all", input.when.all];
    lines.push("    when:", `      ${group}:`, ...conditions.map((item) => `        - ${item}`));
  }
  lines.push(`    then: { action: ${input.action} }`, `    priority: ${String(input.priority)}`);
  return `${lines.join("\n")}\n`;
}

/** A pattern over the SQL, wherever it is given. */
function sql(pattern: string): string[] {
  return SQL_FIELDS.map((field) => matches(field, pattern));
}

/** Both patterns over the same SQL field, for each field. */
function sqlBoth(first: string, second: string): string[] {
  return SQL_FIELDS.map(
    (field) => `{ all: [${matches(field, first)}, ${matches(field, second)}] }`,
  );
}

const SQL_WRITE = "^\\s*(delete|update)\\b";

function codingPolicy(): string {
  return (
    header("coding", [
      "For Claude Code, Cursor and other coding agents with database, GitHub and shell tools.",
      "Database rules read the SQL a tool is given as `sql` or `query`, or an HTTP body's `sql` or",
      "`query`; shell rules read `command`.",
      "They catch an agent's mistakes, not a crafted bypass: pair the database rules with a",
      "read-only database role for the queries they allow.",
    ]) +
    [
      rule({
        comment: "Database: DROP and TRUNCATE are refused outright.",
        id: "sql-refuse-drop-truncate",
        name: "Refuse DROP TABLE, DROP DATABASE, DROP SCHEMA and TRUNCATE",
        action: "AUTO_REJECT",
        priority: 900,
        when: { any: sql("\\b(drop\\s+(table|database|schema)|truncate)\\b") },
      }),
      rule({
        comment: "A DELETE or UPDATE with a WHERE waits for a person; one without is refused.",
        id: "sql-escalate-scoped-write",
        name: "A person approves a DELETE or UPDATE that has a WHERE clause",
        action: "ESCALATE",
        priority: 850,
        when: { any: sqlBoth(SQL_WRITE, "\\bwhere\\b") },
      }),
      rule({
        id: "sql-refuse-unscoped-write",
        name: "Refuse a DELETE or UPDATE with no WHERE clause",
        action: "AUTO_REJECT",
        priority: 800,
        when: { any: sql(SQL_WRITE) },
      }),
      rule({
        comment:
          "A read that names a write (SELECT INTO, EXPLAIN ANALYZE DELETE, a second statement) waits.",
        id: "sql-escalate-read-with-write",
        name: "A person approves a query that names a write or holds a second statement",
        action: "ESCALATE",
        priority: 750,
        when: {
          any: sql(
            "\\b(insert|update|delete|merge|create|alter|drop|truncate|grant|revoke|copy|into|call|do)\\b|;\\s*\\S",
          ),
        },
      }),
      rule({
        id: "sql-allow-read",
        name: "Allow SELECT, EXPLAIN, SHOW and DESCRIBE",
        action: "AUTO_APPROVE",
        priority: 700,
        when: { any: sql("^\\s*(select|explain|show|describe)\\b") },
      }),
      rule({
        comment: "Git and GitHub: force pushes to main are refused; merges and main wait.",
        id: "git-refuse-force-push-main",
        name: "Refuse a force push to main or master",
        action: "AUTO_REJECT",
        priority: 900,
        when: {
          any: [
            matches(
              COMMAND,
              "\\bgit\\s+push\\b.*\\s(-f|--force|--force-with-lease)\\b.*\\b(main|master)\\b",
            ),
            matches(
              COMMAND,
              "\\bgit\\s+push\\b.*\\b(main|master)\\b.*\\s(-f|--force|--force-with-lease)\\b",
            ),
            matches(COMMAND, "\\bgit\\s+push\\b.*\\s\\+(main|master)\\b"),
          ],
        },
      }),
      rule({
        id: "git-escalate-force-push",
        name: "A person approves any other force push",
        action: "ESCALATE",
        priority: 850,
        when: matches(COMMAND, "\\bgit\\s+push\\b.*\\s(-f|--force|--force-with-lease)\\b"),
      }),
      rule({
        id: "git-escalate-push-main",
        name: "A person approves a push to main or master",
        action: "ESCALATE",
        priority: 800,
        when: {
          any: [
            matches(COMMAND, "\\bgit\\s+push\\b.*\\b(main|master)\\b"),
            `{ all: [${within(TOOL, ["push_files", "create_or_update_file", "delete_file"])}, ${within(`${PARAMETERS}.branch`, ["main", "master"])}] }`,
          ],
        },
      }),
      rule({
        id: "github-escalate-workflow-edit",
        name: "A person approves a change to a GitHub Actions workflow",
        action: "ESCALATE",
        priority: 800,
        when: `{ all: [${within(TOOL, ["create_or_update_file", "delete_file"])}, ${matches(`${PARAMETERS}.path`, "^\\.github/workflows/")}] }`,
      }),
      rule({
        id: "github-escalate-merge-delete",
        name: "A person approves a merge or a file deletion",
        action: "ESCALATE",
        priority: 750,
        when: within(TOOL, ["merge_pull_request", "delete_file"]),
      }),
      rule({
        id: "github-allow-draft-pull-request",
        name: "Allow a draft pull request",
        action: "AUTO_APPROVE",
        priority: 700,
        when: `{ all: [${equals(TOOL, "create_pull_request")}, ${equals(`${PARAMETERS}.draft`, true)}] }`,
      }),
      rule({
        id: "github-allow-branch-work",
        name: "Allow branches, commits to a branch, issues and comments",
        action: "AUTO_APPROVE",
        priority: 650,
        when: within(TOOL, [
          "create_branch",
          "push_files",
          "create_or_update_file",
          "create_issue",
          "add_issue_comment",
        ]),
      }),
      rule({
        id: "git-allow-push-branch",
        name: "Allow pushing a named branch to origin",
        action: "AUTO_APPROVE",
        priority: 650,
        when: matches(
          COMMAND,
          "^\\s*git\\s+push\\s+(-u\\s+|--set-upstream\\s+)?origin\\s+[\\w./-]+\\s*$",
        ),
      }),
      rule({
        comment:
          "Shell: wiping a home or root directory and piping a download to a shell are refused.",
        id: "shell-refuse-wipe-pipe",
        name: "Refuse rm -rf of /, ~, $HOME, . or *, and curl or wget piped to a shell",
        action: "AUTO_REJECT",
        priority: 900,
        when: {
          any: [
            matches(COMMAND, "\\brm\\s+-[a-z]*(rf|fr)[a-z]*\\s+(/|~|\\$home|\\*|\\.)/?(\\s|$)"),
            matches(COMMAND, "\\b(curl|wget)\\b[^|]*\\|\\s*(sudo\\s+)?(ba|z)?sh\\b"),
          ],
        },
      }),
      rule({
        id: "shell-escalate-release",
        name: "A person approves a deploy or a publish",
        action: "ESCALATE",
        priority: 800,
        when: matches(
          COMMAND,
          "\\b(terraform\\s+apply|kubectl\\s+(apply|delete)|npm\\s+publish|pnpm\\s+publish|docker\\s+push|helm\\s+(install|upgrade))\\b",
        ),
      }),
      rule({
        id: "shell-allow-read",
        name: "Allow git reads, tests and builds, with no second command",
        action: "AUTO_APPROVE",
        priority: 600,
        when: matches(
          COMMAND,
          `^\\s*(git\\s+(status|diff|log|show|branch|fetch)|ls|pwd|(npm|pnpm|yarn)\\s+(test|run\\s+(test|lint|build|typecheck)))\\b${NO_CHAIN}`,
        ),
      }),
      rule({
        comment: "Reads, by MCP tool name or HTTP method.",
        id: "allow-reads",
        name: "Allow get_, list_ and search_ tools, and GET and HEAD requests",
        action: "AUTO_APPROVE",
        priority: 500,
        when: { any: [matches(TOOL, "^(get|list|search)_"), within(METHOD, ["GET", "HEAD"])] },
      }),
    ].join("")
  );
}

/** A shell or CLI command, whichever field the tool names it in. */
const READ_ONLY_CLI = [
  "^\\s*kubectl\\s+(get|describe|logs|top|explain|version|api-resources)\\b",
  "^\\s*terraform\\s+(plan|validate|fmt|show|version|output)\\b",
  "^\\s*helm\\s+(list|status|get|template|history)\\b",
  "^\\s*(aws\\s+[a-z0-9-]+\\s+(describe|list|get)-|gcloud\\s+.*\\s(list|describe)\\b|az\\s+.*\\s(list|show)\\b)",
] as const;

function infrastructurePolicy(): string {
  return (
    header("infrastructure", [
      "For an agent that runs kubectl, terraform, helm and cloud CLIs through a shell or",
      "Kubernetes tool. Command rules read `command`. They catch an agent's mistakes, not a",
      "crafted bypass: give the agent credentials that cannot do what these rules refuse.",
    ]) +
    [
      rule({
        comment: "Teardown, public ingress and admin grants are refused outright.",
        id: "infra-refuse-teardown",
        name: "Refuse terraform destroy and deleting namespaces, CRDs, cluster roles or nodes",
        action: "AUTO_REJECT",
        priority: 900,
        when: {
          any: [
            matches(COMMAND, "\\bterraform\\s+(destroy\\b|apply\\b.*\\s-destroy\\b)"),
            matches(
              COMMAND,
              "\\bkubectl\\s+delete\\s+(namespaces?|ns|crds?|customresourcedefinitions?|clusterroles?|clusterrolebindings?|nodes?)\\b",
            ),
            matches(
              COMMAND,
              "\\bhelm\\s+uninstall\\b.*\\s(-n|--namespace)[\\s=]*(kube-system|prod|production)\\b",
            ),
          ],
        },
      }),
      rule({
        id: "cloud-refuse-data-loss",
        name: "Refuse deleting a bucket, a database or its snapshots, or a project",
        action: "AUTO_REJECT",
        priority: 900,
        when: matches(
          COMMAND,
          "\\b(aws\\s+s3\\s+rb\\b|aws\\s+s3api\\s+delete-bucket\\b|aws\\s+rds\\s+delete-db-(instance|cluster|snapshot|cluster-snapshot)\\b|gcloud\\s+projects\\s+delete\\b|gcloud\\s+sql\\s+instances\\s+delete\\b|az\\s+group\\s+delete\\b)",
        ),
      }),
      rule({
        id: "cloud-refuse-open-ingress-admin",
        name: "Refuse ingress open to the internet and administrator grants",
        action: "AUTO_REJECT",
        priority: 900,
        when: matches(COMMAND, "0\\.0\\.0\\.0/0|::/0|administratoraccess|roles/owner\\b"),
      }),
      rule({
        comment: "Changes to live infrastructure wait for a person.",
        id: "infra-escalate-change",
        name: "A person approves terraform apply, kubectl changes and helm releases",
        action: "ESCALATE",
        priority: 800,
        when: {
          any: [
            matches(COMMAND, "\\bterraform\\s+apply\\b"),
            matches(
              COMMAND,
              "\\bkubectl\\s+(apply|create|delete|scale|patch|edit|replace|drain|cordon|set|rollout\\s+(restart|undo))\\b",
            ),
            matches(COMMAND, "\\bhelm\\s+(install|upgrade|uninstall|rollback)\\b"),
          ],
        },
      }),
      rule({
        id: "cloud-escalate-provision-iam",
        name: "A person approves new instances and IAM changes",
        action: "ESCALATE",
        priority: 800,
        when: matches(
          COMMAND,
          "\\b(aws\\s+ec2\\s+run-instances|aws\\s+iam\\s+(create|attach|put|update|delete)-|gcloud\\s+compute\\s+instances\\s+create|gcloud\\s+.*\\sadd-iam-policy-binding)\\b",
        ),
      }),
      rule({
        id: "k8s-escalate-secret-read",
        name: "A person approves reading Kubernetes secrets",
        action: "ESCALATE",
        priority: 750,
        when: matches(COMMAND, "\\bkubectl\\s+(get|describe)\\s+secrets?\\b"),
      }),
      rule({
        comment: "Kubernetes MCP tools, by name: deletes wait; lists and gets are reads.",
        id: "k8s-escalate-delete-tool",
        name: "A person approves a Kubernetes tool that deletes or uninstalls",
        action: "ESCALATE",
        priority: 750,
        when: matches(TOOL, "(^|_)(delete|uninstall|destroy|scale)(_|$)"),
      }),
      rule({
        id: "infra-allow-read",
        name: "Allow kubectl, terraform, helm and cloud reads, with no second command",
        action: "AUTO_APPROVE",
        priority: 600,
        when: { any: READ_ONLY_CLI.map((pattern) => matches(COMMAND, `${pattern}${NO_CHAIN}`)) },
      }),
      rule({
        id: "allow-reads",
        name: "Allow list, get, describe and log tools, and GET and HEAD requests",
        action: "AUTO_APPROVE",
        priority: 500,
        when: {
          any: [
            matches(TOOL, "(^|_)(list|get|describe|logs?|top)(_|$)"),
            within(METHOD, ["GET", "HEAD"]),
          ],
        },
      }),
    ].join("")
  );
}

function supportPolicy(): string {
  return (
    header("support", [
      "For a support or operations agent with Slack, email and ticket tools. Replace",
      "example.com with your company's domain and C0123TRIAGE with your triage channel's ID.",
    ]) +
    [
      rule({
        comment: "Broadcasts and customer exports are refused outright.",
        id: "slack-refuse-broadcast",
        name: "Refuse @channel, @everyone and @here",
        action: "AUTO_REJECT",
        priority: 900,
        when: matches(
          `${PARAMETERS}.text`,
          "<!(channel|everyone|here)>|(^|\\s)@(channel|everyone|here)\\b",
        ),
      }),
      rule({
        id: "data-refuse-export",
        name: "Refuse bulk exports of customers, contacts or users",
        action: "AUTO_REJECT",
        priority: 900,
        when: matches(TOOL, "(^|_)(export|bulk_export|bulk_download)(_|$)"),
      }),
      rule({
        comment: "Mail to one address at your own domain is allowed; any other send waits.",
        id: "email-allow-internal",
        name: "Allow an email to one address at example.com",
        action: "AUTO_APPROVE",
        priority: 850,
        when: `{ all: [${matches(TOOL, "send")}, ${matches(`${PARAMETERS}.to`, "^[^,;\\s]+@example\\.com$")}] }`,
      }),
      rule({
        id: "slack-allow-triage",
        name: "Allow posts and replies in the triage channel",
        action: "AUTO_APPROVE",
        priority: 850,
        when: `{ all: [${matches(TOOL, "post_message|reply_to_thread")}, ${within(`${PARAMETERS}.channel_id`, ["C0123TRIAGE"])}] }`,
      }),
      rule({
        id: "message-escalate-send",
        name: "A person approves any other email, Slack post or public reply",
        action: "ESCALATE",
        priority: 800,
        when: matches(TOOL, "(^|_)(send|post_message|reply_to_thread|public_reply)(_|$)"),
      }),
      rule({
        id: "ticket-escalate-close-delete",
        name: "A person approves closing, merging or deleting a ticket",
        action: "ESCALATE",
        priority: 800,
        when: matches(TOOL, "(^|_)(close|delete|merge)_(ticket|issue|conversation)s?$"),
      }),
      rule({
        id: "ticket-allow-internal-note",
        name: "Allow an internal note, a label, a draft or a reaction",
        action: "AUTO_APPROVE",
        priority: 700,
        when: {
          any: [
            `{ all: [${matches(TOOL, "(^|_)(add_)?comment$")}, ${equals(`${PARAMETERS}.public`, false)}] }`,
            matches(
              TOOL,
              "(^|_)(internal_note|add_labels?|update_labels|create_draft|draft_email|add_reaction)$",
            ),
          ],
        },
      }),
      rule({
        id: "allow-reads",
        name: "Allow get_, list_, search_ and read_ tools, and GET and HEAD requests",
        action: "AUTO_APPROVE",
        priority: 500,
        when: { any: [matches(TOOL, "^(get|list|search|read)_"), within(METHOD, ["GET", "HEAD"])] },
      }),
    ].join("")
  );
}

function strictPolicy(): string {
  return (
    header("strict", [
      "Default deny for writes: reads are allowed, deletes and shell execution are refused,",
      "and every other write waits for a person.",
    ]) +
    [
      rule({
        id: "strict-refuse-delete-exec",
        name: "Refuse tools that delete or execute, and DELETE requests",
        action: "AUTO_REJECT",
        priority: 900,
        when: {
          any: [
            matches(
              TOOL,
              "(^|_)(delete|drop|destroy|purge|remove|exec|execute|run|shell|bash|command|eval)(_|$)",
            ),
            equals(METHOD, "DELETE"),
          ],
        },
      }),
      rule({
        id: "strict-allow-reads",
        name: "Allow get_, list_, read_, search_ and describe_ tools, and GET and HEAD requests",
        action: "AUTO_APPROVE",
        priority: 500,
        when: {
          any: [
            matches(TOOL, "^(get|list|read|search|describe)_"),
            within(METHOD, ["GET", "HEAD"]),
          ],
        },
      }),
    ].join("")
  );
}

/** Where SQL appears in database MCP tools, including Neon's `migration_sql`. */
const DATABASE_SQL_FIELDS = [
  `${PARAMETERS}.sql`,
  `${PARAMETERS}.query`,
  `${PARAMETERS}.migration_sql`,
] as const;
const DATABASE_SQL_TOOLS = [
  "execute_sql",
  "run_sql",
  "explain_sql_statement",
  "query_logs",
  "query",
] as const;
const DATABASE_MIGRATION_TOOLS = [
  "apply_migration",
  "prepare_database_migration",
  "complete_database_migration",
  "prepare_query_tuning",
  "complete_query_tuning",
] as const;
const DATABASE_SQL_INSPECTED_TOOLS = [...DATABASE_SQL_TOOLS, ...DATABASE_MIGRATION_TOOLS] as const;

function databaseSql(pattern: string): string[] {
  return DATABASE_SQL_FIELDS.map((field) => matches(field, pattern));
}

function databaseSqlBoth(first: string, second: string): string[] {
  return DATABASE_SQL_FIELDS.map(
    (field) => `{ all: [${matches(field, first)}, ${matches(field, second)}] }`,
  );
}

function databaseSqlOnTools(
  tools: readonly string[],
  conditions: readonly string[],
): { readonly all: readonly string[] } {
  return {
    all: [within(TOOL, tools), `{ any: [${conditions.join(", ")}] }`],
  };
}

function databasePolicy(): string {
  return (
    header("database", [
      "For an agent using a hosted database MCP server such as Supabase or Neon.",
      "SQL rules inspect `sql`, `query` and `migration_sql` only on SQL and migration tools",
      "(so non-SQL tools such as `search_docs` are unaffected). Array-valued SQL inputs such as",
      "`run_sql_transaction`'s `sql_statements` are not regex-matched element by element, so",
      "those tools always wait for a person. Pair this preset with",
      "a least-privilege or read-only database role for the queries it allows.",
    ]) +
    [
      rule({
        comment: "Deleting a project or database, and destructive SQL, are refused outright.",
        id: "db-refuse-delete-project",
        name: "Refuse deleting a project or Postgres database",
        action: "AUTO_REJECT",
        priority: 900,
        when: within(TOOL, ["delete_project", "delete_postgres_database", "delete_database"]),
      }),
      rule({
        id: "db-refuse-drop-truncate",
        name: "Refuse DROP TABLE, DROP DATABASE, DROP SCHEMA and TRUNCATE",
        action: "AUTO_REJECT",
        priority: 900,
        when: databaseSqlOnTools(
          DATABASE_SQL_INSPECTED_TOOLS,
          databaseSql("\\b(drop\\s+(table|database|schema)|truncate)\\b"),
        ),
      }),
      rule({
        comment: "A DELETE or UPDATE with a WHERE waits for a person; one without is refused.",
        id: "db-escalate-scoped-write",
        name: "A person approves a DELETE or UPDATE that has a WHERE clause",
        action: "ESCALATE",
        priority: 850,
        when: databaseSqlOnTools(
          DATABASE_SQL_INSPECTED_TOOLS,
          databaseSqlBoth(SQL_WRITE, "\\bwhere\\b"),
        ),
      }),
      rule({
        id: "db-refuse-unscoped-write",
        name: "Refuse a DELETE or UPDATE with no WHERE clause",
        action: "AUTO_REJECT",
        priority: 800,
        when: databaseSqlOnTools(DATABASE_SQL_INSPECTED_TOOLS, databaseSql(SQL_WRITE)),
      }),
      rule({
        comment: "Migrations, branches, project settings and credential reads wait for a person.",
        id: "db-escalate-migrations",
        name: "A person approves applying or preparing a migration or query tuning",
        action: "ESCALATE",
        priority: 780,
        when: within(TOOL, DATABASE_MIGRATION_TOOLS),
      }),
      rule({
        id: "db-escalate-branches",
        name: "A person approves creating, resetting, merging, rebasing, restoring or deleting a branch",
        action: "ESCALATE",
        priority: 780,
        when: within(TOOL, [
          "create_branch",
          "reset_branch",
          "reset_from_parent",
          "merge_branch",
          "rebase_branch",
          "delete_branch",
          "update_branch",
          "set_default_branch",
          "restore_snapshot",
          "finalize_branch_restore",
        ]),
      }),
      rule({
        id: "db-escalate-project-settings",
        name: "A person approves creating, pausing, restoring or changing project or database settings",
        action: "ESCALATE",
        priority: 780,
        when: within(TOOL, [
          "create_project",
          "pause_project",
          "restore_project",
          "recover_project",
          "update_project",
          "update_storage_config",
          "update_postgres_database",
          "update_postgres_endpoint",
          "create_postgres_database",
          "create_postgres_endpoint",
          "create_postgres_role",
          "delete_postgres_endpoint",
          "delete_postgres_role",
          "reset_postgres_role_password",
          "suspend_postgres_endpoint",
          "restart_postgres_endpoint",
          "start_postgres_endpoint",
          "update_data_api",
          "update_auth_config",
          "set_organization_spending_limit",
          "delete_organization_spending_limit",
          "disable_organization_spending_limit",
        ]),
      }),
      rule({
        id: "db-escalate-credentials",
        name: "A person approves reading database connection strings or secrets",
        action: "ESCALATE",
        priority: 760,
        when: within(TOOL, [
          "get_connection_string",
          "get_realtime_secret",
          "list_auth_oauth_providers",
        ]),
      }),
      rule({
        comment:
          "A read that names a write (SELECT INTO, EXPLAIN ANALYZE DELETE, a second statement), ends sessions (pg_terminate_backend), or runs a transaction waits.",
        id: "db-escalate-read-with-write",
        name: "A person approves a query that names a write, ends sessions, holds a second statement, or runs a transaction",
        action: "ESCALATE",
        priority: 750,
        when: {
          any: [
            `{ all: [${within(TOOL, DATABASE_SQL_TOOLS)}, { any: [${databaseSql("\\b(insert|update|delete|merge|create|alter|drop|truncate|grant|revoke|copy|into|call|do|pg_terminate_backend|pg_cancel_backend)\\b|;\\s*\\S").join(", ")}] }] }`,
            within(TOOL, ["run_sql_transaction"]),
          ],
        },
      }),
      rule({
        comment: "Anchored read-only SQL on database query tools.",
        id: "db-allow-sql-read",
        name: "Allow SELECT, EXPLAIN, SHOW and DESCRIBE on SQL query tools",
        action: "AUTO_APPROVE",
        priority: 700,
        when: {
          any: [
            `{ all: [${within(TOOL, DATABASE_SQL_TOOLS)}, ${matches(`${PARAMETERS}.sql`, "^\\s*(select|explain|show|describe)\\b")}] }`,
            `{ all: [${within(TOOL, DATABASE_SQL_TOOLS)}, ${matches(`${PARAMETERS}.query`, "^\\s*(select|explain|show|describe)\\b")}] }`,
          ],
        },
      }),
      rule({
        comment:
          "SQL passed to query_logs must match the anchored read rule above; structured log queries with no SQL parameter fall through to db-allow-reads.",
        id: "db-escalate-query-logs-non-read-sql",
        name: "A person approves query_logs when SQL is present and did not match a read-only statement",
        action: "ESCALATE",
        priority: 650,
        when: {
          all: [
            equals(TOOL, "query_logs"),
            `{ any: [{ field: ${PARAMETERS}.sql, operator: EXISTS }, { field: ${PARAMETERS}.query, operator: EXISTS }] }`,
          ],
        },
      }),
      rule({
        comment:
          "Named read-only inspection tools for Supabase and Neon; unnamed tools wait for a person.",
        id: "db-allow-reads",
        name: "Allow listing and reading projects, tables, branches, migrations, logs and docs",
        action: "AUTO_APPROVE",
        priority: 500,
        when: within(TOOL, [
          "list_organizations",
          "get_organization",
          "list_projects",
          "get_project",
          "describe_project",
          "count_projects",
          "get_project_url",
          "get_publishable_keys",
          "get_cost",
          "list_regions",
          "list_operations",
          "get_operation",
          "list_tables",
          "list_extensions",
          "get_database_tables",
          "describe_table_schema",
          "compare_database_schema",
          "inspect_database",
          "list_postgres_databases",
          "get_postgres_database",
          "list_postgres_endpoints",
          "get_postgres_endpoint",
          "list_postgres_roles",
          "get_postgres_role",
          "generate_typescript_types",
          "list_branches",
          "get_branch",
          "describe_branch",
          "get_default_branch",
          "list_branch_computes",
          "list_snapshots",
          "list_migrations",
          "get_logs",
          "query_logs",
          "query_loki_logs",
          "list_log_fields",
          "list_log_field_values",
          "get_advisors",
          "get_issues",
          "list_slow_queries",
          "search_docs",
          "get_doc",
        ]),
      }),
    ].join("")
  );
}
