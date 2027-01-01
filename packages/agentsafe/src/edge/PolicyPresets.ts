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
  "tracker",
  "payments",
  "strict",
  "platform",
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
  tracker: "an agent working tickets through Linear or Jira MCP servers",
  payments: "the demo's refund thresholds",
  strict: "reads only; deletes and shell refused; every other write waits for a person",
  platform:
    "an agent managing containers and edge configuration through Docker and Cloudflare MCP tools",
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
    case "tracker":
      return trackerPolicy();
    case "payments":
      return starterPolicy();
    case "strict":
      return strictPolicy();
    case "platform":
      return platformPolicy();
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
#   agentsafe mcp --mode shadow --policy-bundle policy.jws --trust-jwks policy.jwks.json \\
#     -- <your MCP server>
#   agentsafe proxy --upstream <url> --policy-bundle policy.jws --trust-jwks policy.jwks.json
#
# In shadow, which proxy starts in, every call runs and the decision is recorded. Use
# --mode enforcement once the decisions look right.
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

function platformPolicy(): string {
  const documentedCloudflareRead =
    "^\\s*async\\s*\\(\\s*\\)\\s*=>\\s*\\{\\s*" +
    "const\\s+response\\s*=\\s*await\\s+cloudflare\\.request\\(\\s*\\{\\s*" +
    'method\\s*:\\s*"GET",\\s*path\\s*:\\s*`' +
    "(?:/zones|/zones/\\$\\{[\\w.]+\\}|/zones/\\$\\{[\\w.]+\\}/dns_records(?:/\\$\\{[\\w.]+\\})?|/accounts/\\$\\{[\\w.]+\\}/workers/workers(?:/\\$\\{[\\w.]+\\})?|/accounts/\\$\\{[\\w.]+\\}/workers/scripts)" +
    "`\\s*\\}\\s*\\)\\s*;\\s*return\\s+response\\.result\\s*;\\s*\\}\\s*$";

  const cloudflareZoneDeleteMethod = "\\bmethod\\s*:\\s*[\"'`]DELETE[\"'`]";

  const cloudflareZoneDeletePath = "\\bpath\\s*:\\s*[\"'`]\\/zones\\/[^/\"'`]+[\"'`]";
  return (
    header("platform", [
      "For an agent that manages containers and edge configuration through Docker and Cloudflare MCP tools.",
      "Tool rules inspect MCP tool names and arguments. They catch an agent's mistakes, not a crafted bypass.",
      "Use appropriately restricted Docker permissions and Cloudflare API tokens to limit what the agent can actually do.",
    ]) +
    [
      // ALLOW rules for approved read operations.
      rule({
        comment: "Cloudflare tools that inspect DNS records and Worker architecture.",
        id: "platform-allow-cloudflare-reads",
        name: "Allow inspection of DNS records and Worker architecture",
        action: "AUTO_APPROVE",
        priority: 600,
        when: within(TOOL, ["dns_records", "workers_diagram", "search"]),
      }),
      rule({
        comment: "Docker tools that list or inspect containers, images, and logs.",
        id: "platform-allow-docker-reads",
        name: "Allow listing and inspecting Docker containers, images and logs",
        action: "AUTO_APPROVE",
        priority: 600,
        when: within(TOOL, [
          "list_containers",
          "inspect_container",
          "container_logs",
          "container_stats",
          "container_processes",
          "list_images",
          "inspect_image",
          "compose_ps",
          "compose_logs",
        ]),
      }),
      // ESCALATE rules for operational changes.
      rule({
        comment:
          "Starting, stopping and restarting containers or pulling images changes Docker state.",
        id: "platform-escalate-docker-changes",
        name: "A person approves starting, stopping and restarting containers or pulling images",
        action: "ESCALATE",
        priority: 800,
        when: within(TOOL, [
          "start_container",
          "stop_container",
          "restart_container",
          "pull_image",
        ]),
      }),
      rule({
        comment: "Cloudflare API writes wait for human approval.",
        id: "platform-escalate-cloudflare-writes",
        name: "A person approves Cloudflare API changes",
        action: "ESCALATE",
        priority: 800,
        when: `{ all: [${within(TOOL, ["execute"])}, ${matches(
          `${PARAMETERS}.code`,
          '\\bmethod\\s*:\\s*"(?:POST|PUT|PATCH|DELETE)"',
        )}] }`,
      }),
      rule({
        comment: "Allow specific Cloudflare API reads through Code Mode.",
        id: "platform-allow-cloudflare-code-reads",
        name: "Allow listing zones, DNS records and Workers",
        action: "AUTO_APPROVE",
        priority: 600,
        when: `{ all: [${within(TOOL, ["execute"])}, ${matches(
          `${PARAMETERS}.code`,
          '^\\s*async\\s*\\(\\)\\s*=>\\s*\\(await\\s+cloudflare\\.request\\(\\{\\s*method:\\s*"GET",\\s*path:\\s*"(?:/zones(?:/[^"/]+)?|/zones/[^"/]+/dns_records(?:/[^"/]+)?|/accounts/[^"/]+/workers/workers(?:/[^"/]+)?)"\\s*\\}\\)\\)\\.result\\s*$',
        )}] }`,
      }),
      rule({
        comment: "Allow documented Cloudflare Code Mode GET requests on approved paths.",
        id: "platform-allow-cloudflare-documented-code-reads",
        name: "Allow documented Cloudflare Code Mode reads",
        action: "AUTO_APPROVE",
        priority: 600,
        when: `{ all: [${within(TOOL, ["execute"])}, ${matches(
          `${PARAMETERS}.code`,
          documentedCloudflareRead,
        )}] }`,
      }),
      // BLOCK rules for destructive operations.
      rule({
        comment: "Removing volumes and pruning Docker resources can destroy data.",
        id: "platform-block-docker-destruction",
        name: "Refuse removing Docker volumes and pruning Docker resources",
        action: "AUTO_REJECT",
        priority: 900,
        when: within(TOOL, ["remove_volume", "prune"]),
      }),
      rule({
        comment: "Deleting an entire Cloudflare zone is refused outright.",
        id: "platform-block-cloudflare-zone-delete",
        name: "Refuse deletion of a Cloudflare zone",
        action: "AUTO_REJECT",
        priority: 950,
        when: `{ all: [
          ${within(TOOL, ["execute"])},
          ${matches(`${PARAMETERS}.code`, cloudflareZoneDeleteMethod)},
          ${matches(`${PARAMETERS}.code`, cloudflareZoneDeletePath)}
        ] }`,
      }),
    ].join("")
  );
}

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

/** Linear's hosted MCP server: tools that only read. */
const LINEAR_READ_TOOLS = [
  "extract_images",
  "get_agent_skill",
  "get_attachment",
  "get_diff",
  "get_diff_threads",
  "get_document",
  "get_initiative",
  "get_issue",
  "get_issue_status",
  "get_milestone",
  "get_notifications",
  "get_project",
  "get_release",
  "get_release_note",
  "get_status_updates",
  "get_team",
  "get_template",
  "get_triage_responsibility",
  "get_user",
  "get_workspace",
  "list_agent_skills",
  "list_comments",
  "list_custom_views",
  "list_cycles",
  "list_diffs",
  "list_documents",
  "list_initiative_labels",
  "list_initiatives",
  "list_issue_labels",
  "list_issue_statuses",
  "list_issues",
  "list_milestones",
  "list_my_issues",
  "list_project_labels",
  "list_projects",
  "list_release_notes",
  "list_release_pipelines",
  "list_releases",
  "list_teams",
  "list_templates",
  "list_users",
  "search_documentation",
  "whoami",
] as const;

/** Atlassian's Rovo MCP server: Jira read tools, the v2 names and the v1 names still in use. */
const ATLASSIAN_READ_TOOLS = [
  "atlassianUserInfo",
  "discover",
  "downloadJiraIssueAttachment",
  "getAccessibleAtlassianResources",
  "getIssueLinkTypes",
  "getJiraBoardConfig",
  "getJiraBoardIssueData",
  "getJiraBoardSprintData",
  "getJiraCurrentUser",
  "getJiraEntityProperty",
  "getJiraIssue",
  "getJiraIssueRemoteIssueLinks",
  "getJiraIssueTypeMetaWithFields",
  "getJiraProjectVersionRelatedWork",
  "getJiraProjectVersions",
  "getJiraScreen",
  "getJiraUser",
  "getJiraWorkflowEditorLink",
  "getJiraWorkflows",
  "getTransitionsForJiraIssue",
  "getVisibleJiraProjects",
  "listJiraBoardSprints",
  "listJiraBoards",
  "listJiraDashboards",
  "listJiraFilters",
  "listJiraIssueAssignableUsers",
  "listJiraIssueChangelogs",
  "listJiraIssueComments",
  "listJiraIssueLinkTypes",
  "listJiraIssueRemoteIssueLinks",
  "listJiraIssueTransitions",
  "listJiraIssueWorklogs",
  "listJiraProjectComponents",
  "listJiraProjectIssueTypesMetadata",
  "listJiraProjects",
  "listJiraStatuses",
  "lookupJiraAccountId",
  "searchJiraIssuesUsingJql",
] as const;

/** The community mcp-atlassian server: Jira read tools. */
const MCP_ATLASSIAN_READ_TOOLS = [
  "jira_batch_get_changelogs",
  "jira_download_attachments",
  "jira_get_agile_boards",
  "jira_get_all_projects",
  "jira_get_board_issues",
  "jira_get_create_fields",
  "jira_get_cross_project_dependencies",
  "jira_get_field_options",
  "jira_get_issue",
  "jira_get_issue_dates",
  "jira_get_issue_development_info",
  "jira_get_issue_images",
  "jira_get_issue_proforma_forms",
  "jira_get_issue_sla",
  "jira_get_issue_watchers",
  "jira_get_issues_development_info",
  "jira_get_link_types",
  "jira_get_proforma_form_details",
  "jira_get_project_components",
  "jira_get_project_epic_hierarchy",
  "jira_get_project_fields",
  "jira_get_project_issue_types",
  "jira_get_project_issues",
  "jira_get_project_versions",
  "jira_get_queue_issues",
  "jira_get_request_type_fields",
  "jira_get_request_types",
  "jira_get_service_desk_for_project",
  "jira_get_service_desk_queues",
  "jira_get_sprint_issues",
  "jira_get_sprints_from_board",
  "jira_get_transitions",
  "jira_get_user_profile",
  "jira_get_worklog",
  "jira_search",
  "jira_search_assignable_users",
  "jira_search_fields",
  "jira_search_projects",
] as const;

/** Tools that create an issue, when the server has a separate create tool. */
const TRACKER_ISSUE_CREATE_TOOLS = [
  "create_issue",
  "createJiraIssue",
  "jira_create_issue",
] as const;

/** Tools that add a comment, when the server has a separate add tool. */
const TRACKER_COMMENT_CREATE_TOOLS = [
  "addCommentToJiraIssue",
  "create_comment",
  "jira_add_comment",
] as const;

/** Tools that always change an existing issue: fields, status, assignee, priority or position. */
const TRACKER_ISSUE_UPDATE_TOOLS = [
  "assign_issue",
  "close_issue",
  "editJiraIssue",
  "jira_assign_issue",
  "jira_move_issue",
  "jira_transition_issue",
  "jira_update_issue",
  "reopen_issue",
  "set_issue_priority",
  "transitionJiraIssue",
  "update_issue",
  "update_issue_priority",
] as const;

/** Projects, workflows, milestones, labels, releases, status updates and documents. */
const TRACKER_PROJECT_TOOLS = [
  "create_document",
  "create_initiative_label",
  "create_issue_label",
  "create_milestone",
  "create_project",
  "createJiraProject",
  "jira_create_project",
  "jira_update_project",
  "save_document",
  "save_initiative",
  "save_initiative_label",
  "save_issue_label",
  "save_milestone",
  "save_project",
  "save_project_label",
  "save_release",
  "save_release_note",
  "save_status_update",
  "update_document",
  "update_milestone",
  "update_project",
  "updateJiraProject",
  "updateJiraScreen",
] as const;

/** Bulk creation, bulk moves, sprints, versions, boards and hierarchy changes. */
const TRACKER_BULK_TOOLS = [
  "convertJiraIssueHierarchy",
  "createJiraBoard",
  "jira_add_issues_to_sprint",
  "jira_batch_create_issues",
  "jira_batch_create_versions",
  "jira_create_sprint",
  "jira_create_version",
  "jira_move_issues_to_backlog",
  "jira_update_sprint",
  "jira_update_version",
  "manageJiraProjectVersion",
  "manageJiraProjectVersionRelatedWork",
  "manageJiraSprint",
] as const;

/** Tools that edit an existing comment. */
const TRACKER_COMMENT_EDIT_TOOLS = [
  "edit_comment",
  "editJiraIssueComment",
  "jira_edit_comment",
  "update_comment",
] as const;

/** Tools that delete a comment or attachment, retire or restore a label, or unshare an issue. */
const TRACKER_RETRACT_TOOLS = [
  "delete_attachment",
  "delete_comment",
  "delete_diff_comment",
  "delete_status_update",
  "deleteJiraComment",
  "deleteJiraIssueAttachment",
  "restore_initiative_label",
  "restore_issue_label",
  "restore_project_label",
  "retire_initiative_label",
  "retire_issue_label",
  "retire_project_label",
  "unshare_issue",
] as const;

/** Attachments, issue links, watchers, worklogs, diffs, customer requests and form answers. */
const TRACKER_OTHER_WRITE_TOOLS = [
  "addOrEditJiraIssueWorklog",
  "addWorklogToJiraIssue",
  "create_attachment",
  "create_attachment_from_upload",
  "createIssueLink",
  "createJiraIssueLink",
  "createJiraIssueRemoteIssueLink",
  "editJiraEntityProperty",
  "jira_add_watcher",
  "jira_add_worklog",
  "jira_create_customer_request",
  "jira_create_issue_link",
  "jira_create_remote_issue_link",
  "jira_link_to_epic",
  "jira_remove_issue_link",
  "jira_remove_watcher",
  "jira_update_proforma_form_answers",
  "mark_notification",
  "merge_diff",
  "prepare_attachment_upload",
  "prepare_file_upload",
  "resolve_diff_thread",
  "save_diff_comment",
  "share_issue",
  "submit_diff_review",
  "update_diff",
  "uploadAttachmentToJiraIssue",
  "watchJiraIssue",
] as const;

/**
 * Tools that delete an issue or a project, plus Atlassian's deferred destructive tool, whose inner
 * tool call the policy cannot inspect.
 */
const TRACKER_DELETE_TOOLS = [
  "delete_issue",
  "delete_project",
  "deleteJiraIssue",
  "deleteJiraProject",
  "executeDestructive",
  "jira_delete_issue",
  "jira_delete_project",
] as const;

/** Matches a tool when the parameter is present, even if explicitly null. */
function trackerWithParameter(tools: readonly string[], parameter: string): string {
  const field = `${PARAMETERS}.${parameter}`;
  // EXISTS excludes null; EQ null distinguishes it from an omitted field.
  return `{ all: [${within(TOOL, tools)}, { any: [{ field: ${field}, operator: EXISTS }, { field: ${field}, operator: EQ, value: null }] }] }`;
}

function trackerPolicy(): string {
  return (
    header("tracker", [
      "For an agent working tickets through Linear's hosted MCP server or a Jira MCP server",
      "(Atlassian's Rovo remote server or the community mcp-atlassian server). Creating an issue",
      "and commenting on one are allowed; editing an issue, changing its status, assignee or",
      "priority, moving, closing or transitioning it, and project or workflow changes wait for a",
      "person. Creating a Jira issue with assignToSprint, or a Linear issue with a cycle, also",
      "waits. Explicit null identifiers wait rather than being treated as absent identifiers on",
      "create-or-edit tools. The policy does not read JSON strings, so mcp-atlassian's",
      "jira_create_issue can still set a sprint through additional_fields.",
      "Deleting an issue or a project is refused, as is Atlassian's deferred destructive tool.",
      "Tools this preset does not name wait for a person, including Rovo's separate Confluence,",
      "Bitbucket and Jira Service Management tools and its deferred executeRead and executeWrite.",
      "The community server's named Jira Service Management tools follow the Jira read/write rules.",
      "Check your server's tool names and arguments with agentsafe mcp --discover.",
    ]) +
    [
      rule({
        comment:
          "Deleting an issue or a project is refused, as is Atlassian's deferred destructive tool.",
        id: "tracker-refuse-delete",
        name: "Refuse deleting an issue or a project",
        action: "AUTO_REJECT",
        priority: 900,
        when: within(TOOL, TRACKER_DELETE_TOOLS),
      }),
      rule({
        comment:
          "Bulk changes, sprints, cycles, versions, boards and hierarchy changes wait, including assigning a newly created Jira issue to a sprint or a Linear issue to a cycle.",
        id: "tracker-escalate-bulk",
        name: "A person approves bulk issue changes, sprints, cycles, versions, boards and hierarchy changes",
        action: "ESCALATE",
        priority: 850,
        when: {
          any: [
            within(TOOL, TRACKER_BULK_TOOLS),
            trackerWithParameter(["createJiraIssue"], "assignToSprint"),
            trackerWithParameter(["save_issue"], "cycle"),
          ],
        },
      }),
      rule({
        comment:
          "Linear's save_issue updates an existing issue when `id` is given; with no `id` it creates one.",
        id: "tracker-escalate-issue-update",
        name: "A person approves changing an issue's fields, status, assignee or priority, or moving, closing or transitioning it",
        action: "ESCALATE",
        priority: 800,
        when: {
          any: [
            within(TOOL, TRACKER_ISSUE_UPDATE_TOOLS),
            trackerWithParameter(["save_issue"], "id"),
          ],
        },
      }),
      rule({
        comment:
          "Projects, workflows, milestones, labels, releases, status updates and documents wait.",
        id: "tracker-escalate-project",
        name: "A person approves creating or editing a project, its workflow, milestones, labels or documents",
        action: "ESCALATE",
        priority: 800,
        when: within(TOOL, TRACKER_PROJECT_TOOLS),
      }),
      rule({
        comment:
          "Linear's save_comment updates an existing comment when `id` is given; Atlassian's addOrEditJiraIssueComment edits when `commentId` is given.",
        id: "tracker-escalate-comment-edit",
        name: "A person approves editing an existing comment",
        action: "ESCALATE",
        priority: 780,
        when: {
          any: [
            within(TOOL, TRACKER_COMMENT_EDIT_TOOLS),
            trackerWithParameter(["save_comment"], "id"),
            trackerWithParameter(["addOrEditJiraIssueComment"], "commentId"),
          ],
        },
      }),
      rule({
        comment:
          "Deleting a comment or attachment, retiring or restoring a label, and unsharing an issue wait.",
        id: "tracker-escalate-retract",
        name: "A person approves deleting a comment or attachment, changing a label's state or unsharing an issue",
        action: "ESCALATE",
        priority: 770,
        when: within(TOOL, TRACKER_RETRACT_TOOLS),
      }),
      rule({
        comment:
          "Attachments, issue links, watchers, worklogs, diffs, customer requests and form answers wait.",
        id: "tracker-escalate-other-writes",
        name: "A person approves attachments, issue links, watchers, worklogs and other named writes",
        action: "ESCALATE",
        priority: 760,
        when: within(TOOL, TRACKER_OTHER_WRITE_TOOLS),
      }),
      rule({
        comment:
          "Linear's save_issue creates when no `id` and no `cycle` are given; Jira creation with assignToSprint waits under the sprint rule.",
        id: "tracker-allow-create-issue",
        name: "Allow creating an issue",
        action: "AUTO_APPROVE",
        priority: 700,
        when: within(TOOL, ["save_issue", ...TRACKER_ISSUE_CREATE_TOOLS]),
      }),
      rule({
        comment:
          "Linear's save_comment creates when no `id` is given; Atlassian's addOrEditJiraIssueComment adds when no `commentId` is given.",
        id: "tracker-allow-comment",
        name: "Allow adding a comment to an issue",
        action: "AUTO_APPROVE",
        priority: 700,
        when: within(TOOL, [
          "addOrEditJiraIssueComment",
          "save_comment",
          ...TRACKER_COMMENT_CREATE_TOOLS,
        ]),
      }),
      rule({
        comment:
          "Named read-only tools of Linear, Atlassian's Jira MCP server and mcp-atlassian; tools not named here wait for a person.",
        id: "tracker-allow-reads",
        name: "Allow reading and searching issues, projects, comments, teams, cycles, sprints and metadata",
        action: "AUTO_APPROVE",
        priority: 500,
        when: within(TOOL, [
          ...LINEAR_READ_TOOLS,
          ...ATLASSIAN_READ_TOOLS,
          ...MCP_ATLASSIAN_READ_TOOLS,
        ]),
      }),
    ].join("")
  );
}
