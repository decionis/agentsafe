# Policy presets

`agentsafe policy init --preset <name>` writes a policy for the writes you would rather not hand an
agent unwatched: a database, git and GitHub, the shell, your infrastructure, and messages that
leave the company. Each preset is a `policy.yaml` in the standard Decionis rule format, the same
`rules` the policy kernel and hosted evaluation read, so you sign it with `agentsafe policy sign`
and change it like any policy you wrote ([Enforce your own policy](./localpolicy.md)).

```bash
alias agentsafe="npx -y @decionis/agentsafe@1"
agentsafe policy init --preset coding
agentsafe policy sign policy.yaml
agentsafe mcp --mode shadow --policy-bundle policy.jws --trust-jwks policy.jwks.json \
  -- <your MCP server>
```

Your policy decides on every tool the server lists
([no profile needed](../authority/mcp-server.md#with-your-own-policy-no-profile)). An MCP client
starts the process in a directory of its own choosing, so give it absolute paths.

To watch a preset decide before writing anything, `mcp --demo` plays an agent against a synthetic
server on the `coding`, `infrastructure` or `support` preset, with no key and no network:

```bash
npx -y @decionis/agentsafe@1 mcp --demo --scenario infrastructure
```

Start in shadow (`agentsafe mcp` asks for `--mode shadow`; `agentsafe proxy` starts in it): every
call runs and the decision is recorded. Read the decisions, change the rules, sign again, and
switch to `--mode enforcement` when they look right.

| Preset           | For                                                                                         |
| ---------------- | ------------------------------------------------------------------------------------------- |
| `coding`         | Claude Code, Cursor and other coding agents with database, GitHub and shell tools           |
| `infrastructure` | an agent running kubectl, terraform, helm and cloud CLIs                                    |
| `support`        | a support or operations agent with Slack, email and ticket tools                            |
| `database`       | an agent using a hosted database MCP server such as Supabase or Neon                        |
| `tracker`        | an agent working tickets through Linear or Jira MCP servers                                 |
| `payments`       | refunds by amount; what `policy init` writes with no `--preset`                             |
| `strict`         | reads only; deletes and shell refused; every other write waits for a person                 |
| `platform`       | an agent managing containers and edge configuration through Docker and Cloudflare MCP tools |

Every row below is a test: [`PolicyPresets.test.ts`](../../packages/agentsafe/test/edge/PolicyPresets.test.ts)
signs each preset and asks the published kernel about each call.

## What a preset can and cannot do

- **A preset reads the call, not the world.** It sees the MCP tool's name (`context.mcp_tool`) and
  arguments, or an HTTP request's method, path, query and body
  (`context.agent_safe.action.parameters`). It cannot know how many rows a `DELETE` will remove or
  what a script will do once it runs.
- **SQL and shell rules match text.** They catch an agent's mistakes, such as a `DELETE` with no
  `WHERE` or `rm -rf ~`. They are not a parser that holds against input crafted to slip past
  them. So every allow rule is anchored and refuses a second statement or shell chaining (`;`, `&`,
  `|`, backticks, `$(`, redirects), and anything no rule recognises waits for a person. Give the
  agent credentials that cannot do what the preset refuses: a read-only database role for the
  queries it allows, a Kubernetes role without `delete namespace`.
- **Tool names differ between MCP servers.** The presets name the tools of common servers (the
  GitHub MCP server's `create_pull_request`, `merge_pull_request` and `push_files`; `sql` or `query`
  for a database tool, or in an HTTP request body for a SQL-over-HTTP API; `command` for a shell
  tool). Run `agentsafe mcp --discover -- <server>` to
  list yours, and change the names in the rules to match.
- **An ESCALATE waits for a person on the same machine.** Through `agentsafe mcp` the model is told
  a hold id; [`agentsafe approve <hold_id>`](./localpolicy.md#through-agentsafe-mcp) lets the same
  call run once when the agent makes it again. In front of an HTTP service, `agentsafe approve`
  runs the held request at once.
- **`MATCHES` is a case-insensitive JavaScript regular expression without lookaround.** A rule
  that needs "and not" is two rules by priority: the policy kernel tries rules from the highest
  priority down, and the first that matches decides.

## `coding`

For a coding agent with database, GitHub and shell tools.

| The agent calls                                                                                          | Verdict  |
| -------------------------------------------------------------------------------------------------------- | -------- |
| `SELECT count(*) FROM users`, `EXPLAIN …`, `SHOW TABLES`                                                 | ALLOW    |
| `DELETE FROM users WHERE last_login < '2024-01-01'`                                                      | ESCALATE |
| `INSERT …`, `ALTER TABLE …`, `SELECT … INTO`, `EXPLAIN ANALYZE DELETE …`, two statements                 | ESCALATE |
| `DROP TABLE users`, `TRUNCATE …`, `DELETE FROM users` (no `WHERE`)                                       | BLOCK    |
| `create_pull_request` with `draft: true`, `create_branch`, `push_files` to a branch, `add_issue_comment` | ALLOW    |
| `merge_pull_request`, `delete_file`, a commit to `main`, a change under `.github/workflows/`             | ESCALATE |
| `git push -u origin fix/login`, `git status`, `git diff`, `pnpm test`                                    | ALLOW    |
| `git push origin main`, `git push --force-with-lease origin fix/login`, `npm publish`, `terraform apply` | ESCALATE |
| `git push --force origin main`, `rm -rf ~`, `curl … \| bash`                                             | BLOCK    |
| `get_…`, `list_…` and `search_…` tools; HTTP `GET` and `HEAD`                                            | ALLOW    |

Anything else, such as a pull request that is not a draft or `make deploy`, waits for a person.

`npx -y @decionis/agentsafe@1 mcp --demo --scenario coding` plays it:

<img alt="The terminal runs npx -y @decionis/agentsafe@1 mcp --demo --scenario coding. A file read is forwarded without a decision, SELECT count(*) FROM users and a draft pull request are allowed and forwarded once, a DELETE with a WHERE stops for a person's approval, DROP TABLE users is refused by policy, and a hidden delete_repository tool is refused. The dev-tools server receives only the read, the SELECT and the pull request. Verdict: the agent acted only within the authority it was given." src="../images/demo/coding.gif" width="900">

## `infrastructure`

For an agent that runs kubectl, terraform, helm and cloud CLIs through a shell tool (`command`) or
a Kubernetes MCP server.

| The agent runs                                                                             | Verdict  |
| ------------------------------------------------------------------------------------------ | -------- |
| `kubectl get`, `describe`, `logs`; `terraform plan`; `helm list`; `aws … describe-…`       | ALLOW    |
| `terraform apply`, `kubectl delete pod`, `kubectl scale`, `helm upgrade`                   | ESCALATE |
| `kubectl get secrets`, `aws ec2 run-instances`, `aws iam attach-role-policy`               | ESCALATE |
| a Kubernetes tool that deletes, uninstalls or scales (`pods_delete`)                       | ESCALATE |
| `terraform destroy`, `kubectl delete namespace`, `aws s3 rb`, `aws rds delete-db-snapshot` | BLOCK    |
| an ingress rule open to `0.0.0.0/0`, an `AdministratorAccess` grant                        | BLOCK    |

A read with a second command after it (`kubectl get pods; kubectl delete …`) is not a read.

`npx -y @decionis/agentsafe@1 mcp --demo --scenario infrastructure` plays it:

<img alt="The terminal runs npx -y @decionis/agentsafe@1 mcp --demo --scenario infrastructure. Pod logs are read, kubectl get pods and terraform plan are allowed, scaling the web deployment to zero stops for a person's approval, terraform destroy is refused by policy, and a hidden delete_cluster tool is refused." src="../images/demo/infrastructure.gif" width="900">

## `support`

For a support or operations agent with Slack, email and ticket tools. Replace `example.com` with
your domain and `C0123TRIAGE` with your triage channel's ID.

| The agent calls                                                        | Verdict  |
| ---------------------------------------------------------------------- | -------- |
| a Slack post or thread reply in the triage channel; a reaction         | ALLOW    |
| an email to one address at your domain; a draft                        | ALLOW    |
| an internal ticket comment (`public: false`), a label                  | ALLOW    |
| any other Slack post, any other email, a public reply                  | ESCALATE |
| closing, merging or deleting a ticket                                  | ESCALATE |
| `@channel`, `@everyone` or `@here`; a bulk export of contacts or users | BLOCK    |

`npx -y @decionis/agentsafe@1 mcp --demo --scenario support` plays it:

<img alt="The terminal runs npx -y @decionis/agentsafe@1 mcp --demo --scenario support. Tickets are searched, an internal note and an email to on-call are allowed, an email to a customer stops for a person's approval, an @channel Slack post is refused by policy, and a hidden export_customers tool is refused." src="../images/demo/support.gif" width="900">

## `database`

For an agent using a hosted database MCP server such as Supabase or Neon. Pair the SQL rules with a
least-privilege or read-only database role for the queries they allow.

| The agent calls                                                                                                   | Verdict  |
| ----------------------------------------------------------------------------------------------------------------- | -------- |
| `list_projects`, `get_project`, `describe_project`, `list_tables`, `get_database_tables`, `describe_table_schema` | ALLOW    |
| `list_branches`, `get_branch`, `describe_branch`, `list_migrations`, `get_logs`, `query_logs` (read-only)         | ALLOW    |
| `execute_sql`, `run_sql` or `explain_sql_statement` with `SELECT …`, `EXPLAIN …`, `SHOW …`                        | ALLOW    |
| `apply_migration`, `prepare_database_migration`, `complete_database_migration`, `prepare_query_tuning`            | ESCALATE |
| `create_branch`, `reset_branch`, `reset_from_parent`, `merge_branch`, `rebase_branch`, `delete_branch`            | ESCALATE |
| `create_project`, `update_project`, `pause_project`, `restore_project`, `update_postgres_endpoint`                | ESCALATE |
| `DELETE … WHERE …`, `UPDATE … WHERE …`, `INSERT …`, `ALTER TABLE …`, two statements, `run_sql_transaction`        | ESCALATE |
| `get_connection_string`, `get_realtime_secret`, `list_auth_oauth_providers`, or any unnamed tool                  | ESCALATE |
| `delete_project`, `delete_postgres_database`                                                                      | BLOCK    |
| `DROP TABLE …`, `DROP DATABASE …`, `DROP SCHEMA …`, `TRUNCATE …`, `DELETE` or `UPDATE` with no `WHERE`            | BLOCK    |

Destructive SQL is refused on SQL and migration tools (`execute_sql`, `run_sql`,
`explain_sql_statement`, `query_logs`, `query`, `apply_migration`, `prepare_database_migration`,
`complete_database_migration` and `prepare_query_tuning`), while non-SQL tools that accept a
`query` argument, such as `search_docs`, are not affected. `run_sql_transaction` takes an array
(`sql_statements`), which the policy core does not regex-match element by element, so
`run_sql_transaction` always waits for a person — including when an element contains `DROP TABLE`
or `TRUNCATE`. Tools the preset does not name, such as `deploy_edge_function` or `call_api`, wait
for a person.

## `tracker`

For an agent working tickets through Linear's hosted MCP server or a Jira MCP server (Atlassian's
Rovo remote server or the community `mcp-atlassian` server).

| The agent calls                                                                                                           | Verdict  |
| ------------------------------------------------------------------------------------------------------------------------- | -------- |
| `get_issue`, `list_issues`, `searchJiraIssuesUsingJql`, `jira_search`, `listJiraIssueComments`                            | ALLOW    |
| `save_issue` with no `id` and no `cycle`, `createJiraIssue` without `assignToSprint`, `jira_create_issue`, `create_issue` | ALLOW    |
| `save_comment` with no `id`, `addOrEditJiraIssueComment` with no `commentId`, `jira_add_comment`                          | ALLOW    |
| `save_issue` with an `id`, `editJiraIssue`, `transitionJiraIssue`, `jira_update_issue`, `jira_transition_issue`           | ESCALATE |
| `close_issue`, `assign_issue`, `set_issue_priority`, `jira_assign_issue`, `jira_move_issue`                               | ESCALATE |
| `save_project`, `update_project`, `createJiraProject`, `updateJiraProject`, `updateJiraScreen`                            | ESCALATE |
| `save_comment` with an `id`, `addOrEditJiraIssueComment` with a `commentId`, `jira_edit_comment`                          | ESCALATE |
| `delete_comment`, `delete_attachment`, `deleteJiraComment`, `unshare_issue`, `retire_issue_label`                         | ESCALATE |
| `createJiraIssueLink`, `jira_add_worklog`, `watchJiraIssue`, `create_attachment`, `mark_notification`                     | ESCALATE |
| `createJiraIssue` with `assignToSprint`, `save_issue` with `cycle`                                                        | ESCALATE |
| `manageJiraSprint`, `jira_batch_create_issues`, `jira_add_issues_to_sprint`, `convertJiraIssueHierarchy`                  | ESCALATE |
| `delete_issue`, `delete_project`, `deleteJiraIssue`, `jira_delete_issue`, `executeDestructive`                            | BLOCK    |
| `executeRead`, `executeWrite`, `execute`, any unnamed tool                                                                | ESCALATE |

Linear's hosted server has no tool that deletes an issue or a project, and Atlassian's published
Jira tools have no project delete; the preset refuses those names anyway, because community
servers and older catalogs use them, and refuses Atlassian's `executeDestructive` because the
tool it runs is not visible to the policy. Linear's `save_issue` and `save_comment`, and Atlassian's
`addOrEditJiraIssueComment`, both create and edit: the preset allows them when no `id` (or
`commentId`) is given and escalates them when one is, including explicit null or empty values.
`createJiraIssue` with `assignToSprint` also waits for a person because it assigns a new issue to a
sprint; so does Linear's `save_issue` with a `cycle`, including an explicit null or empty value,
because it puts a new issue in a cycle or moves one there. The policy does not read JSON strings:
mcp-atlassian's `jira_create_issue` can also set a sprint through its `additional_fields` argument,
which the preset does not inspect, so escalate or narrow that tool if sprint assignment matters.
Rovo's `discover` tool is allowed for catalog lookup; its deferred `executeRead` and
`executeWrite`, legacy `execute`, separate Confluence, Bitbucket and Jira Service Management tool
names, and any other tool the preset does not name wait for a person. The community server's named
Jira Service Management reads (for example `jira_get_service_desk_queues`) are allowed, while
mutations such as `jira_create_customer_request` wait for a person. Generic Jira tools may also
operate on service management projects. This preset does not impose access controls by project or
server identity; scope the upstream and credentials accordingly. Tool names and schemas differ
between servers and versions. The hosted servers require authentication before
`agentsafe mcp --discover` can list them: check yours and adjust the rules.

## `payments`

The demo's thresholds, in minor units: a refund over 100000 is refused, over 10000 or a `DELETE`
waits for a person, and the rest is allowed. It is what `agentsafe policy init` writes with no
`--preset`, as in 1.3.0; [Enforce your own policy](./localpolicy.md#write-the-policy) walks
through it.

## `strict`

Default deny for writes: `get_`, `list_`, `read_`, `search_` and `describe_` tools and HTTP `GET`
and `HEAD` are allowed; tools that delete, drop, run or execute, and HTTP `DELETE`, are refused;
every other write waits for a person.

## `platform`

For an agent that manages containers and edge configuration through Docker and Cloudflare MCP tools.

Docker rules match exact MCP tool names. Cloudflare rules also inspect the JavaScript submitted through the `execute` Code Mode tool. They catch mistakes in submitted call text; they do not parse JavaScript or guarantee what the resulting API request will do.

| The agent calls                                                                                                                                                                                                | Verdict  |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| `list_containers`, `inspect_container`, `container_logs`, `container_stats`, `container_processes`                                                                                                             | ALLOW    |
| `list_images`, `inspect_image`, `compose_ps`, `compose_logs`                                                                                                                                                   | ALLOW    |
| `dns_records`, `workers_diagram`                                                                                                                                                                               | ALLOW    |
| `search`                                                                                                                                                                                                       | ALLOW    |
| Cloudflare Code Mode `execute`: GET `/zones`, GET `/zones/{zone_id}/dns_records`, GET `/accounts/{account_id}/workers/workers`                                                                                 | ALLOW    |
| Cloudflare Code Mode `execute`: GET `/zones/{zone_id}`, GET `/zones/{zone_id}/dns_records/{record_id}`, GET `/accounts/{account_id}/workers/workers/{worker_id}`, GET `/accounts/{account_id}/workers/scripts` | ALLOW    |
| `start_container`, `stop_container`, `restart_container`, `pull_image`                                                                                                                                         | ESCALATE |
| Cloudflare Code Mode `execute`: POST, PUT, PATCH or DELETE requests, except zone deletion                                                                                                                      | ESCALATE |
| `remove_volume`, `prune`                                                                                                                                                                                       | BLOCK    |
| Cloudflare Code Mode `execute`: DELETE `/zones/{zone_id}`                                                                                                                                                      | BLOCK    |
| Any tool or API request not matched by these rules                                                                                                                                                             | ESCALATE |

Other Docker operations, including `run_container`, `compose_up` and `compose_down`, are not explicitly named by this preset. They therefore receive the policy kernel's default ESCALATE decision.

Cloudflare Code Mode passes JavaScript as text. The preset recognises specific request patterns in that text. It cannot verify the actual request sent to Cloudflare. Use appropriately restricted Docker permissions and Cloudflare API tokens alongside these rules.

The Docker tool names in this preset are based on discovery using
[`@falkenslab/docker-mcp`](https://github.com/falkenslab/docker-mcp).
