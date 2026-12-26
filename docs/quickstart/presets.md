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
agentsafe mcp --discover -- <your MCP server> > server.profile.json # then sort its tools
agentsafe mcp --mode shadow --profile server.profile.json \
  --policy-bundle policy.jws --trust-jwks policy.jwks.json -- <your MCP server>
```

`--discover` lists the server's tools into a profile for you to sort
([your own server](../authority/mcp-server.md)); an MCP client starts the process in a directory
of its own choosing, so give it absolute paths.

To watch a preset decide before writing anything, `mcp --demo` plays an agent against a synthetic
server on the `coding`, `infrastructure` or `support` preset, with no key and no network:

```bash
npx -y @decionis/agentsafe@1 mcp --demo --scenario infrastructure
```

Start in shadow (`agentsafe mcp` asks for `--mode shadow`; `agentsafe proxy` starts in it): every
call runs and the decision is recorded. Read the decisions, change the rules, sign again, and
switch to `--mode enforcement` when they look right.

| Preset           | For                                                                               |
| ---------------- | --------------------------------------------------------------------------------- |
| `coding`         | Claude Code, Cursor and other coding agents with database, GitHub and shell tools |
| `infrastructure` | an agent running kubectl, terraform, helm and cloud CLIs                          |
| `support`        | a support or operations agent with Slack, email and ticket tools                  |
| `database`       | an agent using a hosted database MCP server such as Supabase or Neon              |
| `payments`       | refunds by amount; what `policy init` writes with no `--preset`                   |
| `strict`         | reads only; deletes and shell refused; every other write waits for a person       |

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

## `payments`

The demo's thresholds, in minor units: a refund over 100000 is refused, over 10000 or a `DELETE`
waits for a person, and the rest is allowed. It is what `agentsafe policy init` writes with no
`--preset`, as in 1.3.0; [Enforce your own policy](./localpolicy.md#write-the-policy) walks
through it.

## `strict`

Default deny for writes: `get_`, `list_`, `read_`, `search_` and `describe_` tools and HTTP `GET`
and `HEAD` are allowed; tools that delete, drop, run or execute, and HTTP `DELETE`, are refused;
every other write waits for a person.
