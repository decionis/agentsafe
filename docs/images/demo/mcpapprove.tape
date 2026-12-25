# A held MCP tool call, approved in the terminal: the coding demo, started as an MCP client starts
# it, holds a DELETE with a WHERE and tells the model its hold id; `agentsafe approve` answers it,
# and the same call then runs once. Real output of the published runtime only.
#
# Render from the repository root, against 1.6.0 or later (the first release that answers an
# agentsafe mcp hold locally):
#
#   vhs docs/images/demo/mcpapprove.tape
#
# The hidden setup only prepares the scene: an empty directory with AGENTSAFE_HOME inside it, and
# McpAgent.mjs in the background, a stand-in MCP client that starts
#   npx -y @decionis/agentsafe@1 mcp --demo --scenario coding
# as Claude Code would and makes each `agent "<sql>"` an execute_sql tool call, printing the text
# the model reads. `agent "<sql>"` is
#   curl -s --data-binary "<sql>" http://127.0.0.1:4200

Output docs/images/demo/mcpapprove.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 520
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set Framerate 15

Hide
Type `export PS1='$ '; set +m; r=$PWD; d=$(mktemp -d /tmp/agentsafe.XXXXXX); cd "$d"; export AGENTSAFE_HOME="$d/home"; (node "$r/docs/images/demo/McpAgent.mjs" > agent.log 2>&1 &); agent() { curl -s --data-binary "$1" http://127.0.0.1:4200 | fold -s -w 100; }; npx -y @decionis/agentsafe@1 --version >/dev/null 2>&1; sleep 6; clear`
Enter
Sleep 14s
Show

Sleep 500ms
Type `agent "DELETE FROM users WHERE last_login < '2024-01-01'"`
Enter
Sleep 5s
Type `npx -y @decionis/agentsafe@1 approve "$(cat hold.id)" --as reviewer`
Enter
Sleep 4s
Type `agent "DELETE FROM users WHERE last_login < '2024-01-01'"`
Enter
Sleep 8s
