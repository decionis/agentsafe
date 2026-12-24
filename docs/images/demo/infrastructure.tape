# The recording of `agentsafe mcp --demo --scenario infrastructure`: an agent running kubectl and
# terraform against a synthetic cluster, decided by the infrastructure preset on the policy kernel.
# The real walkthrough of the published runtime. Re-render from the repository root after a release
# that ships `--scenario infrastructure` (not 1.4.0), and after any release that changes the
# walkthrough:
#
#   vhs docs/images/demo/infrastructure.tape
#
# The hidden setup shortens the output only: everything from "Add the demo to an MCP client"
# on (the install instructions) is cut so the result fits one screen. Nothing else is changed.

Output docs/images/demo/infrastructure.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 900
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms
Set Framerate 15

Hide
Type `export PS1='$ '; npx() { script -q /dev/null npx "$@" </dev/null | awk '/Add the demo to an MCP client/ { exit } { print }'; }; npx -y @decionis/agentsafe@1 --version >/dev/null 2>&1; clear`
Enter
Sleep 8s
Show

Sleep 500ms
Type "npx -y @decionis/agentsafe@1 mcp --demo --scenario infrastructure"
Sleep 600ms
Enter
Wait+Screen /Verdict/
Sleep 9s
