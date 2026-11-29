# Reproducible 15-second terminal demo for qa-11x (@sinfallas/mcp-qa-11x)
# Render with Charm VHS: vhs docs/demos/hero-audit.tape
Output assets/hero-audit-demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 680
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms

Type "# 1. Instant read-only audit + shareable Agentic Health Scorecard (no repo writes)"
Enter
Sleep 400ms
Type "npx -y @sinfallas/mcp-qa-11x@latest audit --mode all --fail-on none --share"
Enter
Sleep 4s

Type "# 2. AST Blast-Radius & git churn signals before editing"
Enter
Sleep 400ms
Type "npx -y @sinfallas/mcp-qa-11x@latest blast-radius --git-signals"
Enter
Sleep 4s
