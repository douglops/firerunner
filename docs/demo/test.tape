# Shop ruleset: a skip, a terminating block, and a wrong expectation.
# Regenerate with: make demos
Output docs/demo/test.gif

Require firerunner

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.1
Set Width 1100
Set Height 980
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 16ms
Set Framerate 10
Set PlaybackSpeed 1
Set CursorBlink false

Hide
Type@1ms "export PS1='$ '"
Enter
Type@1ms "unset CLOUDFLARE_API_TOKEN"
Enter
Type@1ms "clear"
Enter
Show

Type "firerunner test examples/shop.ruleset.yaml docs/demo/fixtures/stacked.tests.yaml"
Sleep 400ms
Enter
Sleep 10s
