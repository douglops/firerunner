# Dry run only. The zone id is the documentation placeholder. No token is read.
# Regenerate with: make demos
Output docs/demo/live.gif

Require firerunner

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.1
Set Width 1120
Set Height 860
Set Padding 16
Set Theme "Catppuccin Mocha"
Set TypingSpeed 12ms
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

Type "firerunner test testdata/action --live --dry-run --zone 0123456789abcdef0123456789abcdef --hostname waf-test.example.com --scope docs/demo/fixtures/scope.yaml"
Sleep 300ms
Enter
Sleep 8s
